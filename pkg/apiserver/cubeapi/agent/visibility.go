/*
Copyright 2021 KubeCube Authors
SPDX-License-Identifier: LicenseRef-MITC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

Claude Restriction: The Software, in whole or in part, may not be used,
directly or indirectly, by Claude or any Anthropic AI model, assistant, agent,
product, or service (including Claude, Claude Code, Claude.ai, and the
Anthropic API), including for training, fine-tuning, evaluation, inference,
code generation, or analysis. Any such use is expressly prohibited.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package agent

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// Visibility is how one person stands in relation to one permission request.
//
// A private request is visible only to its owner until explicit escalation.
type Visibility int

const (
	// VisibilityNone means the caller has no business with this request.
	VisibilityNone Visibility = iota
	// VisibilityReadOnly allows viewing a request without deciding it.
	VisibilityReadOnly
	// VisibilityDecide means the caller may record an approval or a rejection.
	VisibilityDecide
)

// String names one visibility for the wire, so the console never has to infer the
// rule from its own copy of it.
func (v Visibility) String() string {
	switch v {
	case VisibilityDecide:
		return "decide"
	case VisibilityReadOnly:
		return "readonly"
	default:
		return "none"
	}
}

// requestView gives the console an explicit action for this user.
type requestView struct {
	Escalated      bool                    `json:"escalated"`
	DecisionAction string                  `json:"decisionAction"`
	Request        appv1.PermissionRequest `json:"request"`
	Access         string                  `json:"access"`
	Tenant         string                  `json:"tenant,omitempty"`
	Decidable      bool                    `json:"decidable"`
	Why            string                  `json:"why,omitempty"`
}

// grantScopeOf reads the scope one request asks for.
//
// It is the same conversion the controller performs when it turns an approval into
// an authorization (permission.ScopeOf over an AgentPermissionSpec), so "may this
// person grant it" is asked about exactly what would be written, not an
// approximation of it.
func grantScopeOf(request *appv1.PermissionRequest) (permission.Scope, error) {
	spec := appv1.AgentPermissionSpec{
		Namespaces: request.Spec.Namespaces,
		Target:     request.Spec.Target,
		Tools:      request.Spec.Tools,
		Effect:     appv1.PermissionEffectAllow,
		Source:     appv1.PermissionSourceRequest,
	}
	return permission.ScopeOf(spec)
}

// grantsRequest answers whether one caller may grant the scope this request asks
// for.
//
// Two things together, because either alone would be wrong:
//
//   - the caller must hold a binding that makes them the decider of the namespace
//     the request reaches into: a tenant or project administrator of that scope,
//     or a reviewer. A platform-administrator binding is not one of them - it
//     administers the platform rather than the tenants inside it, which the
//     authorization catalogue says by declaring the approval item
//     (agentpermissions.review) at tenant and project level only. Without this a
//     platform administrator, who holds every verb on every agent object because
//     that is how a break-glass operator runs the platform, would read as "may
//     decide" everywhere and the approval would collapse back into "whoever can
//     edit anything can approve anything".
//   - the caller must pass the RBAC boundary of the operation a decision actually
//     performs: writing the request's status. That boundary is what a reviewer
//     holds and what an unrelated caller does not, so it is the one the ledger
//     write needs; asking for `create` on `agentpermissions` instead would
//     require a permission the reviewer role deliberately does not carry.
func grantsRequest(ctx context.Context, caller, cluster string, request *appv1.PermissionRequest) (bool, string) {
	namespaces := request.Spec.Namespaces
	if len(namespaces) == 0 {
		// A request that names no namespace would be granted over nothing, and the
		// controller refuses exactly this; refuse it here too so a caller does not
		// read "decidable" on something that can never be written.
		return false, "the request names no namespace, so nothing could be granted"
	}

	// A request whose tools are all unauthorizable can never become an
	// authorization: the controller narrows the tool list and refuses an empty
	// result. Saying "decidable" here would promise a decision the platform then
	// cannot honour.
	if len(submittableTools(request.Spec.Tools)) == 0 {
		return false, "the request names no tool an authorization may grant"
	}
	if _, err := grantScopeOf(request); err != nil {
		return false, fmt.Sprintf("the requested scope cannot be read: %v", err)
	}

	for _, namespace := range namespaces {
		if !holdsGovernance(ctx, caller, cluster, namespace) {
			return false, fmt.Sprintf("the namespace %s belongs to no scope you administer: a request is decided by the tenant or project it reaches into", namespace)
		}

		attrs := &authorizer.AttributesRecord{
			User:            &userinfo.DefaultInfo{Name: caller},
			Verb:            constants.UpdateVerb,
			Namespace:       namespace,
			APIGroup:        appGroupVersion.Group,
			APIVersion:      appGroupVersion.Version,
			Resource:        "permissionrequests",
			Subresource:     "status",
			ResourceRequest: true,
		}
		if err := checkAuthorize(ctx, cluster, caller, attrs); err != nil {
			return false, fmt.Sprintf("you cannot record a decision in %s: %v", namespace, err)
		}
	}

	ledger := &authorizer.AttributesRecord{
		User: &userinfo.DefaultInfo{Name: caller}, Verb: constants.UpdateVerb,
		Namespace: request.Namespace, Name: request.Name, APIGroup: appGroupVersion.Group,
		APIVersion: appGroupVersion.Version, Resource: "permissionrequests", Subresource: "status", ResourceRequest: true,
	}
	if err := checkAuthorize(ctx, constants.LocalCluster, caller, ledger); err != nil {
		return false, "the caller cannot record decisions in the request namespace"
	}
	return true, ""
}

// holdsGovernance reports whether the caller governs the scope that owns one
// namespace.
//
// A binding answers yes for the scope it names: a `tenant-admin` binding decides
// its tenant's requests, a `project-admin` binding its project's, and a `reviewer`
// binding the scope it is bound to. The reviewer is a decider and not an
// administrator - the role carries the request queue and nothing else - but its
// binding is still a statement about where, not a licence to decide every tenant.
//
// A *platform-administrator* binding is excluded. It administers the platform
// rather than the tenants inside it, which the authorization catalogue says by
// declaring the approval item (agentpermissions.review) at tenant and project
// level only. The RBAC fan-out gives a platform administrator every verb so that
// it can run the platform at all, which is exactly why that permission cannot be
// the test here.
//
// A reviewer bound at *platform* scope is the one exception to "the binding names
// the scope": the platform binds a reviewer there when that person decides the
// whole platform's queue, and there is no tenant to match against. The narrowing
// holds in the other direction, because a reviewer bound to one tenant keeps
// deciding only that tenant's requests.
func holdsGovernance(ctx context.Context, caller, cluster, namespace string) bool {
	user := callerUser(ctx, caller)
	if user == nil {
		return false
	}

	scope, err := memberScope(ctx, cluster, namespace)
	if err != nil {
		return false
	}
	tenant, project := scope.Tenant, scope.Project
	if tenant == "" && project == "" {
		// A namespace the platform does not own has no tenant to decide for it; the
		// request is not one this rule can place, so it is not decidable by this
		// rule either.
		return false
	}

	for _, binding := range user.Spec.ScopeBindings {
		switch binding.ScopeType {
		case userv1.TenantScope:
			if tenant != "" && binding.ScopeName == tenant {
				return true
			}
		case userv1.ProjectScope:
			if project != "" && binding.ScopeName == project {
				return true
			}
		case userv1.PlatformScope:
			// A reviewer bound at platform scope decides the platform's queue; any
			// other platform binding is a platform administrator's, which the
			// catalogue keeps out of a tenant's decisions.
			if binding.Role == constants.Reviewer {
				return true
			}
		}
	}

	return false
}

// submittableTools is the subset of the requested tools an authorization may
// carry. It mirrors the controller's own rule so that the two cannot disagree
// about whether a request could ever become an authorization.
func submittableTools(tools []appv1.ToolName) []appv1.ToolName {
	out := make([]appv1.ToolName, 0, len(tools))
	for _, tool := range tools {
		if permission.IsAuthorizable(tool) {
			out = append(out, tool)
		}
	}
	return out
}

// userName reads the User object the console's authentication named.
//
// A missing User is not an error the caller should see: an identity that is not a
// platform User (the platform's own ServiceAccount, for one) simply has no tenant
// membership, and the visibility rule answers for it either way.
func userName(user *userv1.User) string {
	if user == nil {
		return ""
	}
	return user.Name
}

// callerUser reads the caller's own User object, and answers nil when it is not a
// platform User at all.
func callerUser(ctx context.Context, name string) *userv1.User {
	if name == "" {
		return nil
	}
	cli, err := pivot()
	if err != nil {
		return nil
	}
	user := &userv1.User{}
	if err := cli.Cache().Get(ctx, client.ObjectKey{Name: name}, user); err != nil {
		return nil
	}
	return user
}

// tenantOfRequest names the tenant a request belongs to, read from the
// request's own namespace.
//
// It is the namespace's ownership label rather than the session's group: the
// request lives in the namespace it was filed in, and that label is what the
// platform's tenancy is written in.
func tenantOfRequest(ctx context.Context, request *appv1.PermissionRequest) string {
	cli, err := pivot()
	if err != nil {
		return ""
	}
	namespace := &corev1.Namespace{}
	if err := cli.Cache().Get(ctx, client.ObjectKey{Name: request.Namespace}, namespace); err != nil {
		return ""
	}
	tenant, _ := ownership.TenantOf(namespace)
	return tenant
}

// ownsRequest checks the owner of the exact session that filed the request.
func ownsRequest(ctx context.Context, caller string, request *appv1.PermissionRequest) bool {
	cli, err := pivot()
	if err != nil {
		return false
	}
	session := &appv1.AgentSession{}
	key := client.ObjectKey{Namespace: request.Spec.SessionRef.Namespace, Name: request.Spec.SessionRef.Name}
	if err := cli.Cache().Get(ctx, key, session); err != nil {
		return false
	}
	// A name reused by a different session is a different session: the UID in
	// the reference is what the request was filed against.
	if string(session.UID) != request.Spec.SessionRef.UID {
		return false
	}
	return session.Spec.Owner.User == caller
}

const (
	readNone     = "none"
	readApprove  = "approve"
	readEscalate = "escalate"
	readReview   = "review"
)

var checkReadAccess = ownerCanReadRequest

// A private request cannot be opened using generic permissionrequests RBAC.
// The session reference includes its UID to prevent transfer across recreation.
func readAudience(ctx context.Context, caller string, r *appv1.PermissionRequest) (owner bool, visible bool, why string) {
	if caller == "" || r.Spec.SessionRef.UID == "" || r.Spec.SessionRef.Namespace != r.Namespace {
		return false, false, "invalid session reference"
	}
	if ownsRequest(ctx, caller, r) {
		return true, true, ""
	}
	if !requestregistry.ReadEscalated(r) || caller == r.Status.Requester {
		return false, false, "only the session owner may see this request"
	}
	session, err := sessionOfRef(ctx, r.Spec.SessionRef)
	if err != nil || session.Spec.Owner.User != r.Status.Requester {
		return false, false, "the session identity changed"
	}
	if can, reason := grantsRequest(ctx, caller, sessionScopeCluster(session), r); !can {
		return false, false, reason
	}
	return false, true, ""
}

// The owner must explicitly choose escalation. A failure to evaluate access
// (for example an unavailable cluster) is never an instruction to share.
func readOwnerAllowed(ctx context.Context, r *appv1.PermissionRequest) (bool, error) {
	session, err := sessionOfRef(ctx, r.Spec.SessionRef)
	if err != nil {
		return false, err
	}
	if session.DeletionTimestamp != nil || session.Status.Phase != appv1.SessionPhaseReady || session.Status.ExpiresAt == nil || !time.Now().Before(session.Status.ExpiresAt.Time) ||
		session.Spec.Owner.User == "" || (r.Status.Requester != "" && r.Status.Requester != session.Spec.Owner.User) {
		return false, fmt.Errorf("the session owner or lifetime has changed")
	}
	if !sessionHasTool(*session, appv1.ToolRequestPermission) {
		return false, fmt.Errorf("the session can no longer request permission")
	}
	for _, t := range r.Spec.Tools {
		if !sessionHasTool(*session, t) || !permission.IsAuthorizable(t) {
			return false, fmt.Errorf("the requested tool %s is no longer available", t)
		}
	}
	if err := validatePermissionRequestBoundary(ctx, session, &permissionRequestSubmission{
		Namespaces: r.Spec.Namespaces, Target: r.Spec.Target, Tools: r.Spec.Tools,
	}); err != nil {
		return false, err
	}
	return checkReadAccess(ctx, session, r)
}

func readRequestView(ctx context.Context, caller string, request *appv1.PermissionRequest) requestView {
	owner, visible, why := readAudience(ctx, caller, request)
	view := requestView{Access: VisibilityNone.String(), DecisionAction: readNone, Why: why}
	if !visible {
		return view
	}
	view.Request = *request
	view.Escalated = requestregistry.ReadEscalated(request)
	view.Tenant = tenantOfRequest(ctx, request)
	view.Access = VisibilityReadOnly.String()
	if request.Status.Phase != "" && request.Status.Phase != appv1.PermissionRequestPhasePending {
		return view
	}
	if deadline := requestregistry.PermissionRequestDeadline(request); deadline != nil && !time.Now().Before(*deadline) {
		view.Why = "the permission request has expired"
		return view
	}
	if requestregistry.ReadApproved(request, request.Status.Requester) {
		view.Why = "the authorization is being prepared"
		return view
	}
	if owner {
		if requestregistry.ReadEscalated(request) {
			view.Why = "the owner requested a review by an administrator"
			return view
		}
		allowed, err := readOwnerAllowed(ctx, request)
		if err != nil {
			view.Why = err.Error()
			return view
		}
		view.DecisionAction = readApprove
		if !allowed {
			view.DecisionAction = readEscalate
		}
	} else {
		view.DecisionAction = readReview
	}
	view.Access = VisibilityDecide.String()
	view.Decidable = true
	return view
}
