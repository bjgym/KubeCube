/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package agent

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// Visibility is how one person stands in relation to one permission request.
//
// The console needs three answers, not two. "Can I decide this?" and "Can I see
// this at all?" are different questions, and a platform administrator who can see
// that a tenant's request is stuck is useful while still being the wrong person to
// approve it. Collapsing the two is what made the previous list refuse platform
// administrators with a 403 on the whole page.
type Visibility int

const (
	// VisibilityNone means the caller has no business with this request.
	VisibilityNone Visibility = iota
	// VisibilityReadOnly means the caller may see the request but must not decide
	// it: a platform administrator's view, or the owner watching their own
	// session's request progress.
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

// requestView is one request as a caller may see it: the object, how they stand
// in relation to it, and the tenant it belongs to, which is the fact a platform
// administrator needs in order to route it to somebody who can decide it.
type requestView struct {
	Request   appv1.PermissionRequest `json:"request"`
	Access    string                  `json:"access"`
	Tenant    string                  `json:"tenant,omitempty"`
	Decidable bool                    `json:"decidable"`
	Why       string                  `json:"why,omitempty"`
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
//     authorization catalogue says by declaring the agent management items at
//     tenant and project level only. Without this a platform administrator, who
//     holds every verb on every agent object because that is how a break-glass
//     operator runs the platform, would read as "may decide" everywhere and the
//     approval would collapse back into "whoever can edit anything can approve
//     anything".
//   - the caller must pass the RBAC boundary of the operation a decision actually
//     performs: writing the request's status. That boundary is what a reviewer
//     holds and what an unrelated caller does not, so it is the one the ledger
//     write needs; asking for `create` on `agentpermissions` instead would
//     require a permission the reviewer role deliberately does not carry.
func grantsRequest(ctx context.Context, caller string, request *appv1.PermissionRequest) (bool, string) {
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
		if !holdsGovernance(ctx, caller, namespace) {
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
		if err := checkAuthorize(ctx, constants.LocalCluster, caller, attrs); err != nil {
			return false, fmt.Sprintf("you cannot record a decision in %s: %v", namespace, err)
		}
	}

	return true, ""
}

// holdsGovernance reports whether the caller governs the scope that owns one
// namespace.
//
// Two kinds of binding answer yes, and the role on each is what distinguishes
// them:
//
//   - an administrator binding on the namespace's tenant or project: the tenant
//     administrator decides its tenant's requests, and the project administrator
//     decides its project's;
//   - a reviewer binding, which decides requests without administering anything
//     else. The reviewer role carries the request queue and nothing more, so it
//     has to be named here: a reviewer is often bound at platform scope, where
//     there is no tenant to match against, and asking only about administrator
//     bindings would leave every reviewer unable to decide anything.
//
// A platform-administrator binding is deliberately not one of them. It
// administers the platform rather than the tenants inside it, and the
// authorization catalogue says the same thing by declaring the agent management
// items at tenant and project level only. The RBAC fan-out gives a platform
// administrator every verb so that it can run the platform at all, which is
// exactly why that permission cannot be the test here.
func holdsGovernance(ctx context.Context, caller, namespace string) bool {
	user := callerUser(ctx, caller)
	if user == nil {
		return false
	}

	tenant, project := scopeOfNamespace(ctx, namespace)
	if tenant == "" && project == "" {
		// A namespace the platform does not own has no tenant to decide for it; the
		// request is not one this rule can place, so it is not decidable by this
		// rule either.
		return false
	}

	for _, binding := range user.Spec.ScopeBindings {
		if binding.Role == constants.Reviewer {
			continue
		}
		switch binding.ScopeType {
		case userv1.TenantScope:
			if tenant != "" && binding.ScopeName == tenant {
				return true
			}
		case userv1.ProjectScope:
			if project != "" && binding.ScopeName == project {
				return true
			}
		}
	}

	return hasReviewerBinding(user)
}

// hasReviewerBinding reports whether the caller holds a reviewer binding.
//
// A reviewer decides requests; the binding's scope is where they are needed
// rather than which tenant they answer for, because the platform binds reviewers
// at its own scope so that one queue serves every tenant. The RBAC boundary is
// what bounds the answer: the reviewer role grants the request queue and nothing
// else, and `grantsRequest` still asks it per namespace.
func hasReviewerBinding(user *userv1.User) bool {
	if user == nil {
		return false
	}
	for _, binding := range user.Spec.ScopeBindings {
		if binding.Role == constants.Reviewer {
			return true
		}
	}
	return false
}

// scopeOfNamespace reads the tenant and the project a namespace belongs to.
func scopeOfNamespace(ctx context.Context, namespace string) (tenant, project string) {
	cli, err := pivot()
	if err != nil {
		return "", ""
	}
	ns := &corev1.Namespace{}
	if err := cli.Cache().Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return "", ""
	}
	tenant, _ = ownership.TenantOf(ns)
	project, _ = ownership.ProjectOf(ns)
	return tenant, project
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

// isPlatformAdmin answers whether the caller is a platform administrator.
func isPlatformAdmin(ctx context.Context, caller string) bool {
	user := callerUser(ctx, caller)
	if user == nil {
		return false
	}
	return userv1.IsPlatformAdmin(user)
}

// ownsRequest answers whether the caller owns the session that filed the request.
//
// The owner is the person the AI acts for, so the request's progress is theirs to
// watch. It is deliberately not "may decide": the owner approving their own
// request is the recursion the ledger rule exists to prevent.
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

// visibilityOf answers how one caller stands in relation to one request.
//
// The rule, strongest answer first:
//
//  1. a caller who may grant the requested scope may decide it;
//  2. a platform administrator may see it — every request is stuck somewhere
//     until somebody decides it, and the platform's operator is the person who
//     has to know that — but deciding stays with the tenant;
//  3. the session's owner may watch their own request progress;
//  4. everybody else may not see it at all.
func visibilityOf(ctx context.Context, caller string, request *appv1.PermissionRequest) (Visibility, string) {
	can, why := grantsRequest(ctx, caller, request)
	if can {
		return VisibilityDecide, ""
	}

	// A request nobody could ever decide is not made decidable just because the
	// caller happens to be an administrator; the reason travels with the row so
	// the console can explain why it cannot be decided.
	if isPlatformAdmin(ctx, caller) {
		return VisibilityReadOnly, why
	}
	if ownsRequest(ctx, caller, request) {
		return VisibilityReadOnly, why
	}
	return VisibilityNone, why
}
