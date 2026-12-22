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

// Package permissionrequest decides the permission requests a session submits.
//
// The API writes the approval ledger and nothing else; this controller reads the
// ledger and advances the phase, because the rules that count approvals and that
// recognise a request already covered are the platform's and two copies of them
// would eventually disagree. An approval therefore produces an AgentPermission
// here, with the request's scope narrowed to what an authorization may express.
package permissionrequest

import (
	"context"
	"fmt"
	"reflect"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

const (
	// GrantPrefix names the authorization an approved request produces. The
	// request's name follows it, so approving one request cannot produce two
	// authorizations however many times the controller runs.
	GrantPrefix = "grant-"

	// coveredMessage is what an approver reads when a request needed no decision:
	// the scope it asked for is already in force.
	coveredMessage = "已被既有授权覆盖，复用授权 %s"

	// expiredMessage is what a requester reads when the request's TTL ran out
	// before anybody decided it.
	expiredMessage = "the request expired before it was decided"

	// abandonedMessage is what a requester reads when the session that asked is
	// gone: a request nobody can act on is expired rather than pending forever.
	abandonedMessage = "the session that asked no longer exists, so the request cannot be granted"

	// unobservedGroupRequeue is how long a request waits for its group's
	// environment to be observed before looking again. Nothing else enqueues a
	// request when a group's status changes, so the wait has to be its own.
	unobservedGroupRequeue = 10 * time.Second

	// unobservedGroupMessage is what a reviewer reads while the group's
	// environment is not recorded yet. It says the bar is not decided rather
	// than saying it is zero.
	unobservedGroupMessage = "资源组的环境尚未被观测到，审批人数无法确定；组控制器记录后会重新评估"
)

//+kubebuilder:rbac:groups=app.kubecube.io,resources=permissionrequests,verbs=get;list;watch;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=permissionrequests/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=agentpermissions,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=app.kubecube.io,resources=agentpermissions/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=agentsessions,verbs=get;list;watch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=resourcegroups,verbs=get;list;watch

// Reconciler decides one permission request.
type Reconciler struct {
	client.Client

	// Now is the clock the request's TTL is compared against. A nil one means
	// time.Now.
	Now func() time.Time
}

// Reconcile advances one request as far as the rules allow.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	request := &appv1.PermissionRequest{}
	if err := r.Get(ctx, req.NamespacedName, request); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if request.DeletionTimestamp != nil {
		return ctrl.Result{}, nil
	}
	if terminal(request.Status.Phase) {
		return ctrl.Result{}, nil
	}

	session, err := r.sessionOf(ctx, request)
	if err != nil {
		return ctrl.Result{}, err
	}

	// The session is what a request means: without it there is nobody to grant
	// anything to, and the request expires rather than waits for a session that
	// will never come back. A name reused by a new session does not count,
	// which is why the reference carries a UID.
	if session == nil {
		return ctrl.Result{}, r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
			status.Phase = appv1.PermissionRequestPhaseExpired
			status.Message = abandonedMessage
		})
	}

	group := r.groupOf(ctx, session)
	environment, observed := groupEnvironment(group)

	// The bar is what a reviewer is asked for. A group whose environment has not
	// been observed yet is not a production group: the bar derived from it would
	// be a guess, and a dev request held at production's two reviewers is one
	// nobody will ever approve, because dev asks for nobody and so no approval
	// will ever come to move it. The record waits rather than deciding on a
	// guess, and the wait is bounded because the group controller writes that
	// field on its own resync.
	if !observed {
		// Pending with an explicit reason rather than an empty bar: a reviewer
		// reading zero approvers would take it for "nobody has to approve this",
		// which is the opposite of what an unobserved group means.
		if err := r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
			status.Requester = session.Spec.Owner.User
			status.Phase = appv1.PermissionRequestPhasePending
			status.Message = unobservedGroupMessage
		}); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: unobservedGroupRequeue}, nil
	}

	approval := resourcegroup.ApprovalFor(environment)

	now := r.now()

	// A request covered by an authorization already in force needs no decision.
	// The approval path is the fallback rather than the first answer: asking a
	// person about scope the platform already allows is a decision that would not
	// change anything.
	covered, err := r.coveredBy(ctx, request, session)
	if err != nil {
		return ctrl.Result{}, err
	}

	switch {
	case covered != nil:
		return ctrl.Result{}, r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
			status.Requester = session.Spec.Owner.User
			status.RequiredApprovers = approval.Approvers
			status.Phase = appv1.PermissionRequestPhaseApproved
			status.Message = fmt.Sprintf(coveredMessage, covered.Name)
			status.GrantRef = objectRefOf(covered)
			// TODO(audit): send audit.ApprovePermissionRequest here once the
			// controller has an audit handler; the human API already records the
			// manual decisions, and this one is the platform's own.
		})

	case expired(request, now):
		return ctrl.Result{}, r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
			status.Requester = session.Spec.Owner.User
			status.RequiredApprovers = approval.Approvers
			status.Phase = appv1.PermissionRequestPhaseExpired
			status.Message = expiredMessage
		})
	}

	approvers := countedApprovers(request.Status.Approvals, request.Status.Requester, approval.Separated)
	if len(approvers) < approval.Approvers {
		// Still under review: the identity fields are still worth recording, so a
		// reviewer can see who asked and how many people the request needs.
		return ctrl.Result{}, r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
			status.Requester = session.Spec.Owner.User
			status.RequiredApprovers = approval.Approvers
			status.Phase = appv1.PermissionRequestPhasePending
		})
	}

	grant, err := r.grantFor(ctx, request, session)
	if err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
		status.Requester = session.Spec.Owner.User
		status.RequiredApprovers = approval.Approvers
		status.Phase = appv1.PermissionRequestPhaseApproved
		status.GrantRef = objectRefOf(grant)
		if approval.Approvers == 0 {
			status.Message = "this environment needs no approval, and the authorization was created"
			return
		}
		status.Message = fmt.Sprintf("approved by %d reviewer(s) other than the requester", len(approvers))
		// TODO(audit): send audit.ApprovePermissionRequest here once the controller
		// has an audit handler.
	})
}

// sessionOf reads the session a request names. It answers nil, nil when the
// session is gone or has been replaced by a different object under the same name.
func (r *Reconciler) sessionOf(ctx context.Context, request *appv1.PermissionRequest) (*appv1.AgentSession, error) {
	ref := request.Spec.SessionRef
	session := &appv1.AgentSession{}
	key := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	switch err := r.Get(ctx, key, session); {
	case err == nil:
	case apierrors.IsNotFound(err):
		return nil, nil
	default:
		return nil, err
	}

	if ref.UID != "" && string(session.UID) != ref.UID {
		return nil, nil
	}
	// A session that has ended cannot ask for anything, and a request it left
	// pending is one nobody can act on: it is retired rather than left waiting.
	switch session.Status.Phase {
	case appv1.SessionPhaseExpired, appv1.SessionPhaseRevoked:
		return nil, nil
	}
	if session.DeletionTimestamp != nil {
		return nil, nil
	}
	return session, nil
}

// now is the clock the request's TTL is compared against.
func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// groupOf reads the group a session is scoped to. A group that cannot be read is
// answered as no group, which takes production's approval count: a request is
// never made easier to approve by a read failure.
func (r *Reconciler) groupOf(ctx context.Context, session *appv1.AgentSession) *appv1.ResourceGroup {
	ref := session.Spec.GroupRef
	group := &appv1.ResourceGroup{}
	key := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	if err := r.Get(ctx, key, group); err != nil {
		return nil
	}
	if ref.UID != "" && group.UID != "" && string(group.UID) != ref.UID {
		return nil
	}
	return group
}

// groupEnvironment reads where a group sits. It is what raises the approval bar.
//
// Its second answer says whether the group recorded one. A group that could not
// be read, or one whose controller has not observed it yet, is not answered as
// production: the caller waits instead. Production's bar is the strictest one,
// so asserting it is never unsafe - but a dev request decided at it is never
// approved either, and an approval is the only event that moves a request.
func groupEnvironment(group *appv1.ResourceGroup) (appv1.Environment, bool) {
	if group == nil || group.Status.Environment == "" {
		return "", false
	}
	return group.Status.Environment, true
}

// coveredBy answers the authorization already in force that covers this request,
// if one does.
//
// Coverage is asked of permission.Absorb, which is the same relation the console
// shows as "absorbed": one implementation, so a request the list says is covered
// is one this rule auto-approves.
func (r *Reconciler) coveredBy(ctx context.Context, request *appv1.PermissionRequest, session *appv1.AgentSession) (*appv1.AgentPermission, error) {
	requestScope, err := permission.ScopeOf(appv1.AgentPermissionSpec{
		Namespaces: request.Spec.Namespaces,
		Target:     request.Spec.Target,
	})
	if err != nil {
		// A requested scope that cannot be read names nothing that could be
		// covered; it is left to a reviewer rather than approved by accident.
		return nil, nil
	}

	list := &appv1.AgentPermissionList{}
	if err := r.List(ctx, list, client.InNamespace(request.Namespace)); err != nil {
		return nil, err
	}

	candidates := make(map[string]*appv1.AgentPermission, len(list.Items))
	grants := make([]permission.Grant, 0, len(list.Items)+1)
	for i := range list.Items {
		grant := &list.Items[i]
		if !inForceFor(grant, session) {
			continue
		}
		scope, err := permission.ScopeOf(grant.Spec)
		if err != nil {
			continue
		}
		candidates[grant.Name] = grant
		grants = append(grants, permission.Grant{
			Name:   grant.Name,
			Effect: grant.Spec.Effect,
			Scope:  scope,
			Tools:  grant.Spec.Tools,
		})
	}

	candidate := permission.Grant{
		Name:   request.Name,
		Effect: appv1.PermissionEffectAllow,
		Scope:  requestScope,
		Tools:  request.Spec.Tools,
	}
	_, absorbed := permission.Absorb(append(grants, candidate))
	for _, entry := range absorbed {
		if entry.Grant.Name != request.Name {
			continue
		}
		coverer, ok := candidates[entry.CoveredBy]
		if !ok {
			return nil, nil
		}
		return coverer, nil
	}
	return nil, nil
}

// inForceFor reports whether an authorization applies to this session now.
//
// It is the loader's rule repeated in miniature: a baseline belongs to the
// session's group, a session authorization belongs to the session, and both have
// to be Active. The decision reads the same facts, so an authorization this rule
// skips is one the decision would skip.
func inForceFor(grant *appv1.AgentPermission, session *appv1.AgentSession) bool {
	if grant.DeletionTimestamp != nil {
		return false
	}
	if grant.Status.Phase != "" && grant.Status.Phase != appv1.PermissionPhaseActive {
		return false
	}
	if grant.Spec.Effect != appv1.PermissionEffectAllow {
		return false
	}
	switch grant.Spec.Source {
	case appv1.PermissionSourceBaseline:
		return grant.Spec.GroupRef != nil && grant.Spec.GroupRef.UID == session.Spec.GroupRef.UID
	case appv1.PermissionSourceManual, appv1.PermissionSourceRequest, "":
		return grant.Spec.SessionRef != nil && grant.Spec.SessionRef.UID == string(session.UID)
	default:
		return false
	}
}

// grantFor creates the authorization an approved request produces, or answers the
// one a previous pass already created.
func (r *Reconciler) grantFor(ctx context.Context, request *appv1.PermissionRequest, session *appv1.AgentSession) (*appv1.AgentPermission, error) {
	tools := authorizableSubset(request.Spec.Tools)
	if len(tools) == 0 {
		return nil, fmt.Errorf("the request %s/%s names no tool an authorization may grant", request.Namespace, request.Name)
	}

	ttl := grantTTL(request, session, r.now())
	grant := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GrantName(request.Name),
			Namespace: request.Namespace,
			Labels:    map[string]string{requestLabelSessionUID: string(session.UID)},
		},
		Spec: appv1.AgentPermissionSpec{
			Cluster: session.Spec.GroupRef.Cluster,
			SessionRef: &appv1.ObjectRef{
				Namespace: session.Namespace,
				Name:      session.Name,
				UID:       string(session.UID),
			},
			Namespaces: request.Spec.Namespaces,
			Target:     request.Spec.Target,
			Tools:      tools,
			Effect:     appv1.PermissionEffectAllow,
			TTL:        ttl,
			Source:     appv1.PermissionSourceRequest,
		},
	}

	if err := r.Create(ctx, grant); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return nil, err
		}
		// The name is deterministic, so an existing object is the grant this
		// request produced before. It is reused rather than replaced: a grant a
		// reviewer can already see is not recreated under them.
		existing := &appv1.AgentPermission{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(grant), existing); err != nil {
			return nil, err
		}
		return existing, nil
	}

	clog.Info("permissionrequest: created the authorization %s for request %s/%s", grant.Name, request.Namespace, request.Name)
	return grant, nil
}

// authorizableSubset narrows a request's tools to the ones an authorization may
// name.
//
// The API refuses a request that names a write tool, and this filter is the second
// guard: what a grant carries is what a decision reads, so a tool that slipped
// past validation still cannot become an authorization.
func authorizableSubset(tools []appv1.ToolName) []appv1.ToolName {
	out := make([]appv1.ToolName, 0, len(tools))
	for _, tool := range tools {
		if permission.IsAuthorizable(tool) {
			out = append(out, tool)
		}
	}
	return out
}

// grantTTL is how long an approval lasts: no longer than the request asked for and
// no longer than the session it belongs to.
func grantTTL(request *appv1.PermissionRequest, session *appv1.AgentSession, now time.Time) *metav1.Duration {
	var shortest time.Duration

	consider := func(candidate time.Duration) {
		if candidate <= 0 {
			return
		}
		if shortest == 0 || candidate < shortest {
			shortest = candidate
		}
	}

	if request.Spec.TTL != nil {
		consider(request.Spec.TTL.Duration)
	}
	if session.Status.ExpiresAt != nil {
		consider(session.Status.ExpiresAt.Sub(now))
	}

	if shortest <= 0 {
		return nil
	}
	return &metav1.Duration{Duration: shortest}
}

// writeStatus writes a request's status and wakes the waiters of this process.
//
// The write is a compare-and-return rather than a blind update: a status the pass
// did not change is not written, so a reconcile that has nothing to say does not
// bump the resource version under a reviewer's console. The notification is an
// accelerator only; a missed one costs a poll interval.
func (r *Reconciler) writeStatus(ctx context.Context, request *appv1.PermissionRequest, mutate func(*appv1.PermissionRequestStatus)) error {
	key := client.ObjectKeyFromObject(request)
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &appv1.PermissionRequest{}
		if err := r.Get(ctx, key, latest); err != nil {
			return client.IgnoreNotFound(err)
		}

		before := latest.Status
		status := latest.Status
		if status.Phase == "" {
			status.Phase = appv1.PermissionRequestPhasePending
		}
		mutate(&status)
		status.ObservedGeneration = latest.Generation
		if reflect.DeepEqual(before, status) {
			return nil
		}

		latest.Status = status
		return r.Status().Update(ctx, latest)
	})
	if err != nil {
		return err
	}
	requestregistry.Notify(key.Name)
	return nil
}

// terminal reports whether a phase is one the request does not leave.
func terminal(phase appv1.PermissionRequestPhase) bool {
	switch phase {
	case appv1.PermissionRequestPhaseApproved,
		appv1.PermissionRequestPhaseRejected,
		appv1.PermissionRequestPhaseCancelled,
		appv1.PermissionRequestPhaseExpired:
		return true
	default:
		return false
	}
}

// expired reports whether the request's TTL has run out.
func expired(request *appv1.PermissionRequest, now time.Time) bool {
	if request.Spec.TTL == nil || request.Spec.TTL.Duration <= 0 {
		return false
	}
	// A record whose creation time is missing cannot be aged: the age is measured
	// from that timestamp, and a zero one would make every such request look
	// ancient.
	if request.CreationTimestamp.IsZero() {
		return false
	}
	return !now.Before(request.CreationTimestamp.Add(request.Spec.TTL.Duration))
}

// countedApprovers is the people whose approval counts, which is not the same as
// the approvals recorded: one person deciding twice is one decision, and in an
// environment that separates duties the requester is not an approver at all.
func countedApprovers(records []appv1.ApprovalRecord, requester string, separated bool) []string {
	seen := make(map[string]bool, len(records))
	out := make([]string, 0, len(records))
	for _, record := range records {
		if record.User == "" || seen[record.User] {
			continue
		}
		if separated && record.User == requester {
			continue
		}
		seen[record.User] = true
		out = append(out, record.User)
	}
	return out
}

// objectRefOf is one authorization as the request records it.
func objectRefOf(grant *appv1.AgentPermission) *appv1.ObjectRef {
	return &appv1.ObjectRef{
		Namespace: grant.Namespace,
		Name:      grant.Name,
		UID:       string(grant.UID),
	}
}

// GrantName is the one name an approval's authorization carries.
func GrantName(requestName string) string {
	return GrantPrefix + requestName
}

// requestLabelSessionUID marks the authorization with the session it was granted
// to, so the console can list a session's grants without reading their specs.
const requestLabelSessionUID = "kubecube.io/session-uid"

// permissionToRequests maps one authorization to the pending requests of its
// namespace, because a wider authorization appearing can make one of them
// already covered.
func (r *Reconciler) permissionToRequests(_ context.Context, obj client.Object) []reconcile.Request {
	grant, ok := obj.(*appv1.AgentPermission)
	if !ok || grant.Namespace == "" {
		return nil
	}

	// A wider authorization appearing can make a pending request already covered,
	// so the pending requests of the same namespace are asked again.
	list := &appv1.PermissionRequestList{}
	if err := r.List(context.Background(), list, client.InNamespace(grant.Namespace)); err != nil {
		return nil
	}
	out := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		request := &list.Items[i]
		switch request.Status.Phase {
		case appv1.PermissionRequestPhasePending, "":
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(request)})
		}
	}
	return out
}

// sessionToRequests maps a session change to the requests it owns, so a session
// that ended is noticed by the requests it left behind.
func (r *Reconciler) sessionToRequests(_ context.Context, obj client.Object) []reconcile.Request {
	session, ok := obj.(*appv1.AgentSession)
	if !ok || session.Namespace == "" {
		return nil
	}

	list := &appv1.PermissionRequestList{}
	if err := r.List(context.Background(), list, client.InNamespace(session.Namespace)); err != nil {
		return nil
	}
	out := make([]reconcile.Request, 0)
	for i := range list.Items {
		request := &list.Items[i]
		if request.Spec.SessionRef.Name != session.Name {
			continue
		}
		out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(request)})
	}
	return out
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager, _ *options.Options) error {
	r := &Reconciler{Client: mgr.GetClient()}

	return ctrl.NewControllerManagedBy(mgr).
		For(&appv1.PermissionRequest{}).
		// An authorization appearing can make a pending request already covered.
		Watches(&appv1.AgentPermission{}, handler.EnqueueRequestsFromMapFunc(r.permissionToRequests)).
		// A session ending retires the requests it left pending.
		Watches(&appv1.AgentSession{}, handler.EnqueueRequestsFromMapFunc(r.sessionToRequests)).
		Complete(r)
}
