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
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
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

	// unobservedScopeRequeue is how long a tenant or project request waits for
	// its scope's namespace set to be observable. The scope object's labels are
	// already readable when it exists, so this is the wait for its namespaces
	// and is short.
	unobservedScopeRequeue = 10 * time.Second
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

	// ScopeFacts reads the live boundary and environment of a tenant or project
	// scope. A nil one reads the platform's own objects, which is what
	// production runs with; a test supplies a fixture so the decision's shape
	// needs no cluster.
	ScopeFacts ScopeFactsFunc
}

// ScopeFacts is what a tenant or project session's scope resolves to: the
// namespaces the scope owns, and where it sits.
//
// Both halves are needed together. The namespaces are the boundary a temporary
// read grant must not leave, and the environment is the bar a reviewer is asked
// for; reading them apart would let a record be decided at one and checked
// against the other.
type ScopeFacts struct {
	Namespaces  []string
	Environment appv1.Environment
}

// ScopeFactsFunc reads the facts of one tenant or project scope.
type ScopeFactsFunc func(ctx context.Context, session *appv1.AgentSession) (ScopeFacts, error)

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

	deadline := requestregistry.PermissionRequestDeadline(request)
	if deadline != nil && !r.now().Before(*deadline) {
		return ctrl.Result{}, r.expire(ctx, request, session)
	}

	// The bar is what a reviewer is asked for, and it is read from the scope the
	// session is really bound to rather than from its legacy groupRef. A
	// resource-group session reads it from its group's environment. A tenant or
	// project session has no group at all, so a groupRef-shaped read would answer
	// "no group" forever and hold every such request Pending; instead the bar
	// comes from the environment of the object the session is scoped to, and the
	// requested namespaces have to stay inside that scope. A pass that cannot
	// read that yet holds the record with an explicit reason instead of deciding
	// at a guessed bar.
	approval, held, err := r.approvalFor(ctx, request, session)
	if err != nil {
		return ctrl.Result{}, err
	}
	if held != nil {
		return r.holdRequest(ctx, request, session, held)
	}

	// A request covered by an authorization already in force needs no decision.
	// The approval path is the fallback rather than the first answer: asking a
	// person about scope the platform already allows is a decision that would not
	// change anything.
	covered, err := r.coveredBy(ctx, request, session)
	if err != nil {
		return ctrl.Result{}, err
	}

	// Looking up the scope and matching grants may have crossed the deadline.
	now := r.now()
	if deadline != nil && !now.Before(*deadline) {
		return ctrl.Result{}, r.expire(ctx, request, session)
	}
	if covered != nil {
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
	}

	// The requester is the session's owner, read from the session rather than
	// from the record. The record's own field is written by this pass, so on a
	// first reconcile it is still empty; counting against an empty requester
	// would let the requester's own approval count as somebody else's, which
	// silently lowers every staging and production bar by one.
	requester := requesterOf(request, session)

	approvers := countedApprovers(request.Status.Approvals, requester, approval.Separated)
	if len(approvers) < approval.Approvers {
		// Still under review: the identity fields are still worth recording, so a
		// reviewer can see who asked and how many people the request needs.
		if err := r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
			status.Requester = session.Spec.Owner.User
			status.RequiredApprovers = approval.Approvers
			status.Phase = appv1.PermissionRequestPhasePending
		}); err != nil {
			return ctrl.Result{}, err
		}
		return r.pendingResult(request, 0), nil
	}

	grant, err := r.grantFor(ctx, request, session, now)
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

// hold is what a pass does instead of deciding: it names the phase to write, the
// message a reviewer reads, and how soon the record is looked at again.
//
// A zero requeue is a terminal decision: nothing will change it, and the pass is
// ending the request rather than waiting for a fact that may arrive.
type hold struct {
	phase   appv1.PermissionRequestPhase
	message string
	requeue time.Duration
}

// approvalFor reads the bar this request is held at, from the scope the session
// is really bound to.
//
// The scope decides how the bar is read, because the two kinds of session record
// their environment in different places:
//
//   - a resource-group session reads it from its group's observed environment,
//     which the group controller derives from where the group lives;
//   - a tenant or project session has no group at all, and its environment is
//     read from the scope object's own labels. It never falls back to a group
//     reference the session does not carry.
//
// The second answer is a decision to make instead of an approval: a scope that
// cannot be read yet holds the request rather than deciding it at a guessed bar,
// and a request that names a namespace outside its scope is ended rather than
// waited on, because waiting cannot bring a temporary read grant inside a
// boundary the platform will never grant.
func (r *Reconciler) approvalFor(ctx context.Context, request *appv1.PermissionRequest, session *appv1.AgentSession) (resourcegroup.Approval, *hold, error) {
	scope, _ := session.EffectiveScope()

	switch scope.Kind {
	case appv1.SessionScopeKindResourceGroup, "":
		return r.groupApprovalFor(ctx, session)

	case appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject:
		return r.scopedApprovalFor(ctx, request, session, scope)

	default:
		return resourcegroup.Approval{}, &hold{
			phase:   appv1.PermissionRequestPhaseRejected,
			message: fmt.Sprintf("the session scope kind %q is not one the platform knows, so no bar can be read for it", scope.Kind),
		}, nil
	}
}

// groupApprovalFor is the resource-group bar: the group's observed environment.
//
// A group whose environment has not been observed yet is not a production group:
// the bar derived from it would be a guess, and a dev request held at
// production's two reviewers is one nobody will ever approve, because dev asks
// for nobody and so no approval will ever come to move it. The record waits
// rather than deciding on a guess, and the wait is bounded because the group
// controller writes that field on its own resync.
func (r *Reconciler) groupApprovalFor(ctx context.Context, session *appv1.AgentSession) (resourcegroup.Approval, *hold, error) {
	// A legacy session that carries neither a scope nor a group has no boundary
	// at all: there is no object whose environment could bound it, so the
	// request is ended rather than left waiting for a group that will never be
	// named.
	scope, _ := session.EffectiveScope()
	if scope.Ref.Name == "" {
		return resourcegroup.Approval{}, &hold{
			phase:   appv1.PermissionRequestPhaseRejected,
			message: "the session names no resource group, so a temporary read grant has no boundary to be held at",
		}, nil
	}

	group := r.groupOf(ctx, session)
	environment, observed := groupEnvironment(group)
	if !observed {
		// Pending with an explicit reason rather than an empty bar: a reviewer
		// reading zero approvers would take it for "nobody has to approve this",
		// which is the opposite of what an unobserved group means.
		return resourcegroup.Approval{}, &hold{
			phase:   appv1.PermissionRequestPhasePending,
			message: unobservedGroupMessage,
			requeue: unobservedGroupRequeue,
		}, nil
	}

	return resourcegroup.PermissionApprovalFor(environment), nil, nil
}

// scopedApprovalFor is the tenant or project bar, and the cross-scope boundary.
//
// It is the reason a tenant or project session needs no resource group: its
// environment is read from the scope object, and its namespace set is the live
// set that same scope logs and reads within. A request is therefore approved
// only when every namespace it names belongs to that set. A namespace outside it
// may sit in another tenant, another project or another cluster, and a temporary
// read grant must never cross that line - so the request is rejected rather
// than held, because no later observation can bring a foreign namespace inside.
func (r *Reconciler) scopedApprovalFor(ctx context.Context, request *appv1.PermissionRequest, session *appv1.AgentSession, scope appv1.SessionScope) (resourcegroup.Approval, *hold, error) {
	facts := r.ScopeFacts
	if facts == nil {
		facts = readScopeFacts
	}

	state, err := facts(ctx, session)
	if err != nil {
		// The scope could not be read, so neither its environment nor its
		// namespace set is known. The record waits rather than deciding: a read
		// failure must never widen a request, and it must never end one either.
		clog.Info("permissionrequest: the %s scope %s of session %s/%s could not be read: %v",
			scope.Kind, scope.Ref.Name, session.Namespace, session.Name, err)
		return resourcegroup.Approval{}, &hold{
			phase:   appv1.PermissionRequestPhasePending,
			message: fmt.Sprintf("the %s scope %q could not be read yet, so its environment and boundary are unknown; the request is re-evaluated", scope.Kind, scope.Ref.Name),
			requeue: unobservedScopeRequeue,
		}, nil
	}

	// A scope that resolves to no namespace is not a scope that allows
	// everything: its namespace records have not been observed yet, and a grant
	// written on that answer would name an unbounded set.
	if len(state.Namespaces) == 0 {
		return resourcegroup.Approval{}, &hold{
			phase:   appv1.PermissionRequestPhasePending,
			message: fmt.Sprintf("the %s scope %q resolves to no namespace yet, so a temporary read grant has no boundary", scope.Kind, scope.Ref.Name),
			requeue: unobservedScopeRequeue,
		}, nil
	}

	allowed := make(map[string]bool, len(state.Namespaces))
	for _, namespace := range state.Namespaces {
		allowed[namespace] = true
	}
	for _, namespace := range request.Spec.Namespaces {
		if allowed[namespace] {
			continue
		}
		return resourcegroup.Approval{}, &hold{
			phase: appv1.PermissionRequestPhaseRejected,
			message: fmt.Sprintf("the namespace %q is outside the session's %s scope %q: a temporary read grant never crosses a tenant, a project or a cluster boundary",
				namespace, scope.Kind, scope.Ref.Name),
		}, nil
	}
	for _, object := range request.Spec.Target.Objects {
		if object.Namespace == "" || allowed[object.Namespace] {
			continue
		}
		return resourcegroup.Approval{}, &hold{
			phase: appv1.PermissionRequestPhaseRejected,
			message: fmt.Sprintf("the object %s %s/%s is outside the session's %s scope %q",
				object.Kind, object.Namespace, object.Name, scope.Kind, scope.Ref.Name),
		}, nil
	}

	return resourcegroup.PermissionApprovalFor(state.Environment), nil, nil
}

// holdRequest writes a held request and answers how soon it is looked at again.
// The requester is recorded even on the way to a rejection, because a reviewer
// reads who asked before reading why the record ended.
func (r *Reconciler) holdRequest(ctx context.Context, request *appv1.PermissionRequest, session *appv1.AgentSession, held *hold) (ctrl.Result, error) {
	if err := r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
		status.Requester = session.Spec.Owner.User
		status.Phase = held.phase
		status.Message = held.message
	}); err != nil {
		return ctrl.Result{}, err
	}
	if held.phase != appv1.PermissionRequestPhasePending {
		return ctrl.Result{}, nil
	}
	return r.pendingResult(request, held.requeue), nil
}

// pendingResult wakes the controller even when nobody updates the ledger.
// Keep an earlier retry for a scope whose environment is still unknown.
func (r *Reconciler) pendingResult(request *appv1.PermissionRequest, after time.Duration) ctrl.Result {
	if deadline := requestregistry.PermissionRequestDeadline(request); deadline != nil {
		remaining := deadline.Sub(r.now())
		if remaining <= 0 {
			// A status write can outlast the TTL. A nonpositive RequeueAfter
			// alone would drop the request from the queue.
			return ctrl.Result{Requeue: true}
		}
		if after == 0 || remaining < after {
			after = remaining
		}
	}
	return ctrl.Result{RequeueAfter: after}
}

// readScopeFacts reads the live boundary and environment of a tenant or project
// scope.
//
// The namespace set comes from permission.Loader, which is the same resolver the
// session's own reads and the API's submission boundary use: a request approved
// against one set and executed against another would be a boundary with a door
// beside it. Its authorizations are passed empty because only its namespace
// resolution is being asked for.
//
// The environment is the scope object's own labels, read through the same
// derivation every other place uses, including its default to production. A
// tenant or project object that cannot be read is reported as an error so the
// caller holds the record: an unreadable scope is not a production scope, and it
// is not a dev one either.
func readScopeFacts(ctx context.Context, session *appv1.AgentSession) (ScopeFacts, error) {
	effective, _ := session.EffectiveScope()

	// Both halves below read the platform's own cluster. Without a client the
	// loader dereferences a nil manager rather than answering badly, so the
	// absence is reported as the read failure it is and the caller holds the
	// record.
	if !clients.Ready() {
		return ScopeFacts{}, fmt.Errorf("the platform's clients are not initialised, so the %s scope cannot be read", effective.Kind)
	}

	loader := permission.Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return nil, nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		return ScopeFacts{}, fmt.Errorf("resolving the %s scope: %w", effective.Kind, err)
	}
	set, ok := resolver.(permission.Set)
	if !ok {
		return ScopeFacts{}, fmt.Errorf("the %s scope resolved to no boundary", effective.Kind)
	}

	labels, err := scopeLabelsOf(ctx, effective)
	if err != nil {
		return ScopeFacts{}, err
	}

	return ScopeFacts{
		Namespaces:  set.Namespaces,
		Environment: resourcegroup.DeriveEnvironment(labels),
	}, nil
}

// scopeLabelsOf reads the labels of the tenant or project object a session is
// scoped to. The object is read by name and its identity is confirmed against
// the scope's immutable UID, because a name can be deleted and recreated and the
// new object is not this session's scope.
func scopeLabelsOf(ctx context.Context, scope appv1.SessionScope) (map[string]string, error) {
	if !clients.Ready() {
		return nil, fmt.Errorf("the platform's clients are not initialised, so the %s scope cannot be read", scope.Kind)
	}
	kube := clients.Interface().Kubernetes(constants.LocalCluster)
	if kube == nil {
		return nil, fmt.Errorf("the platform's own cluster has no client")
	}
	pivot := kube.Direct()
	if pivot == nil {
		return nil, fmt.Errorf("the platform's own cluster has no direct client")
	}

	var object metav1.Object
	switch scope.Kind {
	case appv1.SessionScopeKindTenant:
		tenant := &tenantv1.Tenant{}
		if err := pivot.Get(ctx, types.NamespacedName{Name: scope.Ref.Name}, tenant); err != nil {
			return nil, fmt.Errorf("reading the tenant %q: %w", scope.Ref.Name, err)
		}
		object = tenant
	case appv1.SessionScopeKindProject:
		project := &tenantv1.Project{}
		if err := pivot.Get(ctx, types.NamespacedName{Name: scope.Ref.Name}, project); err != nil {
			return nil, fmt.Errorf("reading the project %q: %w", scope.Ref.Name, err)
		}
		object = project
	default:
		return nil, fmt.Errorf("the scope kind %q records no environment", scope.Kind)
	}

	if scope.Ref.UID != "" && string(object.GetUID()) != scope.Ref.UID {
		return nil, fmt.Errorf("the %s %q has been replaced, and this session is bound to the object that held UID %s",
			scope.Kind, scope.Ref.Name, scope.Ref.UID)
	}
	return object.GetLabels(), nil
}

// groupOf reads the group a session is scoped to. A group that cannot be read is
// answered as no group, which takes production's approval count: a request is
// never made easier to approve by a read failure.
func (r *Reconciler) groupOf(ctx context.Context, session *appv1.AgentSession) *appv1.ResourceGroup {
	// The group is read through the effective scope, so a session that moved its
	// identity into spec.scope while an old groupRef is still present resolves
	// the same group the rest of the platform reads for it.
	effective, _ := session.EffectiveScope()
	ref := appv1.GroupRef{
		Name:      effective.Ref.Name,
		UID:       effective.Ref.UID,
		Cluster:   effective.Ref.Cluster,
		Namespace: effective.Ref.Namespace,
	}

	namespace := ref.Namespace
	if namespace == "" {
		namespace = session.Namespace
	}

	group := &appv1.ResourceGroup{}
	key := types.NamespacedName{Namespace: namespace, Name: ref.Name}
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
		// A baseline belongs to a group, so it can only be in force for a session
		// that is itself group-scoped. A tenant or project session carries no
		// groupRef, and comparing two empty UIDs would otherwise read every group
		// baseline as belonging to every such session.
		return session.Spec.GroupRef.UID != "" && grant.Spec.GroupRef != nil &&
			grant.Spec.GroupRef.UID == session.Spec.GroupRef.UID
	case appv1.PermissionSourceManual, appv1.PermissionSourceRequest, "":
		return grant.Spec.SessionRef != nil && grant.Spec.SessionRef.UID == string(session.UID)
	default:
		return false
	}
}

// grantClusterOf is the cluster an approval's authorization names.
//
// It reads the session's effective scope rather than its legacy groupRef, because
// a tenant or project session carries no group at all and a grant written with an
// empty cluster would be refused by the admission rule that every authorization
// says where its objects live. A resource-group session names its group's cluster;
// a tenant or project scope records one only when the create request carried it,
// and otherwise the platform's own cluster is named, which is where the namespace
// set the scope resolves against is read.
func grantClusterOf(session *appv1.AgentSession) (string, error) {
	scope, _ := session.EffectiveScope()

	cluster := scope.Ref.Cluster
	if cluster == "" {
		cluster = session.Spec.GroupRef.Cluster
	}

	switch scope.Kind {
	case appv1.SessionScopeKindResourceGroup, "":
		if cluster == "" {
			return "", fmt.Errorf("the session %s/%s names no cluster, so an authorization for it would name no objects",
				session.Namespace, session.Name)
		}
		return cluster, nil

	case appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject:
		if cluster == "" {
			cluster = constants.LocalCluster
		}
		return cluster, nil

	default:
		return "", fmt.Errorf("the session scope kind %q is not one the platform knows", scope.Kind)
	}
}

// grantFor creates the authorization an approved request produces, or answers the
// one a previous pass already created.
func (r *Reconciler) grantFor(ctx context.Context, request *appv1.PermissionRequest, session *appv1.AgentSession, now time.Time) (*appv1.AgentPermission, error) {
	tools := authorizableSubset(request.Spec.Tools)
	if len(tools) == 0 {
		return nil, fmt.Errorf("the request %s/%s names no tool an authorization may grant", request.Namespace, request.Name)
	}

	ttl := grantTTL(request, session, now)
	cluster, err := grantClusterOf(session)
	if err != nil {
		return nil, err
	}
	grant := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{
			Name:      GrantName(request.Name),
			Namespace: request.Namespace,
			Labels:    map[string]string{requestLabelSessionUID: string(session.UID)},
		},
		Spec: appv1.AgentPermissionSpec{
			Cluster: cluster,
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
		if latest.UID != request.UID || latest.DeletionTimestamp != nil || terminal(latest.Status.Phase) {
			return nil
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

func (r *Reconciler) expire(ctx context.Context, request *appv1.PermissionRequest, session *appv1.AgentSession) error {
	return r.writeStatus(ctx, request, func(status *appv1.PermissionRequestStatus) {
		status.Requester = session.Spec.Owner.User
		status.Phase = appv1.PermissionRequestPhaseExpired
		status.Message = expiredMessage
	})
}

// requesterOf is who asked: the session's owner.
//
// The session is the authority, not the recorded status field. The status field
// is written by this controller, so a request that has not yet been through a
// pass carries none, and a controller that counted against it would read "the
// requester approved their own request" as an approval by somebody else. The
// recorded value is used only when the session somehow names no owner, because
// then it is the only identity left.
func requesterOf(request *appv1.PermissionRequest, session *appv1.AgentSession) string {
	if session != nil && session.Spec.Owner.User != "" {
		return session.Spec.Owner.User
	}
	return request.Status.Requester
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
