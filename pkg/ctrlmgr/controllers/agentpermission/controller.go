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

// Package agentpermission keeps the baseline authorization of a group.
//
// A session does not carry a copy of its group's membership: it is granted a
// baseline authorization that names only the group, and the decision is taken
// against the group's live members. That is why the baseline stores no
// namespaces and no target: a snapshot would go stale the moment a member lost
// its label, and it would have to be re-approved to be fixed.
//
// The baseline is derived state: it exists while sessions of the group do, and
// it is Revoked rather than deleted when they are gone, so the record of what
// was allowed and when it stopped stays readable.
package agentpermission

import (
	"context"
	"reflect"
	"strings"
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
)

const (
	// BaselinePrefix names the authorization compiled for a group. The group's
	// name follows it, so one group has exactly one baseline however many
	// sessions it has had.
	BaselinePrefix = "baseline-"

	// BaselineLabel marks the object as the controller's own. A person may
	// create a Manual authorization with any name, including one that looks like
	// a baseline, and this is what keeps the two apart.
	BaselineLabel = "kubecube.io/agent-baseline"

	// PausedAnnotation records that a person stopped a group's baseline.
	//
	// The baseline's phase is derived state: it says whether a session exists,
	// not whether anybody decided anything. A revocation is the other way round.
	// Keeping the decision on the object lets the controller keep deriving the
	// phase for the cases that are its own (the group went away, the last
	// session ended) while never writing over the one case that is not.
	//
	// It is an annotation rather than a status field because the schema is
	// frozen and M0 forbids adding fields to it; the decision is metadata about
	// the record, which is exactly what an annotation carries.
	PausedAnnotation = "kubecube.io/agent-baseline-paused"
)

//+kubebuilder:rbac:groups=app.kubecube.io,resources=agentpermissions,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=app.kubecube.io,resources=agentpermissions/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=agentpermissions/finalizers,verbs=update
//+kubebuilder:rbac:groups=app.kubecube.io,resources=agentsessions,verbs=get;list;watch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=resourcegroups,verbs=get;list;watch

// Reconciler derives one group's baseline authorization from the sessions that
// need it, and keeps the phase of every other authorization current.
type Reconciler struct {
	client.Client

	// Now is the clock an authorization's TTL is compared against. A nil one
	// means time.Now, which is what production runs with; a test pins it so the
	// expiry of a grant can be observed without waiting an hour.
	Now func() time.Time
}

// Reconcile keeps one derived baseline in step with its group and its sessions,
// keeps the phase of the namespace's other authorizations current, and keeps
// the absorption marks current.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	// Absorption is a property of a set of authorizations rather than of one
	// object, so every pass rebuilds it for the namespace: a grant appearing,
	// changing or going away changes which narrower grants are reported as
	// covered, and a per-object mark would go stale on the objects nobody
	// reconciled.
	if err := r.recomputeAbsorption(ctx, req.Namespace); err != nil {
		return ctrl.Result{}, err
	}

	permission := &appv1.AgentPermission{}
	getErr := r.Get(ctx, req.NamespacedName, permission)
	switch {
	case getErr == nil:
	case apierrors.IsNotFound(getErr):
		permission = nil
	default:
		return ctrl.Result{}, getErr
	}

	groupName, derived := groupOfBaseline(req.Name)
	if !derived {
		// An authorization that is not a baseline is somebody's own: a person
		// wrote it, or an approval produced it. Its scope belongs to whoever wrote
		// it, so this controller does not derive it - but its *phase* is observed
		// state, and nothing else was observing it. An empty phase is what the
		// table used to read as "Pending" while the decision side read it as "in
		// force"; see settleScoped.
		if permission == nil || !permission.DeletionTimestamp.IsZero() {
			return ctrl.Result{}, nil
		}
		return r.settleScoped(ctx, permission)
	}

	if permission != nil && (!permission.DeletionTimestamp.IsZero() || !isDerived(permission)) {
		return ctrl.Result{}, nil
	}

	group := &appv1.ResourceGroup{}
	err := r.Get(ctx, types.NamespacedName{Namespace: req.Namespace, Name: groupName}, group)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		// The group is gone, so its baseline can allow nothing. It is Revoked
		// rather than deleted so that the record of the grant survives it.
		if permission == nil {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, r.writePhase(ctx, client.ObjectKeyFromObject(permission), appv1.PermissionPhaseRevoked, appv1.PermissionResolved{})
	}

	active, err := r.activeSessions(ctx, group)
	if err != nil {
		return ctrl.Result{}, err
	}

	if permission == nil {
		// A group with no session does not need a baseline; one arrives with the
		// first session, which is what enqueues this reconcile.
		if active == 0 {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, r.createBaseline(ctx, group)
	}

	if !sameGroup(permission, group) {
		// The group's name was reused by a new object after a delete. The
		// baseline is derived state, so it follows the UID rather than keeping an
		// old grant alive under a new group.
		if err := r.adopt(ctx, permission, group); err != nil {
			return ctrl.Result{}, err
		}

		// The object in hand is the one from before the adoption, and adoption
		// is what clears a pause a previous group's owner left on it. Reading it
		// back keeps this pass from acting on the state it just replaced.
		adopted := &appv1.AgentPermission{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(permission), adopted); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
		permission = adopted
	}

	// A group a person paused stays paused until that person restores it. Its
	// sessions are still there, so every other rule in this pass says "Active" -
	// which is exactly why the decision has to be read before the derivation
	// rather than after it.
	//
	// The revive case needs no branch: restoring removes the annotation, and the
	// next pass derives Active from the same facts it always did.
	if paused(permission) {
		return ctrl.Result{}, r.writePhase(ctx, client.ObjectKeyFromObject(permission), appv1.PermissionPhaseRevoked, resolvedOf(group))
	}

	phase := appv1.PermissionPhaseRevoked
	if active > 0 {
		phase = appv1.PermissionPhaseActive
	}
	return ctrl.Result{}, r.writePhase(ctx, client.ObjectKeyFromObject(permission), phase, resolvedOf(group))
}

// createBaseline writes the group-scoped authorization a new session needs.
func (r *Reconciler) createBaseline(ctx context.Context, group *appv1.ResourceGroup) error {
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{
			Name:      BaselineName(group.Name),
			Namespace: group.Namespace,
			Labels:    map[string]string{BaselineLabel: "true"},
		},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  group.Spec.Cluster,
			GroupRef: groupRefOf(group),
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
	}

	if err := r.Create(ctx, baseline); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return nil
		}
		return err
	}
	clog.Info("agentpermission: created the baseline of group %s/%s", group.Namespace, group.Name)

	return r.writePhase(ctx, client.ObjectKeyFromObject(baseline), appv1.PermissionPhaseActive, resolvedOf(group))
}

// adopt points a baseline at the group object that now carries its name.
func (r *Reconciler) adopt(ctx context.Context, permission *appv1.AgentPermission, group *appv1.ResourceGroup) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &appv1.AgentPermission{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(permission), latest); err != nil {
			return client.IgnoreNotFound(err)
		}
		if isDerived(latest) && sameGroup(latest, group) {
			return nil
		}
		latest.Spec.Cluster = group.Spec.Cluster
		latest.Spec.GroupRef = groupRefOf(group)
		latest.Spec.Effect = appv1.PermissionEffectAllow
		latest.Spec.Source = appv1.PermissionSourceBaseline
		// The pause belonged to the group this record used to name. Carrying it
		// across would let a decision about a deleted object stop its
		// replacement, which is nobody's decision about the new group.
		delete(latest.Annotations, PausedAnnotation)
		return r.Update(ctx, latest)
	})
}

// settleScoped writes the phase an authorization's own facts already imply.
//
// A scoped authorization that nobody revoked is in force while its TTL has not
// run out. The decision side reads it exactly that way today: it skips a record
// whose TTL has passed, and it also treats an *empty* phase as in force. This
// pass writes down what that rule is already deciding, which is why it changes
// nothing about what an agent may read - it only stops the object from
// contradicting the rule it is judged by.
//
// The direction matters and must not be reversed. Tightening the loader's
// empty-phase rule instead, with no backfill, would take access away from
// sessions that hold it right now; writing the phase first and letting the
// loader keep its rule is a change no session can feel.
func (r *Reconciler) settleScoped(ctx context.Context, permission *appv1.AgentPermission) (ctrl.Result, error) {
	if permission.Status.Phase == appv1.PermissionPhaseRevoked {
		// A person retired this authorization. That is a decision rather than an
		// observation, and an observer does not overwrite it.
		return ctrl.Result{}, nil
	}

	phase := appv1.PermissionPhaseActive
	var requeueAfter time.Duration
	if permission.Spec.TTL != nil && permission.Spec.TTL.Duration > 0 {
		expiresAt := permission.CreationTimestamp.Add(permission.Spec.TTL.Duration)
		now := r.now()
		if !now.Before(expiresAt) {
			phase = appv1.PermissionPhaseExpired
		} else {
			// Come back when it expires rather than polling for it: a record that
			// expired hours ago but still says Active is a row the table has to
			// explain away.
			requeueAfter = expiresAt.Sub(now)
		}
	}

	if err := r.writePhase(ctx, client.ObjectKeyFromObject(permission), phase, permission.Status.Resolved); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

// now is the clock this pass compares a TTL against.
func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Reconciler) writePhase(ctx context.Context, key types.NamespacedName, phase appv1.PermissionPhase, resolved appv1.PermissionResolved) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		permission := &appv1.AgentPermission{}
		if err := r.Get(ctx, key, permission); err != nil {
			return client.IgnoreNotFound(err)
		}

		status := permission.Status
		status.Phase = phase
		status.Resolved = resolved
		status.ObservedGeneration = permission.Generation
		if reflect.DeepEqual(permission.Status, status) {
			return nil
		}
		permission.Status = status
		return r.Status().Update(ctx, permission)
	})
}

// activeSessions counts the sessions that still need the group's baseline.
func (r *Reconciler) activeSessions(ctx context.Context, group *appv1.ResourceGroup) (int, error) {
	sessions := &appv1.AgentSessionList{}
	if err := r.List(ctx, sessions, client.InNamespace(group.Namespace)); err != nil {
		return 0, err
	}

	count := 0
	for i := range sessions.Items {
		session := &sessions.Items[i]
		if !session.DeletionTimestamp.IsZero() {
			continue
		}
		if !refersToGroup(session, group) {
			continue
		}
		switch session.Status.Phase {
		case appv1.SessionPhasePending, appv1.SessionPhaseReady, "":
			// A session that is still being admitted needs the baseline just as a
			// Ready one does: its owner may be about to read through it.
			count++
		}
	}
	return count, nil
}

func refersToGroup(session *appv1.AgentSession, group *appv1.ResourceGroup) bool {
	scope, explicit := session.EffectiveScope()
	ref := scope.Ref
	if scope.Kind != appv1.SessionScopeKindResourceGroup || ref.Name != group.Name {
		return false
	}
	if explicit && (ref.UID == "" || ref.Namespace != group.Namespace || ref.Cluster != group.Spec.Cluster) {
		return false
	}
	if ref.UID != "" && group.UID != "" && ref.UID != string(group.UID) {
		return false
	}
	return true
}

// PauseBaseline records that a person stopped a group's baseline.
//
// It is the one writer of that decision, shared by the human API and its tests
// so the two cannot drift: the annotation is what the next reconcile reads, and
// the phase is written here as well because stopping an agent's reads is a
// security action that must not wait for a reconcile to land.
//
// Only a baseline carries the mark. A scoped authorization is retired by its own
// phase, which nobody recomputes.
func PauseBaseline(permission *appv1.AgentPermission) {
	if permission.Annotations == nil {
		permission.Annotations = make(map[string]string, 1)
	}
	permission.Annotations[PausedAnnotation] = "true"
	permission.Status.Phase = appv1.PermissionPhaseRevoked
}

// RestoreBaseline takes the pause off. The phase is left alone: the next
// reconcile derives it from whether any session still needs the group, which is
// the same rule that produced Active before anybody paused it.
func RestoreBaseline(permission *appv1.AgentPermission) {
	delete(permission.Annotations, PausedAnnotation)
}

// paused reports whether a person stopped this group's baseline.
func paused(permission *appv1.AgentPermission) bool {
	return permission.Annotations[PausedAnnotation] == "true"
}

// isDerived reports whether this authorization is the controller's own.
func isDerived(permission *appv1.AgentPermission) bool {
	return permission.Labels[BaselineLabel] == "true" || permission.Spec.Source == appv1.PermissionSourceBaseline
}

func sameGroup(permission *appv1.AgentPermission, group *appv1.ResourceGroup) bool {
	ref := permission.Spec.GroupRef
	if ref == nil {
		return false
	}
	return ref.Name == group.Name &&
		ref.UID == string(group.UID) &&
		ref.Namespace == group.Namespace &&
		permission.Spec.Cluster == group.Spec.Cluster
}

func groupRefOf(group *appv1.ResourceGroup) *appv1.GroupRef {
	return &appv1.GroupRef{
		Name:      group.Name,
		UID:       string(group.UID),
		Cluster:   group.Spec.Cluster,
		Namespace: group.Namespace,
	}
}

// resolvedOf is the display count of what the baseline reaches. It is not the
// decision: the decision is taken against the group's live members.
func resolvedOf(group *appv1.ResourceGroup) appv1.PermissionResolved {
	return appv1.PermissionResolved{
		Objects:    group.Status.Members.Declared + group.Status.Members.Derived,
		Namespaces: 1,
	}
}

// BaselineName is the one name a group's derived authorization carries.
func BaselineName(groupName string) string {
	return BaselinePrefix + groupName
}

// groupOfBaseline reads the group name back out of a derived authorization's
// name.
func groupOfBaseline(permissionName string) (string, bool) {
	if !strings.HasPrefix(permissionName, BaselinePrefix) {
		return "", false
	}
	groupName := strings.TrimPrefix(permissionName, BaselinePrefix)
	return groupName, groupName != ""
}

// sessionToBaseline maps a session to the baseline its group needs.
func (r *Reconciler) sessionToBaseline(_ context.Context, obj client.Object) []reconcile.Request {
	session, ok := obj.(*appv1.AgentSession)
	if !ok || session.Namespace == "" {
		return nil
	}
	scope, _ := session.EffectiveScope()
	if scope.Kind != appv1.SessionScopeKindResourceGroup || scope.Ref.Name == "" {
		return nil
	}
	return []reconcile.Request{{
		NamespacedName: types.NamespacedName{Namespace: session.Namespace, Name: BaselineName(scope.Ref.Name)},
	}}
}

// groupToBaseline maps a group to its baseline, so a member count change is
// reflected in the preview the console shows.
func (r *Reconciler) groupToBaseline(_ context.Context, obj client.Object) []reconcile.Request {
	group, ok := obj.(*appv1.ResourceGroup)
	if !ok || group.Name == "" || group.Namespace == "" {
		return nil
	}
	return []reconcile.Request{{
		NamespacedName: types.NamespacedName{Namespace: group.Namespace, Name: BaselineName(group.Name)},
	}}
}

// recomputeAbsorption rebuilds status.absorbedBy and status.absorbedCount for the
// authorizations of one namespace.
//
// It is presentation and nothing else: the decision reads every authorization, so
// a grant reported as covered is still enforced exactly as it was. What the marks
// buy is a list a person can act on — thirty grants that reduce to four — and the
// answer to "is this request already covered", which spares a reviewer a decision
// nobody needed to make.
//
// The set is grouped by audience, because an authorization for one session does
// not cover an authorization for another: the marks say what the console should
// fold away inside one session's view.
func (r *Reconciler) recomputeAbsorption(ctx context.Context, namespace string) error {
	if namespace == "" {
		return nil
	}

	list := &appv1.AgentPermissionList{}
	if err := r.List(ctx, list, client.InNamespace(namespace)); err != nil {
		return err
	}

	sets := make(map[string]*absorptionSet)
	for i := range list.Items {
		authorization := &list.Items[i]
		if !authorization.DeletionTimestamp.IsZero() {
			continue
		}
		// Only an active authorization takes part: an expired or revoked one is
		// not in force, so it neither absorbs nor is absorbed.
		if authorization.Status.Phase != "" && authorization.Status.Phase != appv1.PermissionPhaseActive {
			continue
		}

		audience, ok := audienceOf(authorization)
		if !ok {
			continue
		}
		scope, err := permission.ScopeOf(authorization.Spec)
		if err != nil {
			continue
		}

		set := sets[audience]
		if set == nil {
			set = &absorptionSet{objects: make(map[string]*appv1.AgentPermission)}
			sets[audience] = set
		}
		set.objects[authorization.Name] = authorization
		set.grants = append(set.grants, permission.Grant{
			Name:     authorization.Name,
			Effect:   authorization.Spec.Effect,
			Scope:    scope,
			Tools:    authorization.Spec.Tools,
			Baseline: authorization.Spec.Source == appv1.PermissionSourceBaseline,
			GroupUID: groupUIDOf(authorization),
		})
	}

	for _, set := range sets {
		if err := r.writeAbsorption(ctx, set); err != nil {
			return err
		}
	}
	return nil
}

// absorptionSet is one audience's authorizations, assembled for the absorption
// relation.
type absorptionSet struct {
	grants  []permission.Grant
	objects map[string]*appv1.AgentPermission
}

// writeAbsorption stores one set's marks, writing only the objects whose marks
// changed so that a pass with nothing to say does not bump resource versions.
func (r *Reconciler) writeAbsorption(ctx context.Context, set *absorptionSet) error {
	_, absorbed := permission.Absorb(set.grants)

	coveredBy := make(map[string]string, len(absorbed))
	covering := make(map[string]int, len(absorbed))
	for _, entry := range absorbed {
		coveredBy[entry.Grant.Name] = entry.CoveredBy
		covering[entry.CoveredBy]++
	}

	for name, authorization := range set.objects {
		wantBy := coveredBy[name]
		wantCount := covering[name]
		if authorization.Status.AbsorbedBy == wantBy && authorization.Status.AbsorbedCount == wantCount {
			continue
		}

		key := client.ObjectKeyFromObject(authorization)
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			latest := &appv1.AgentPermission{}
			if err := r.Get(ctx, key, latest); err != nil {
				return client.IgnoreNotFound(err)
			}
			if latest.Status.AbsorbedBy == wantBy && latest.Status.AbsorbedCount == wantCount {
				return nil
			}
			latest.Status.AbsorbedBy = wantBy
			latest.Status.AbsorbedCount = wantCount
			return r.Status().Update(ctx, latest)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// audienceOf names the set an authorization belongs to: the group a baseline
// stands for, or the session every other authorization belongs to.
func audienceOf(authorization *appv1.AgentPermission) (string, bool) {
	switch authorization.Spec.Source {
	case appv1.PermissionSourceBaseline:
		if authorization.Spec.GroupRef == nil || authorization.Spec.GroupRef.UID == "" {
			return "", false
		}
		return "group:" + authorization.Spec.GroupRef.UID, true
	case appv1.PermissionSourceManual, appv1.PermissionSourceRequest, "":
		if authorization.Spec.SessionRef == nil || authorization.Spec.SessionRef.UID == "" {
			return "", false
		}
		return "session:" + authorization.Spec.SessionRef.UID, true
	default:
		return "", false
	}
}

// groupUIDOf is the group a baseline names, for the grant the absorption relation
// reads.
func groupUIDOf(authorization *appv1.AgentPermission) string {
	if authorization.Spec.GroupRef == nil {
		return ""
	}
	return authorization.Spec.GroupRef.UID
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager, _ *options.Options) error {
	r := &Reconciler{Client: mgr.GetClient()}

	return ctrl.NewControllerManagedBy(mgr).
		For(&appv1.AgentPermission{}).
		// the first session of a group is what asks for its baseline
		Watches(&appv1.AgentSession{}, handler.EnqueueRequestsFromMapFunc(r.sessionToBaseline)).
		// a member count change is what the resolved preview shows
		Watches(&appv1.ResourceGroup{}, handler.EnqueueRequestsFromMapFunc(r.groupToBaseline)).
		Complete(r)
}
