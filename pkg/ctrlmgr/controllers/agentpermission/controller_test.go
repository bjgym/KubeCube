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

package agentpermission

import (
	"context"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

const (
	testNamespace = "demo-space1"
	testGroupName = "shop-web"
	testGroupUID  = "8f2c-4d91-77aa-0001"
	testCluster   = "member-a"
	testSession   = "sess-7f3a"
)

func newGroup(declared, derived int) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: testNamespace,
			UID:       types.UID(testGroupUID),
		},
		Spec: appv1.ResourceGroupSpec{Cluster: testCluster},
		Status: appv1.ResourceGroupStatus{
			GroupUID: testGroupUID,
			Members:  appv1.MemberSummary{Declared: declared, Derived: derived},
		},
	}
}

func newSession(groupUID, phase string) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: testSession, Namespace: testNamespace},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "admin"},
			GroupRef: appv1.GroupRef{
				Name:      testGroupName,
				UID:       groupUID,
				Cluster:   testCluster,
				Namespace: testNamespace,
			},
			Mode: appv1.SessionModeReadOnly,
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhase(phase)},
	}
}

func newReconciler(t *testing.T, objects ...client.Object) (*Reconciler, client.Client) {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cannot build the scheme: %v", err)
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(&appv1.AgentPermission{}, &appv1.AgentSession{}, &appv1.ResourceGroup{}).
		Build()

	return &Reconciler{Client: fakeClient}, fakeClient
}

func mustReconcile(t *testing.T, r *Reconciler, name string) {
	t.Helper()

	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: name},
	}); err != nil {
		t.Fatalf("reconcile of %s failed: %v", name, err)
	}
}

func readBaseline(t *testing.T, c client.Client) *appv1.AgentPermission {
	t.Helper()

	baseline := &appv1.AgentPermission{}
	err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: BaselineName(testGroupName)}, baseline)
	if err != nil {
		t.Fatalf("cannot read the baseline back: %v", err)
	}
	return baseline
}

// The first session of a group asks for the group's baseline, and the baseline
// names the group and nothing else: a stored copy of the members would go stale
// the moment one of them lost its label.
func TestSessionCreatesTheGroupBaseline(t *testing.T) {
	r, fakeClient := newReconciler(t, newGroup(2, 1), newSession(testGroupUID, ""))

	mustReconcile(t, r, BaselineName(testGroupName))

	baseline := readBaseline(t, fakeClient)
	if baseline.Labels[BaselineLabel] != "true" {
		t.Errorf("labels = %v, want the baseline marker", baseline.Labels)
	}
	if baseline.Spec.Source != appv1.PermissionSourceBaseline {
		t.Errorf("source = %q, want %q", baseline.Spec.Source, appv1.PermissionSourceBaseline)
	}
	if baseline.Spec.Effect != appv1.PermissionEffectAllow {
		t.Errorf("effect = %q, want %q", baseline.Spec.Effect, appv1.PermissionEffectAllow)
	}
	if baseline.Spec.Cluster != testCluster {
		t.Errorf("cluster = %q, want %q", baseline.Spec.Cluster, testCluster)
	}
	if baseline.Spec.GroupRef == nil {
		t.Fatal("the baseline carries no groupRef, so it is not a group-scoped authorization")
	}
	ref := baseline.Spec.GroupRef
	if ref.Name != testGroupName || ref.UID != testGroupUID || ref.Cluster != testCluster || ref.Namespace != testNamespace {
		t.Errorf("groupRef = %+v, want the group's name, UID, cluster and namespace", ref)
	}

	// the whole point of a baseline: no snapshot of what the group held
	if baseline.Spec.SessionRef != nil {
		t.Errorf("sessionRef = %v, want a group-scoped baseline", baseline.Spec.SessionRef)
	}
	if len(baseline.Spec.Namespaces) != 0 {
		t.Errorf("namespaces = %v, want none", baseline.Spec.Namespaces)
	}
	if len(baseline.Spec.Target.Kinds) != 0 || len(baseline.Spec.Target.MatchLabels) != 0 ||
		len(baseline.Spec.Target.MatchAnnotations) != 0 || len(baseline.Spec.Target.Objects) != 0 {
		t.Errorf("target = %+v, want it empty: the decision is taken against live members", baseline.Spec.Target)
	}
	if len(baseline.Spec.Tools) != 0 {
		t.Errorf("tools = %v, want the baseline to reach the group through the decision, not a tool list", baseline.Spec.Tools)
	}

	if baseline.Status.Phase != appv1.PermissionPhaseActive {
		t.Errorf("phase = %q, want %q", baseline.Status.Phase, appv1.PermissionPhaseActive)
	}
	if baseline.Status.Resolved.Objects != 3 {
		t.Errorf("resolved.objects = %d, want the group's 3 members", baseline.Status.Resolved.Objects)
	}
	if baseline.Status.Resolved.Namespaces != 1 {
		t.Errorf("resolved.namespaces = %d, want the one namespace the group covers", baseline.Status.Resolved.Namespaces)
	}
}

// The preview follows the group's member count so the console shows what the
// baseline reaches now, not what it reached when the session started.
func TestResolvedFollowsTheGroupMembership(t *testing.T) {
	r, fakeClient := newReconciler(t, newGroup(2, 1), newSession(testGroupUID, ""))
	mustReconcile(t, r, BaselineName(testGroupName))

	group := &appv1.ResourceGroup{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, group); err != nil {
		t.Fatalf("cannot read the group back: %v", err)
	}
	group.Status.Members = appv1.MemberSummary{Declared: 5, Derived: 4}
	if err := fakeClient.Status().Update(context.Background(), group); err != nil {
		t.Fatalf("cannot update the group status: %v", err)
	}

	mustReconcile(t, r, BaselineName(testGroupName))

	if got := readBaseline(t, fakeClient); got.Status.Resolved.Objects != 9 {
		t.Errorf("resolved.objects = %d, want 9 after the group grew", got.Status.Resolved.Objects)
	}
}

// Deleting the session revokes the baseline: the authorization it carried may
// not outlive the reason it was created for.
func TestDeletedSessionRevokesTheBaseline(t *testing.T) {
	session := newSession(testGroupUID, string(appv1.SessionPhasePending))
	r, fakeClient := newReconciler(t, newGroup(2, 1), session)
	mustReconcile(t, r, BaselineName(testGroupName))

	if err := fakeClient.Delete(context.Background(), session); err != nil {
		t.Fatalf("cannot delete the session: %v", err)
	}
	mustReconcile(t, r, BaselineName(testGroupName))

	baseline := readBaseline(t, fakeClient)
	if baseline.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want %q after the session was deleted", baseline.Status.Phase, appv1.PermissionPhaseRevoked)
	}
	if baseline.Spec.Source != appv1.PermissionSourceBaseline {
		t.Errorf("source = %q, want the record to stay a baseline", baseline.Spec.Source)
	}
}

// An expired session no longer needs the baseline either.
func TestExpiredSessionRevokesTheBaseline(t *testing.T) {
	session := newSession(testGroupUID, string(appv1.SessionPhasePending))
	r, fakeClient := newReconciler(t, newGroup(2, 1), session)
	mustReconcile(t, r, BaselineName(testGroupName))

	expired := &appv1.AgentSession{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testSession}, expired); err != nil {
		t.Fatalf("cannot read the session back: %v", err)
	}
	expired.Status.Phase = appv1.SessionPhaseExpired
	if err := fakeClient.Status().Update(context.Background(), expired); err != nil {
		t.Fatalf("cannot expire the session: %v", err)
	}

	mustReconcile(t, r, BaselineName(testGroupName))

	if got := readBaseline(t, fakeClient); got.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want %q after the session expired", got.Status.Phase, appv1.PermissionPhaseRevoked)
	}
}

// A group that is gone cannot decide anything, so its baseline is revoked rather
// than left looking active.
func TestDeletedGroupRevokesTheBaseline(t *testing.T) {
	group := newGroup(2, 1)
	r, fakeClient := newReconciler(t, group, newSession(testGroupUID, string(appv1.SessionPhaseReady)))
	mustReconcile(t, r, BaselineName(testGroupName))

	if err := fakeClient.Delete(context.Background(), group); err != nil {
		t.Fatalf("cannot delete the group: %v", err)
	}
	mustReconcile(t, r, BaselineName(testGroupName))

	baseline := readBaseline(t, fakeClient)
	if baseline.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want %q after the group was deleted", baseline.Status.Phase, appv1.PermissionPhaseRevoked)
	}
	if baseline.Status.Resolved.Objects != 0 {
		t.Errorf("resolved.objects = %d, want 0 for a group that is gone", baseline.Status.Resolved.Objects)
	}
}

// A hand-written authorization's *scope* is not the controller's object, even
// when its name looks like a baseline's. Its phase is observed state though,
// and nothing else observed it: writing it down is what stops the object from
// contradicting the rule it is judged by (see TestSettleWritesOnlyWhatTheDecisionReads).
func TestHandWrittenPermissionKeepsItsOwnScope(t *testing.T) {
	manual := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "perm-manual", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    testCluster,
			GroupRef:   &appv1.GroupRef{Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace},
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
			Tools:      []appv1.ToolName{appv1.ToolGetResource},
			Namespaces: []string{testNamespace},
		},
	}
	r, fakeClient := newReconciler(t, newGroup(2, 1), newSession(testGroupUID, ""), manual)

	mustReconcile(t, r, "perm-manual")

	got := &appv1.AgentPermission{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: "perm-manual"}, got); err != nil {
		t.Fatalf("cannot read the manual authorization back: %v", err)
	}
	if got.Spec.Source != appv1.PermissionSourceManual || len(got.Spec.Namespaces) != 1 {
		t.Errorf("a hand-written authorization was changed: %+v", got.Spec)
	}
	if got.Status.Phase != appv1.PermissionPhaseActive {
		t.Errorf("phase = %q, want it settled to Active: it carries no TTL, so nothing retires it", got.Status.Phase)
	}
}

func TestSessionMapsToItsGroupsBaseline(t *testing.T) {
	r, _ := newReconciler(t)

	requests := r.sessionToBaseline(context.Background(), newSession(testGroupUID, ""))
	if len(requests) != 1 {
		t.Fatalf("a session mapped to %v, want one baseline", requests)
	}
	want := types.NamespacedName{Namespace: testNamespace, Name: BaselineName(testGroupName)}
	if requests[0].NamespacedName != want {
		t.Errorf("a session mapped to %v, want %v", requests[0].NamespacedName, want)
	}

	requests = r.groupToBaseline(context.Background(), newGroup(0, 0))
	if len(requests) != 1 || requests[0].NamespacedName != want {
		t.Errorf("a group mapped to %v, want %v", requests, want)
	}
}

// scopedAuthorization is one somebody-else's authorization, produced by an
// approval and therefore carrying a session and a TTL.
func scopedAuthorization(name string, createdAt time.Time, ttl *metav1.Duration) *appv1.AgentPermission {
	return &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         testNamespace,
			CreationTimestamp: metav1.NewTime(createdAt),
		},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    testCluster,
			SessionRef: &appv1.ObjectRef{Namespace: testNamespace, Name: testSession, UID: testGroupUID},
			Namespaces: []string{testNamespace},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource},
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceRequest,
			TTL:        ttl,
		},
	}
}

// What this pass writes is what the decision side was already deciding.
//
// It is the whole justification for writing a phase at all: the loader treats an
// empty phase as in force and skips a record whose TTL has run out, so a pass
// that substitutes one of those for the other would either widen or narrow what
// an agent may read. This pins the equivalence by asking the loader itself, for
// each of the cases this pass can produce.
func TestSettleWritesOnlyWhatTheDecisionReads(t *testing.T) {
	hourAgo := time.Now().Add(-time.Hour)
	longTTL := 2 * time.Hour
	shortTTL := 10 * time.Minute

	cases := []struct {
		name      string
		createdAt time.Time
		ttl       *metav1.Duration
		written   appv1.PermissionPhase
		requeues  bool
	}{
		// no TTL: nothing retires it, so it is in force today and says so
		{name: "no TTL", createdAt: hourAgo, written: appv1.PermissionPhaseActive},
		// a TTL still running: in force today, and the pass comes back for it
		{name: "live TTL", createdAt: hourAgo, ttl: &metav1.Duration{Duration: longTTL}, written: appv1.PermissionPhaseActive, requeues: true},
		// a TTL that ran out: the loader already refuses it, so it says Expired
		{name: "expired TTL", createdAt: hourAgo, ttl: &metav1.Duration{Duration: shortTTL}, written: appv1.PermissionPhaseExpired},
	}

	session := newSession(testGroupUID, "Ready")
	session.UID = types.UID(testGroupUID)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			grant := scopedAuthorization("grant-1", tc.createdAt, tc.ttl)
			before := &appv1.AgentPermission{}
			grant.DeepCopyInto(before)

			// what the decision side reads of the record as it arrived
			wasGrants := inForce(before, session)

			r, fakeClient := newReconciler(t, newGroup(1, 1), session, grant)
			result, err := r.Reconcile(context.Background(), ctrl.Request{
				NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: grant.Name},
			})
			if err != nil {
				t.Fatalf("reconcile failed: %v", err)
			}

			after := &appv1.AgentPermission{}
			if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: grant.Name}, after); err != nil {
				t.Fatalf("cannot read the authorization back: %v", err)
			}
			if after.Status.Phase != tc.written {
				t.Errorf("phase = %q, want %q", after.Status.Phase, tc.written)
			}
			// the scope is untouched: this pass observes, it does not derive
			if !reflect.DeepEqual(before.Spec, after.Spec) {
				t.Errorf("spec changed: %+v -> %+v", before.Spec, after.Spec)
			}
			if got := inForce(after, session); got != wasGrants {
				t.Errorf("the decision changed: before = %v, after = %v (%v -> %v)", wasGrants, got, before.Status.Phase, after.Status.Phase)
			}
			if tc.requeues && result.RequeueAfter <= 0 {
				t.Errorf("RequeueAfter = %v, want the pass to come back when the TTL runs out", result.RequeueAfter)
			}
			if !tc.requeues && result.RequeueAfter != 0 {
				t.Errorf("RequeueAfter = %v, want none for a record with nothing left to wait for", result.RequeueAfter)
			}
		})
	}
}

// inForce is the decision side's own test for one record, answered through
// permission's loader rather than through a copy of its rule: a copy would agree
// with the code that wrote the phase and prove nothing.
// A person who revokes a baseline has stopped the group's sessions from reading.
//
// The baseline is derived state, but the revocation is not: it is a decision
// about the group, and a controller that recomputed the phase from "there is
// still a session" would undo it on the next pass. The console offered a button
// that answered 200 and a green message, and nothing changed - the record came
// back Active within one reconcile.
func TestRevokedBaselineIsNotRevivedByItsSessions(t *testing.T) {
	r, fakeClient := newReconciler(t, newGroup(2, 1), newSession(testGroupUID, string(appv1.SessionPhaseReady)))
	mustReconcile(t, r, BaselineName(testGroupName))

	// the platform's own revocation endpoint writes exactly this
	baseline := readBaseline(t, fakeClient)
	PauseBaseline(baseline)
	if err := fakeClient.Update(context.Background(), baseline); err != nil {
		t.Fatalf("cannot revoke the baseline: %v", err)
	}
	if err := fakeClient.Status().Update(context.Background(), baseline); err != nil {
		t.Fatalf("cannot write the revocation phase: %v", err)
	}

	// a Ready session still exists, which is what used to bring it back
	mustReconcile(t, r, BaselineName(testGroupName))

	if got := readBaseline(t, fakeClient); got.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Fatalf("phase = %q, want the revocation to survive: a person's decision over a derived field",
			got.Status.Phase)
	}
}

// The revocation is not a leak either: a group that gains a session later keeps
// the revoked baseline until somebody restores it.
func TestARevokedBaselineStaysRevokedWhenANewSessionArrives(t *testing.T) {
	r, fakeClient := newReconciler(t, newGroup(2, 1), newSession(testGroupUID, string(appv1.SessionPhaseReady)))
	mustReconcile(t, r, BaselineName(testGroupName))

	baseline := readBaseline(t, fakeClient)
	PauseBaseline(baseline)
	if err := fakeClient.Update(context.Background(), baseline); err != nil {
		t.Fatalf("cannot revoke the baseline: %v", err)
	}
	if err := fakeClient.Status().Update(context.Background(), baseline); err != nil {
		t.Fatalf("cannot write the revocation phase: %v", err)
	}

	second := newSession(testGroupUID, string(appv1.SessionPhaseReady))
	second.Name = "sess-second"
	if err := fakeClient.Create(context.Background(), second); err != nil {
		t.Fatalf("cannot create the second session: %v", err)
	}

	mustReconcile(t, r, BaselineName(testGroupName))

	if got := readBaseline(t, fakeClient); got.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want the revocation to hold when another session arrives", got.Status.Phase)
	}
}

// A pause belongs to the group the record named when it was set. When the name
// is reused by a new group, the record is adopted by that group and the pause is
// not carried across: it was a decision about an object that no longer exists,
// and applying it to the replacement would stop a group nobody paused.
func TestAdoptionClearsAPauseFromTheGroupThatWasDeleted(t *testing.T) {
	const newGroupUID = "another-group-uid"

	r, fakeClient := newReconciler(t, newGroup(2, 1), newSession(testGroupUID, string(appv1.SessionPhaseReady)))
	mustReconcile(t, r, BaselineName(testGroupName))

	baseline := readBaseline(t, fakeClient)
	PauseBaseline(baseline)
	if err := fakeClient.Update(context.Background(), baseline); err != nil {
		t.Fatalf("cannot revoke the baseline: %v", err)
	}
	if err := fakeClient.Status().Update(context.Background(), baseline); err != nil {
		t.Fatalf("cannot write the revocation phase: %v", err)
	}

	recreated := newGroup(2, 1)
	recreated.UID = types.UID(newGroupUID)
	if err := fakeClient.Delete(context.Background(), readGroupObject(t, fakeClient)); err != nil {
		t.Fatalf("cannot delete the group: %v", err)
	}
	if err := fakeClient.Create(context.Background(), recreated); err != nil {
		t.Fatalf("cannot recreate the group: %v", err)
	}

	// The session follows the group it is bound to, which is what the session
	// controller does when a group is replaced.
	live := &appv1.AgentSession{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testSession}, live); err != nil {
		t.Fatalf("cannot read the session back: %v", err)
	}
	live.Spec.GroupRef.UID = newGroupUID
	if err := fakeClient.Update(context.Background(), live); err != nil {
		t.Fatalf("cannot rebind the session: %v", err)
	}

	mustReconcile(t, r, BaselineName(testGroupName))

	adopted := readBaseline(t, fakeClient)
	if adopted.Annotations[PausedAnnotation] != "" {
		t.Errorf("annotations = %v, want the pause cleared: it named the deleted group", adopted.Annotations)
	}
	if adopted.Spec.GroupRef.UID != newGroupUID {
		t.Errorf("groupRef.uid = %q, want the new group's %q", adopted.Spec.GroupRef.UID, newGroupUID)
	}
	if adopted.Status.Phase != appv1.PermissionPhaseActive {
		t.Errorf("phase = %q, want %q: the adopted group has a live session and is not paused",
			adopted.Status.Phase, appv1.PermissionPhaseActive)
	}
}

func readGroupObject(t *testing.T, c client.Client) *appv1.ResourceGroup {
	t.Helper()
	group := &appv1.ResourceGroup{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, group); err != nil {
		t.Fatalf("cannot read the group back: %v", err)
	}
	return group
}

func inForce(grant *appv1.AgentPermission, session *appv1.AgentSession) bool {
	_, ok := permission.GrantOf(grant, session, time.Now())
	return ok
}

// A person's Revoked decision is not the controller's to overwrite.
func TestSettleKeepsARevokedAuthorizationRevoked(t *testing.T) {
	revoked := scopedAuthorization("grant-revoked", time.Now(), nil)
	revoked.Status.Phase = appv1.PermissionPhaseRevoked

	r, fakeClient := newReconciler(t, newGroup(1, 1), newSession(testGroupUID, "Ready"), revoked)
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: revoked.Name},
	}); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	after := &appv1.AgentPermission{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: revoked.Name}, after); err != nil {
		t.Fatalf("cannot read the authorization back: %v", err)
	}
	if after.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want %q to survive this pass", after.Status.Phase, appv1.PermissionPhaseRevoked)
	}
}

func TestScopeProbeBaseline(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject, appv1.SessionScopeKindResourceGroup} {
		t.Run(string(kind), func(t *testing.T) {
			session := newSession(testGroupUID, "Ready")
			effective, _ := session.EffectiveScope()
			effective.Kind = kind
			session.Spec.Scope = &effective
			session.Spec.GroupRef = appv1.GroupRef{}
			group := newGroup(1, 0)
			r, cli := newReconciler(t, group, session)
			requests := r.sessionToBaseline(context.Background(), session)
			count, err := r.activeSessions(context.Background(), group)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if kind == appv1.SessionScopeKindResourceGroup {
				want = 1
			}
			if len(requests) != want || count != want {
				t.Errorf("queued=%d active sessions=%d, want %d each", len(requests), count, want)
			}
			mustReconcile(t, r, BaselineName(group.Name))
			permissions := &appv1.AgentPermissionList{}
			if err := cli.List(context.Background(), permissions); err != nil {
				t.Fatal(err)
			}
			if len(permissions.Items) != want {
				t.Errorf("got %d baselines, want %d", len(permissions.Items), want)
			}
		})
	}
}
