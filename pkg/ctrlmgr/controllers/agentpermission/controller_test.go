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

package agentpermission

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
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

// A hand-written authorization is not the controller's object, even when its
// name looks like a baseline's.
func TestHandWrittenPermissionIsLeftAlone(t *testing.T) {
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
	if got.Status.Phase != "" {
		t.Errorf("phase = %q, want the controller to leave it to its own lifecycle", got.Status.Phase)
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
