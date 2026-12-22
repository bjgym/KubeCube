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

package agentsession

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	testSessionName = "sess-7f3a"
	testNamespace   = "demo-space1"
	testGroupName   = "shop-web"
	testGroupUID    = "8f2c-4d91-77aa-0001"
	testCluster     = "member-a"
	holdFinalizer   = "test.hold"
)

func newGroup() *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: testNamespace,
			UID:       types.UID(testGroupUID),
		},
		Spec: appv1.ResourceGroupSpec{Cluster: testCluster},
	}
}

func newSession(mode appv1.SessionMode) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: testSessionName, Namespace: testNamespace, UID: types.UID("session-uid")},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "admin"},
			GroupRef: appv1.GroupRef{
				Name:      testGroupName,
				UID:       testGroupUID,
				Cluster:   testCluster,
				Namespace: testNamespace,
			},
			Mode: mode,
		},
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
		WithStatusSubresource(&appv1.AgentSession{}, &appv1.ResourceGroup{}).
		Build()

	return &Reconciler{Client: fakeClient, Sandbox: newFakeSandboxCluster()}, fakeClient
}

func mustReconcile(t *testing.T, r *Reconciler, name string) ctrl.Result {
	t.Helper()

	result, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: name},
	})
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	return result
}

func readSession(t *testing.T, c client.Client) *appv1.AgentSession {
	t.Helper()

	session := &appv1.AgentSession{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testSessionName}, session); err != nil {
		t.Fatalf("cannot read the session back: %v", err)
	}
	return session
}

// A readonly session is made Ready, gets an expiry, and no token appears: a
// token is issued by a person, not by the controller (D12).
func TestPendingReadonlySessionBecomesReady(t *testing.T) {
	for _, mode := range []appv1.SessionMode{"", appv1.SessionModeReadOnly} {
		group := newGroup()
		session := newSession(mode)
		r, fakeClient := newReconciler(t, group, session)

		before := time.Now()
		result := mustReconcile(t, r, testSessionName)
		after := time.Now()

		got := readSession(t, fakeClient)
		if got.Status.Phase != appv1.SessionPhaseReady {
			t.Fatalf("mode %q: phase = %q, want %q", mode, got.Status.Phase, appv1.SessionPhaseReady)
		}
		if got.Status.TokenJTI != "" {
			t.Errorf("mode %q: tokenJTI = %q, want empty: the controller does not issue tokens", mode, got.Status.TokenJTI)
		}
		if got.Status.ExpiresAt == nil {
			t.Fatalf("mode %q: the session has no expiry, so no token could be bounded", mode)
		}
		ttl := got.Status.ExpiresAt.Sub(before)
		if ttl < time.Hour || ttl > 3*time.Hour {
			t.Errorf("mode %q: expiry is %v away, want about the two-hour default", mode, ttl)
		}
		if ttl > after.Sub(before)+3*time.Hour {
			t.Errorf("mode %q: expiry %v is not bounded", mode, ttl)
		}
		if result.RequeueAfter <= 0 {
			t.Errorf("mode %q: the session is not looked at again when it expires", mode)
		}
		if !controllerutil.ContainsFinalizer(got, Finalizer) {
			t.Errorf("mode %q: the session has no finalizer, so deleting it could not retire its token", mode)
		}

		// looking at a Ready session again must not extend its life
		expiresAt := got.Status.ExpiresAt
		mustReconcile(t, r, testSessionName)
		if again := readSession(t, fakeClient); again.Status.ExpiresAt == nil || !again.Status.ExpiresAt.Equal(expiresAt) {
			t.Errorf("mode %q: expiry moved from %v to %v", mode, expiresAt, again.Status.ExpiresAt)
		}
	}
}

// The group's cap shortens a session, and never lengthens it.
func TestSessionTTLFollowsTheGroupCap(t *testing.T) {
	group := newGroup()
	group.Spec.Agent.MaxSessionTTL = &metav1.Duration{Duration: time.Hour}
	r, fakeClient := newReconciler(t, group, newSession(appv1.SessionModeReadOnly))

	before := time.Now()
	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.ExpiresAt == nil {
		t.Fatal("the session has no expiry")
	}
	ttl := got.Status.ExpiresAt.Sub(before)
	if ttl < 55*time.Minute || ttl > 65*time.Minute {
		t.Errorf("expiry is %v away, want the group's one-hour cap", ttl)
	}
}

// A session that names no group at all is refused rather than given a sandbox
// whose quota chain cannot be resolved. The sandbox path itself is covered in
// sandbox_test.go.
func TestSandboxSessionWithoutAGroupStaysPending(t *testing.T) {
	session := newSession(appv1.SessionModeSandbox)
	r, fakeClient := newReconciler(t, session)

	result := mustReconcile(t, r, testSessionName)
	if result.RequeueAfter != groupLookupInterval {
		t.Errorf("the session is retried after %v, want %v", result.RequeueAfter, groupLookupInterval)
	}

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("mode sandbox: phase = %q, want it to stay %q", got.Status.Phase, appv1.SessionPhasePending)
	}
	if condition := conditionOf(got, GroupUnavailableCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("group unavailable condition = %+v, want it true", condition)
	}
}

// An unknown mode is refused rather than read as readonly (N2).
func TestUnknownModeStaysPendingWithACondition(t *testing.T) {
	r, fakeClient := newReconciler(t, newSession(appv1.SessionMode("write")))

	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhasePending)
	}
	condition := conditionOf(got, UnsupportedModeCondition)
	if condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("unsupported mode condition = %+v, want it true", condition)
	}
}

// Reaching the expiry retires the token: the jti is cleared before anyone can
// call again.
func TestExpiryClearsTheTokenAndRevokesTheSession(t *testing.T) {
	expired := metav1.NewTime(time.Now().Add(-time.Minute))
	session := newSession(appv1.SessionModeReadOnly)
	session.Status = appv1.AgentSessionStatus{
		Phase:     appv1.SessionPhaseReady,
		ExpiresAt: &expired,
		TokenJTI:  "jti-issued",
	}
	r, fakeClient := newReconciler(t, newGroup(), session)

	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseExpired {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhaseExpired)
	}
	if got.Status.TokenJTI != "" {
		t.Errorf("tokenJTI = %q, want it cleared so the old token stops verifying", got.Status.TokenJTI)
	}
	if condition := conditionOf(got, ExpiredCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("expired condition = %+v, want it true", condition)
	}
}

// Deleting a session retires its token and then lets the object go.
func TestDeleteRevokesTheSessionAndClearsTheToken(t *testing.T) {
	session := newSession(appv1.SessionModeReadOnly)
	session.Finalizers = []string{holdFinalizer}
	r, fakeClient := newReconciler(t, newGroup(), session)

	// first pass records the expiry, then a token is issued through the API
	mustReconcile(t, r, testSessionName)
	issued := readSession(t, fakeClient)
	issued.Status.TokenJTI = "jti-issued"
	if err := fakeClient.Status().Update(context.Background(), issued); err != nil {
		t.Fatalf("cannot record the issued token: %v", err)
	}

	if err := fakeClient.Delete(context.Background(), readSession(t, fakeClient)); err != nil {
		t.Fatalf("cannot delete the session: %v", err)
	}
	mustReconcile(t, r, testSessionName)

	// the test finalizer holds the object so the retired state is readable
	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseRevoked {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhaseRevoked)
	}
	if got.Status.TokenJTI != "" {
		t.Errorf("tokenJTI = %q, want it cleared", got.Status.TokenJTI)
	}
	if controllerutil.ContainsFinalizer(got, Finalizer) {
		t.Error("the controller's finalizer was left on a deleted session, so it would never be collected")
	}
	if got.DeletionTimestamp.IsZero() {
		t.Error("the session is not being deleted, so this test did not exercise the delete path")
	}
}

// A session whose group cannot be read, or whose group UID no longer matches,
// is not admitted: a name can be reused, and a session must not inherit the new
// group's members (N13).
func TestSessionStaysPendingWhenItsGroupIsUnavailable(t *testing.T) {
	cases := []struct {
		name    string
		objects []client.Object
	}{
		{name: "no group at all"},
		{name: "another group under the same name", objects: []client.Object{
			func() *appv1.ResourceGroup {
				group := newGroup()
				group.UID = types.UID("another-uid")
				return group
			}(),
		}},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			objects := append([]client.Object{newSession(appv1.SessionModeReadOnly)}, tt.objects...)
			r, fakeClient := newReconciler(t, objects...)

			result := mustReconcile(t, r, testSessionName)
			if result.RequeueAfter != groupLookupInterval {
				t.Errorf("the session is retried after %v, want %v", result.RequeueAfter, groupLookupInterval)
			}

			got := readSession(t, fakeClient)
			if got.Status.Phase != appv1.SessionPhasePending {
				t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhasePending)
			}
			if got.Status.ExpiresAt != nil {
				t.Error("an expiry was written for a session whose group cannot be read")
			}
			condition := conditionOf(got, GroupUnavailableCondition)
			if condition == nil || condition.Status != metav1.ConditionTrue {
				t.Errorf("group unavailable condition = %+v, want it true", condition)
			}
		})
	}
}

// A Ready session whose group is gone has no scope left: it is retired rather
// than left promising members that no longer exist.
func TestReadySessionIsRetiredWhenItsGroupDisappears(t *testing.T) {
	group := newGroup()
	r, fakeClient := newReconciler(t, group, newSession(appv1.SessionModeReadOnly))
	mustReconcile(t, r, testSessionName)

	ready := readSession(t, fakeClient)
	ready.Status.TokenJTI = "jti-issued"
	if err := fakeClient.Status().Update(context.Background(), ready); err != nil {
		t.Fatalf("cannot record the issued token: %v", err)
	}

	if err := fakeClient.Delete(context.Background(), group); err != nil {
		t.Fatalf("cannot delete the group: %v", err)
	}
	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseRevoked {
		t.Errorf("phase = %q, want %q after the group was deleted", got.Status.Phase, appv1.SessionPhaseRevoked)
	}
	if got.Status.TokenJTI != "" {
		t.Errorf("tokenJTI = %q, want it cleared", got.Status.TokenJTI)
	}
	if condition := conditionOf(got, GroupUnavailableCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("group unavailable condition = %+v, want it true", condition)
	}
}

// A status write that started from a stale Ready snapshot must not undo a
// revocation or expiry that committed while the reconciliation was in flight.
// This is the race a rebuild hits when the owner revokes a terminal session and
// immediately recreates it under the same name.
func TestStaleStatusWriteNeverResurrectsATerminalSession(t *testing.T) {
	cases := []struct {
		name    string
		phase   appv1.SessionPhase
		journal string
	}{
		{name: "revoked", phase: appv1.SessionPhaseRevoked, journal: "jti-revoked"},
		{name: "expired", phase: appv1.SessionPhaseExpired, journal: "jti-expired"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := newSession(appv1.SessionModeReadOnly)
			session.Status = appv1.AgentSessionStatus{Phase: tc.phase, TokenJTI: ""}
			r, fakeClient := newReconciler(t, session)

			stale := appv1.AgentSessionStatus{
				Phase:     appv1.SessionPhaseReady,
				ExpiresAt: &metav1.Time{Time: time.Now().Add(time.Hour)},
				TokenJTI:  tc.journal,
			}
			if err := r.writeStatus(context.Background(), types.NamespacedName{Name: testSessionName, Namespace: testNamespace}, stale); err != nil {
				t.Fatalf("stale status write: %v", err)
			}

			got := readSession(t, fakeClient)
			if got.Status.Phase != tc.phase {
				t.Errorf("phase = %q, want terminal %q to survive the stale Ready write", got.Status.Phase, tc.phase)
			}
			if got.Status.TokenJTI != "" {
				t.Errorf("tokenJTI = %q, want the terminal session to keep no token id", got.Status.TokenJTI)
			}
		})
	}
}

// A terminal session may still have its leftover token id cleared, but a
// different terminal phase must not replace the one that ended it.
func TestTerminalStatusWritesOnlyClearTheTokenID(t *testing.T) {
	session := newSession(appv1.SessionModeReadOnly)
	session.Status = appv1.AgentSessionStatus{Phase: appv1.SessionPhaseRevoked, TokenJTI: "jti-left"}
	r, fakeClient := newReconciler(t, session)

	if err := r.retireToken(context.Background(), types.NamespacedName{Name: testSessionName, Namespace: testNamespace}, session); err != nil {
		t.Fatalf("retireToken: %v", err)
	}
	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseRevoked || got.Status.TokenJTI != "" {
		t.Errorf("after retireToken phase=%q tokenJTI=%q, want revoked with an empty token id", got.Status.Phase, got.Status.TokenJTI)
	}

	staleExpired := got.Status
	staleExpired.Phase = appv1.SessionPhaseExpired
	if err := r.writeStatus(context.Background(), types.NamespacedName{Name: testSessionName, Namespace: testNamespace}, staleExpired); err != nil {
		t.Fatalf("stale terminal write: %v", err)
	}
	got = readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseRevoked {
		t.Errorf("phase = %q, want the original Revoked terminal phase kept", got.Status.Phase)
	}
}

func conditionOf(session *appv1.AgentSession, conditionType string) *metav1.Condition {
	for i := range session.Status.Conditions {
		if session.Status.Conditions[i].Type == conditionType {
			return &session.Status.Conditions[i]
		}
	}
	return nil
}
