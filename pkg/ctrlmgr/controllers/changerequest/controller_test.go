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

package changerequest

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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	testNamespace = "demo-space1"
	testCluster   = "member-a"
	testGroupName = "shop-web"
	testGroupUID  = "group-uid-1"
	testChange    = "cr-3d91c4a0b7f18e22"
	testDigest    = "sha256:abc"
	testSandbox   = "sandbox-ns-uid"
)

func newGroup(environment appv1.Environment) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: testNamespace,
			UID:       types.UID(testGroupUID),
		},
		Spec: appv1.ResourceGroupSpec{Cluster: testCluster},
		Status: appv1.ResourceGroupStatus{
			Environment: environment,
			Phase:       appv1.GroupPhaseReady,
		},
	}
}

// newChange builds a change request whose evidence is bound to its change set
// and whose three checks all passed. A test changes one thing at a time.
func newChange() *appv1.ChangeRequest {
	return &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: testChange, Namespace: testNamespace},
		Spec: appv1.ChangeRequestSpec{
			GroupRef: appv1.GroupRef{
				Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace,
			},
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "session-uid"},
			Summary:    "upgrade web image",
			ChangeSet: appv1.ChangeSet{
				Namespace: "kubecube-agent-sess-1", ConfigMapRef: "change-0001",
				Digest: testDigest, SandboxUID: testSandbox,
			},
			Evidence: appv1.Evidence{
				Digest:     testDigest,
				SandboxUID: testSandbox,
				DryRun:     appv1.EvidencePassed,
				Policy:     appv1.EvidencePassed,
				SmokeTest:  appv1.EvidencePassed,
				Quota: appv1.EvidenceQuota{Remaining: corev1.ResourceList{
					corev1.ResourceCPU: resource.MustParse("1"),
				}},
			},
		},
		Status: appv1.ChangeRequestStatus{
			Phase:             appv1.ChangeRequestPhasePending,
			Requester:         "alice",
			RequiredApprovers: 2,
		},
	}
}

// changeSession is the trusted session newChange names: its UID and owner are
// the identity the controller reads the requester from.
func changeSession() *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sess-1",
			Namespace: testNamespace,
			UID:       types.UID("session-uid"),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "alice"},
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
		WithStatusSubresource(&appv1.ChangeRequest{}, &appv1.ResourceGroup{}).
		Build()

	return &Reconciler{Client: fakeClient}, fakeClient
}

func mustReconcile(t *testing.T, r *Reconciler, name string) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: name},
	}); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
}

func mustReconcileResult(t *testing.T, r *Reconciler, name string) ctrl.Result {
	t.Helper()
	result, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: name},
	})
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	return result
}

func readChange(t *testing.T, c client.Client) *appv1.ChangeRequest {
	t.Helper()
	change := &appv1.ChangeRequest{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testChange}, change); err != nil {
		t.Fatalf("cannot read the change request: %v", err)
	}
	return change
}

// approve records one approval the way the human API does.
func approve(t *testing.T, c client.Client, change *appv1.ChangeRequest, user string) {
	t.Helper()
	change.Status.Approvals = append(change.Status.Approvals, appv1.ApprovalRecord{
		User: user, At: metav1.NewTime(time.Now()),
	})
	if err := c.Status().Update(context.Background(), change); err != nil {
		t.Fatalf("cannot record the approval: %v", err)
	}
}

// A production change needs two distinct approvers, and the requester is never
// one of them.
func TestProductionChangeNeedsTwoOtherApprovers(t *testing.T) {
	change := newChange()
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), changeSession(), change)

	// The requester approving their own change does not count.
	approve(t, fakeClient, readChange(t, fakeClient), "alice")
	mustReconcile(t, r, testChange)
	if got := readChange(t, fakeClient); got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Fatalf("phase = %q after the requester approved, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
	}

	approve(t, fakeClient, readChange(t, fakeClient), "reviewer-a")
	mustReconcile(t, r, testChange)
	if got := readChange(t, fakeClient); got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Fatalf("phase = %q after one other approval, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
	}

	// The same person approving twice is still one approval.
	approve(t, fakeClient, readChange(t, fakeClient), "reviewer-a")
	mustReconcile(t, r, testChange)
	if got := readChange(t, fakeClient); got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Fatalf("phase = %q after a repeated approval, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
	}

	approve(t, fakeClient, readChange(t, fakeClient), "reviewer-b")
	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q after two other approvals, want %q", got.Status.Phase, appv1.ChangeRequestPhaseAccepted)
	}
	if condition := conditionOf(got, ApprovalsSatisfiedCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the approvals condition = %+v, want it true", condition)
	}
}

// A development change needs nobody, but it still needs its evidence bound.
func TestDevelopmentChangeIsAcceptedWithoutApprovals(t *testing.T) {
	change := newChange()
	change.Status.RequiredApprovers = 0
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentDev), changeSession(), change)

	mustReconcile(t, r, testChange)

	if got := readChange(t, fakeClient); got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q, want %q: %v", got.Status.Phase, appv1.ChangeRequestPhaseAccepted, got.Status.Conditions)
	}
}

// Evidence that names another change set is never accepted, whatever the
// approval count says.
func TestChangeWithUnboundEvidenceIsNotAccepted(t *testing.T) {
	change := newChange()
	change.Spec.Evidence.Digest = "sha256:other"
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentDev), changeSession(), change)

	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Phase == appv1.ChangeRequestPhaseAccepted {
		t.Fatal("a change whose evidence names another change set was accepted")
	}
	if condition := conditionOf(got, EvidenceBoundCondition); condition == nil || condition.Status != metav1.ConditionFalse {
		t.Errorf("the evidence condition = %+v, want it false", condition)
	}
}

// A landed change moves from Accepted to Applied and records who landed it.
func TestLandedChangeBecomesApplied(t *testing.T) {
	change := newChange()
	change.Status.Phase = appv1.ChangeRequestPhaseAccepted
	change.Status.LandedBy = "reviewer-b"
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), change)

	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Phase != appv1.ChangeRequestPhaseApplied {
		t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhaseApplied)
	}
	if got.Status.LandedBy != "reviewer-b" {
		t.Errorf("landedBy = %q, want reviewer-b", got.Status.LandedBy)
	}
	if condition := conditionOf(got, LandedCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the landed condition = %+v, want it true", condition)
	}
}

// A terminal record is never moved by a later pass: an applied change is not
// made accepted again, and a rejected one is not reopened.
func TestTerminalChangeIsNotMovedBack(t *testing.T) {
	for _, phase := range []appv1.ChangeRequestPhase{
		appv1.ChangeRequestPhaseApplied,
		appv1.ChangeRequestPhaseRejected,
		appv1.ChangeRequestPhaseCancelled,
	} {
		t.Run(string(phase), func(t *testing.T) {
			change := newChange()
			change.Status.Phase = phase
			change.Status.Approvals = []appv1.ApprovalRecord{
				{User: "reviewer-a", At: metav1.NewTime(time.Now())},
				{User: "reviewer-b", At: metav1.NewTime(time.Now())},
			}
			r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), change)

			mustReconcile(t, r, testChange)

			if got := readChange(t, fakeClient); got.Status.Phase != phase {
				t.Errorf("phase = %q, want it to stay %q", got.Status.Phase, phase)
			}
		})
	}
}

// A change whose group cannot be read stays Pending with the reason on it: the
// approval threshold cannot be derived from a group that is not there.
func TestChangeStaysPendingWhenItsGroupIsGone(t *testing.T) {
	r, fakeClient := newReconciler(t, newChange())

	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
	}
	if condition := conditionOf(got, GroupUnavailableCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the group condition = %+v, want it true", condition)
	}
}

// A group whose environment was not observed yet is not a group that has none:
// the threshold is unknowable for a moment, and the record has to be looked at
// again once the observation lands. A pass that writes GroupUnavailable and
// stops would leave the change Pending forever, because nothing else enqueues
// it: the condition is written by this controller and read by nobody.
func TestChangeIsReconsideredWhenTheGroupIsNotObservedYet(t *testing.T) {
	change := newChange()
	group := newGroup("")
	r, fakeClient := newReconciler(t, group, change)

	result := mustReconcileResult(t, r, testChange)

	if result.RequeueAfter <= 0 {
		t.Errorf("a change over an unobserved group was left with no requeue: %+v", result)
	}

	got := readChange(t, fakeClient)
	if got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
	}
	if condition := conditionOf(got, GroupUnavailableCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the group condition = %+v, want it true", condition)
	}
}

// Once the group records where it sits, the same record moves without anybody
// touching it: this is what the requeue above is for.
func TestChangeIsAcceptedWhenTheGroupRecordsItsEnvironment(t *testing.T) {
	change := newChange()
	group := newGroup("")
	r, fakeClient := newReconciler(t, group, changeSession(), change)

	mustReconcile(t, r, testChange)

	// the group controller writes the environment
	stored := &appv1.ResourceGroup{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, stored); err != nil {
		t.Fatalf("cannot read the group back: %v", err)
	}
	stored.Status.Environment = appv1.EnvironmentDev
	if err := fakeClient.Status().Update(context.Background(), stored); err != nil {
		t.Fatalf("cannot record the environment: %v", err)
	}

	approve(t, fakeClient, readChange(t, fakeClient), "reviewer-a")
	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q, want %q: %v", got.Status.Phase, appv1.ChangeRequestPhaseAccepted, got.Status.Conditions)
	}
	if condition := conditionOf(got, GroupUnavailableCondition); condition != nil && condition.Status == metav1.ConditionTrue {
		t.Errorf("the group condition is still true after the environment was recorded")
	}
}

func conditionOf(change *appv1.ChangeRequest, conditionType string) *metav1.Condition {
	for i := range change.Status.Conditions {
		if change.Status.Conditions[i].Type == conditionType {
			return &change.Status.Conditions[i]
		}
	}
	return nil
}
