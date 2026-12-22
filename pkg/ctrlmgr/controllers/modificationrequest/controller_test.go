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

package modificationrequest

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

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	testNamespace = "kubecube-system"
	testName      = "mr-0123456789abcdef"
)

var testNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func newRequest(phase appv1.ModificationRequestPhase, deadline time.Time, execution *appv1.ModificationExecution) *appv1.ModificationRequest {
	return &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:       testName,
			Namespace:  testNamespace,
			Generation: 1,
		},
		Spec: appv1.ModificationRequestSpec{
			Target: appv1.ModificationTarget{
				Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web",
				UID: "uid-1", ResourceVersion: "42",
			},
			Operation: appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: int32Ptr(3)},
		},
		Status: appv1.ModificationRequestStatus{
			Phase:                      phase,
			Owner:                      "alice",
			Environment:                appv1.EnvironmentDev,
			RequiredAuthorityApprovers: 1,
			DecisionDeadline:           &metav1.Time{Time: deadline},
			Execution:                  execution,
		},
	}
}

func int32Ptr(v int32) *int32 { return &v }

func newReconciler(t *testing.T, now time.Time, lease time.Duration, objects ...client.Object) (*Reconciler, client.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("building scheme: %v", err)
	}
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(&appv1.ModificationRequest{}).
		Build()
	return &Reconciler{Client: fakeClient, Now: func() time.Time { return now }, Lease: lease}, fakeClient
}

func readRequest(t *testing.T, c client.Client) *appv1.ModificationRequest {
	t.Helper()
	request := &appv1.ModificationRequest{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testName}, request); err != nil {
		t.Fatalf("reading request: %v", err)
	}
	return request
}

func reconcileOnce(t *testing.T, r *Reconciler) ctrl.Result {
	t.Helper()
	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: testName}})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return result
}

func TestPendingWaitsUntilDeadline(t *testing.T) {
	deadline := testNow.Add(2 * time.Minute)
	request := newRequest(appv1.ModificationRequestPhasePendingUser, deadline, nil)
	r, c := newReconciler(t, testNow, 0, request)

	result := reconcileOnce(t, r)
	if result.RequeueAfter != 2*time.Minute {
		t.Fatalf("RequeueAfter = %s, want 2m", result.RequeueAfter)
	}
	if got := readRequest(t, c); got.Status.Phase != appv1.ModificationRequestPhasePendingUser {
		t.Fatalf("phase = %s, want PendingUser", got.Status.Phase)
	}
}

func TestPendingTimesOutAtDeadline(t *testing.T) {
	deadline := testNow.Add(-time.Second)
	request := newRequest(appv1.ModificationRequestPhasePendingAuthority, deadline, nil)
	r, c := newReconciler(t, testNow, 0, request)

	reconcileOnce(t, r)
	got := readRequest(t, c)
	if got.Status.Phase != appv1.ModificationRequestPhaseTimedOut {
		t.Fatalf("phase = %s, want TimedOut", got.Status.Phase)
	}
	if got.Status.Message == "" {
		t.Fatal("TimedOut carries no message")
	}
	if got.Status.Execution != nil {
		t.Fatal("TimedOut must not carry an execution")
	}
}

func TestFreshExecutionClaimIsLeftAlone(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-5 * time.Second))
	execution := &appv1.ModificationExecution{AttemptUID: "attempt-1", Executor: "bob", StartedAt: &started}
	request := newRequest(appv1.ModificationRequestPhaseExecuting, testNow.Add(time.Hour), execution)
	r, c := newReconciler(t, testNow, 30*time.Second, request)

	result := reconcileOnce(t, r)
	if result.RequeueAfter != 25*time.Second {
		t.Fatalf("RequeueAfter = %s, want 25s", result.RequeueAfter)
	}
	if got := readRequest(t, c); got.Status.Phase != appv1.ModificationRequestPhaseExecuting {
		t.Fatalf("phase = %s, want Executing", got.Status.Phase)
	}
}

func TestStaleExecutionBecomesUnknown(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-2 * time.Minute))
	execution := &appv1.ModificationExecution{AttemptUID: "attempt-1", Executor: "bob", StartedAt: &started, MemberRequestUID: "member-1"}
	request := newRequest(appv1.ModificationRequestPhaseExecuting, testNow.Add(time.Hour), execution)
	r, c := newReconciler(t, testNow, 30*time.Second, request)

	reconcileOnce(t, r)
	got := readRequest(t, c)
	if got.Status.Phase != appv1.ModificationRequestPhaseUnknown {
		t.Fatalf("phase = %s, want Unknown", got.Status.Phase)
	}
	if got.Status.Execution == nil || got.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeUnknown {
		t.Fatalf("execution = %+v, want Unknown outcome", got.Status.Execution)
	}
	if got.Status.Execution.FinishedAt == nil {
		t.Fatal("Unknown execution carries no finish time")
	}
	if got.Status.Execution.AttemptUID != "attempt-1" || got.Status.Execution.Executor != "bob" || got.Status.Execution.MemberRequestUID != "member-1" {
		t.Fatalf("execution identity changed: %+v", got.Status.Execution)
	}
}

func TestRecordedResultIsNotOverwritten(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-2 * time.Minute))
	finished := metav1.NewTime(testNow.Add(-time.Minute))
	execution := &appv1.ModificationExecution{
		AttemptUID: "attempt-1", Executor: "bob", StartedAt: &started, FinishedAt: &finished,
		Outcome: appv1.ModificationExecutionOutcomeApplied,
	}
	request := newRequest(appv1.ModificationRequestPhaseApplied, testNow.Add(time.Hour), execution)
	r, c := newReconciler(t, testNow, 30*time.Second, request)

	reconcileOnce(t, r)
	got := readRequest(t, c)
	if got.Status.Phase != appv1.ModificationRequestPhaseApplied {
		t.Fatalf("phase = %s, want Applied", got.Status.Phase)
	}
	if got.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("outcome = %s, want Applied", got.Status.Execution.Outcome)
	}
}

// newDefaultApprovedRequest is the Executing status a session policy's standing
// approval writes at creation: the owner already holds the single execution
// claim, with no human consent or authority approvals.
func newDefaultApprovedRequest(started metav1.Time, execution *appv1.ModificationExecution) *appv1.ModificationRequest {
	request := newRequest(appv1.ModificationRequestPhaseExecuting, testNow.Add(time.Hour), execution)
	request.Spec.SessionRef = appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "sess-1"}
	request.Spec.GroupRef = appv1.GroupRef{Namespace: testNamespace, Name: "grp-a", UID: "grp-1"}
	request.Spec.ArgsDigest = "sha256:args"
	request.Spec.RequestDigest = "sha256:req"
	request.Status.Environment = appv1.EnvironmentProd
	request.Status.RequiredAuthorityApprovers = 2
	request.Status.DefaultApproval = &appv1.DefaultApprovalRecord{
		Policy:  appv1.ObjectRef{Namespace: testNamespace, Name: "map-session-abc", UID: "policy-uid-1"},
		Tool:    appv1.ToolRequestScaleWorkload,
		Owner:   "alice",
		At:      started,
		Digest:  "sha256:req",
		Message: "default-approved by session policy kubecube-system/map-session-abc; executing once as alice",
	}
	request.Status.Execution = execution
	request.Status.Message = request.Status.DefaultApproval.Message
	return request
}

func TestFreshDefaultApprovedClaimIsLeftAlone(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-5 * time.Second))
	execution := &appv1.ModificationExecution{AttemptUID: "attempt-auto-1", Executor: "alice", StartedAt: &started}
	request := newDefaultApprovedRequest(started, execution)
	r, c := newReconciler(t, testNow, 30*time.Second, request)

	result := reconcileOnce(t, r)
	if result.RequeueAfter != 25*time.Second {
		t.Fatalf("RequeueAfter = %s, want 25s", result.RequeueAfter)
	}
	got := readRequest(t, c)
	if got.Status.Phase != appv1.ModificationRequestPhaseExecuting {
		t.Fatalf("phase = %s, want Executing", got.Status.Phase)
	}
	if got.Status.Execution == nil || got.Status.Execution.FinishedAt != nil {
		t.Fatalf("fresh default-approved execution was touched: %+v", got.Status.Execution)
	}
	if got.Status.DefaultApproval == nil || got.Status.DefaultApproval.Policy.Name != "map-session-abc" {
		t.Fatalf("default approval was lost: %+v", got.Status.DefaultApproval)
	}
}

func TestStaleDefaultApprovedExecutionBecomesUnknown(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-2 * time.Minute))
	execution := &appv1.ModificationExecution{
		AttemptUID: "attempt-auto-1", Executor: "alice", StartedAt: &started, MemberRequestUID: "member-1",
	}
	request := newDefaultApprovedRequest(started, execution)
	r, c := newReconciler(t, testNow, 30*time.Second, request)

	reconcileOnce(t, r)
	got := readRequest(t, c)
	if got.Status.Phase != appv1.ModificationRequestPhaseUnknown {
		t.Fatalf("phase = %s, want Unknown", got.Status.Phase)
	}
	if got.Status.Execution == nil || got.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeUnknown || got.Status.Execution.FinishedAt == nil {
		t.Fatalf("execution = %+v, want an Unknown finished attempt", got.Status.Execution)
	}
	if got.Status.Execution.AttemptUID != "attempt-auto-1" || got.Status.Execution.Executor != "alice" || got.Status.Execution.MemberRequestUID != "member-1" {
		t.Fatalf("execution identity changed: %+v", got.Status.Execution)
	}
	if got.Status.DefaultApproval == nil || got.Status.DefaultApproval.Policy.Name != "map-session-abc" ||
		got.Status.DefaultApproval.Owner != "alice" || got.Status.DefaultApproval.Digest != "sha256:req" {
		t.Fatalf("default approval was lost: %+v", got.Status.DefaultApproval)
	}
	if got.Status.Consent != nil || len(got.Status.Approvals) != 0 {
		t.Fatalf("expired default-approved claim recorded a human decision: %+v", got.Status)
	}
}

func TestRecordedDefaultApprovedResultIsNotOverwritten(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-2 * time.Minute))
	finished := metav1.NewTime(testNow.Add(-time.Minute))
	execution := &appv1.ModificationExecution{
		AttemptUID: "attempt-auto-1", Executor: "alice", StartedAt: &started, FinishedAt: &finished,
		Outcome: appv1.ModificationExecutionOutcomeApplied,
	}
	request := newDefaultApprovedRequest(started, execution)
	request.Status.Phase = appv1.ModificationRequestPhaseApplied
	r, c := newReconciler(t, testNow, 30*time.Second, request)

	reconcileOnce(t, r)
	got := readRequest(t, c)
	if got.Status.Phase != appv1.ModificationRequestPhaseApplied ||
		got.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("recorded default-approved result was overwritten: %+v", got.Status)
	}
	if got.Status.DefaultApproval == nil || got.Status.DefaultApproval.Policy.Name != "map-session-abc" {
		t.Fatalf("default approval was lost: %+v", got.Status.DefaultApproval)
	}
}
