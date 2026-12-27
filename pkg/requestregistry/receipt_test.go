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

package requestregistry

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// A record that exists but has no phase yet is pending rather than unknown: the
// controller has not looked at it, and the caller can still wait.
func TestPermissionReceiptDefaultsToPending(t *testing.T) {
	request := &appv1.PermissionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"}}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.Kind != agentapi.RequestKindPermission {
		t.Errorf("kind = %q, want a permission request", receipt.Kind)
	}
	if receipt.Phase != PendingPhase {
		t.Errorf("phase = %q, want %q", receipt.Phase, PendingPhase)
	}
	if receipt.NextAction != agentapi.ActionAwait {
		t.Errorf("next action = %q, want await", receipt.NextAction)
	}
	if len(receipt.WaitingOn) != 1 || receipt.WaitingOn[0] != "owner" {
		t.Errorf("waitingOn = %v, want the owner", receipt.WaitingOn)
	}
	if receipt.RetryAfterSeconds == nil || *receipt.RetryAfterSeconds != RetryAfterSeconds {
		t.Errorf("retryAfterSeconds = %v, want %d", receipt.RetryAfterSeconds, RetryAfterSeconds)
	}
}

func TestPermissionReceiptRoutesOnlyExplicitEscalation(t *testing.T) {
	r := &appv1.PermissionRequest{}
	RecordReadConsent(r, "alice", true, metav1.Now())
	if got := ReceiptOfPermissionRequest(r).WaitingOn; len(got) != 1 || got[0] != "reviewer" {
		t.Fatalf("escalation waits on %v", got)
	}
	r.Status.Approvals = []appv1.ApprovalRecord{{User: "bob", At: metav1.Now()}}
	if got := ReceiptOfPermissionRequest(r).WaitingOn; len(got) != 1 || got[0] != "platform" {
		t.Fatalf("approved record waits on %v", got)
	}
	r.Status.Approvals[0].User = "alice"
	if ReadApproved(r, "alice") {
		t.Fatal("owner cannot provide the administrator decision")
	}
}

// An approved request is finished: the authorization exists and nothing else will
// move the record, so the receipt says done and stops suggesting a retry.
func TestApprovedPermissionReceiptIsDone(t *testing.T) {
	request := &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"},
		Status:     appv1.PermissionRequestStatus{Phase: appv1.PermissionRequestPhaseApproved},
	}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.Phase != "Approved" {
		t.Errorf("phase = %q, want Approved", receipt.Phase)
	}
	if receipt.NextAction != agentapi.ActionDone {
		t.Errorf("next action = %q, want done", receipt.NextAction)
	}
	if receipt.RetryAfterSeconds != nil {
		t.Errorf("a terminal receipt still suggests a retry after %d", *receipt.RetryAfterSeconds)
	}
	if len(receipt.WaitingOn) != 0 {
		t.Errorf("a terminal receipt still waits on %v", receipt.WaitingOn)
	}
}

// An accepted change is not done: a person still has to land it.
func TestAcceptedChangeReceiptAwaitsTheLander(t *testing.T) {
	request := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "cr-0001"},
		Status:     appv1.ChangeRequestStatus{Phase: appv1.ChangeRequestPhaseAccepted},
	}

	receipt := ReceiptOfChangeRequest(request)

	if receipt.Kind != agentapi.RequestKindChange {
		t.Errorf("kind = %q, want a change request", receipt.Kind)
	}
	if receipt.NextAction != agentapi.ActionAwait {
		t.Errorf("next action = %q, want await", receipt.NextAction)
	}
	if len(receipt.WaitingOn) != 1 || receipt.WaitingOn[0] != "lander" {
		t.Errorf("waitingOn = %v, want the person who lands it", receipt.WaitingOn)
	}
}

// A modification request records the deadline the approval stages share and the
// stage it is at, so a receipt says who it waits for and when it stops being
// answerable.
func TestModificationRequestReceipt(t *testing.T) {
	deadline := metav1.NewTime(time.Now().Add(10 * time.Minute).Truncate(time.Second))
	stages := []struct {
		phase     appv1.ModificationRequestPhase
		waitingOn string
	}{
		{appv1.ModificationRequestPhasePendingUser, "owner"},
		{appv1.ModificationRequestPhasePendingAuthority, "authority"},
		{appv1.ModificationRequestPhaseExecuting, "execution"},
	}

	for _, stage := range stages {
		request := &appv1.ModificationRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "mr-0001"},
			Status: appv1.ModificationRequestStatus{
				Phase:            stage.phase,
				DecisionDeadline: &deadline,
				Message:          "waiting for " + stage.waitingOn,
			},
		}

		receipt := ReceiptOfModificationRequest(request)

		if receipt.RequestID != "mr-0001" || receipt.Kind != agentapi.RequestKindModification {
			t.Errorf("receipt names %q/%q, want mr-0001 as a modification request", receipt.RequestID, receipt.Kind)
		}
		if receipt.Phase != string(stage.phase) || receipt.Message != "waiting for "+stage.waitingOn {
			t.Errorf("receipt phase/message = %q/%q, want the recorded stage", receipt.Phase, receipt.Message)
		}
		if receipt.NextAction != agentapi.ActionAwait {
			t.Errorf("next action = %q, want await", receipt.NextAction)
		}
		if len(receipt.WaitingOn) != 1 || receipt.WaitingOn[0] != stage.waitingOn {
			t.Errorf("WaitingOn(%q) = %v, want [%s]", stage.phase, receipt.WaitingOn, stage.waitingOn)
		}
		if receipt.ExpiresAt == nil || !receipt.ExpiresAt.Equal(deadline.Time) {
			t.Errorf("expiresAt = %v, want the recorded decision deadline %v", receipt.ExpiresAt, deadline.Time)
		}
		if receipt.RetryAfterSeconds == nil || *receipt.RetryAfterSeconds != RetryAfterSeconds {
			t.Errorf("retryAfterSeconds = %v, want %d", receipt.RetryAfterSeconds, RetryAfterSeconds)
		}
	}
}

// A modification request with no phase yet is pending at the owner's first
// stage, and one that recorded no deadline carries no expiry.
func TestModificationRequestReceiptDefaultsToPending(t *testing.T) {
	receipt := ReceiptOfModificationRequest(&appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-0001"},
	})

	if receipt.Phase != PendingPhase || receipt.NextAction != agentapi.ActionAwait {
		t.Errorf("receipt = %+v, want a pending modification request", receipt)
	}
	if len(receipt.WaitingOn) != 1 || receipt.WaitingOn[0] != "owner" {
		t.Errorf("waitingOn = %v, want the owner", receipt.WaitingOn)
	}
	if receipt.ExpiresAt != nil {
		t.Errorf("expiresAt = %v, want none without a recorded deadline", receipt.ExpiresAt)
	}
}

// A modification receipt links a human to the same stable console deep link
// the queue reads, with the request namespace and name carried as one query
// value so a name or namespace cannot split the link's parameters.
func TestModificationRequestReceiptLinksConsole(t *testing.T) {
	receipt := ReceiptOfModificationRequest(&appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Namespace: "test-gym", Name: "mr-0001"},
	})

	want := "/control/agent?tab=approvals&approval=modification&request=test-gym%2Fmr-0001"
	if got := receipt.Links["console"]; got != want {
		t.Errorf("console link = %q, want %q", got, want)
	}
}

// A phase that ends the request stops suggesting a retry and names nobody.
func TestTerminalModificationRequestReceiptIsDone(t *testing.T) {
	deadline := metav1.NewTime(time.Now())
	terminals := []appv1.ModificationRequestPhase{
		appv1.ModificationRequestPhaseApplied,
		appv1.ModificationRequestPhaseRejected,
		appv1.ModificationRequestPhaseTimedOut,
		appv1.ModificationRequestPhaseCancelled,
		appv1.ModificationRequestPhaseFailed,
		appv1.ModificationRequestPhaseUnknown,
	}

	for _, phase := range terminals {
		request := &appv1.ModificationRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "mr-0001"},
			Status: appv1.ModificationRequestStatus{
				Phase:            phase,
				DecisionDeadline: &deadline,
				Message:          "ended",
			},
		}

		receipt := ReceiptOfModificationRequest(request)

		if receipt.NextAction != agentapi.ActionDone {
			t.Errorf("receipt for %q = %+v, want done", phase, receipt)
		}
		if receipt.RetryAfterSeconds != nil {
			t.Errorf("a terminal receipt for %q still suggests a retry after %d", phase, *receipt.RetryAfterSeconds)
		}
		if len(receipt.WaitingOn) != 0 {
			t.Errorf("a terminal receipt for %q still waits on %v", phase, receipt.WaitingOn)
		}
		if receipt.Message != "ended" {
			t.Errorf("message = %q, want the recorded message", receipt.Message)
		}
	}
}

func TestSmokeTestReceipt(t *testing.T) {
	pending := ReceiptOfSmokeTest(appv1.SmokeTestRecord{Name: "st-0001"})
	if pending.Kind != agentapi.RequestKindSmoke || pending.Phase != PendingPhase {
		t.Errorf("receipt = %+v, want a pending smoke test", pending)
	}
	if len(pending.WaitingOn) != 1 || pending.WaitingOn[0] != "platform" {
		t.Errorf("waitingOn = %v, want the platform", pending.WaitingOn)
	}

	finished := metav1.NewTime(time.Now())
	succeeded := ReceiptOfSmokeTest(appv1.SmokeTestRecord{
		Name: "st-0001", Phase: "Succeeded", FinishedAt: &finished,
	})
	if succeeded.NextAction != agentapi.ActionDone {
		t.Errorf("next action = %q, want done", succeeded.NextAction)
	}
	if succeeded.ExpiresAt == nil {
		t.Error("a finished smoke test carries no finish time")
	}
}

// A TTL is what the clock decides on, and it is derived from the moment the
// record was written so that editing the record cannot extend its own life.
func TestPermissionReceiptExpiry(t *testing.T) {
	created := time.Now().Add(-time.Minute)
	request := &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-0001", CreationTimestamp: metav1.NewTime(created)},
		Spec:       appv1.PermissionRequestSpec{TTL: &metav1.Duration{Duration: time.Hour}},
	}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.ExpiresAt == nil {
		t.Fatal("a request with a TTL carries no expiry")
	}
	want := created.Add(time.Hour)
	if !receipt.ExpiresAt.Equal(want) {
		t.Errorf("expiry = %v, want %v", receipt.ExpiresAt, want)
	}
}

// A receipt that names the authorization the approval produced saves the caller a
// second call, and that name is the one thing it needs the record for.
func TestPermissionReceiptCarriesTheGrant(t *testing.T) {
	request := &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"},
		Status: appv1.PermissionRequestStatus{
			Phase:    appv1.PermissionRequestPhaseApproved,
			GrantRef: &appv1.ObjectRef{Namespace: "demo-space1", Name: "grant-pr-0001", UID: "grant-uid-1"},
		},
	}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.GrantRef == nil {
		t.Fatal("an approved request's receipt carries no grant")
	}
	if receipt.GrantRef.Name != "grant-pr-0001" || receipt.GrantRef.UID != "grant-uid-1" {
		t.Errorf("grantRef = %+v, want the authorization the request produced", receipt.GrantRef)
	}
}

func TestPermissionReceiptWithoutTTLDoesNotExpire(t *testing.T) {
	request := &appv1.PermissionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"}}
	if receipt := ReceiptOfPermissionRequest(request); receipt.ExpiresAt != nil {
		t.Errorf("a request with no TTL carries the expiry %v", receipt.ExpiresAt)
	}
}

func TestModificationReceiptNamesTheRecordedExecutor(t *testing.T) {
	request := &appv1.ModificationRequest{}
	request.Spec.Target = appv1.ModificationTarget{Cluster: "dev", Kind: "Deployment", Namespace: "test", Name: "web"}
	request.Status.Owner = "owner"
	request.Status.Phase = "Rejected"
	request.Status.RejectedByPolicy = &appv1.ObjectRef{}
	r := ReceiptOfModificationRequest(request)
	if r.ApprovalMode != "policy-rejected" || r.Executor != "" || r.Target == nil || r.Target.Name != "web" {
		t.Fatalf("rejection: %+v", r)
	}
	request.Status.RejectedByPolicy = nil
	request.Status.Execution = &appv1.ModificationExecution{Executor: "reviewer"}
	request.Status.Phase = "Applied"
	request.Status.Consent = &appv1.ConsentRecord{}
	r = ReceiptOfModificationRequest(request)
	if r.ApprovalMode != "manual" || r.Executor != "reviewer" {
		t.Fatalf("manual: %+v", r)
	}
	request.Status.DefaultApproval = &appv1.DefaultApprovalRecord{}
	request.Status.Consent = nil
	request.Status.Execution.Executor = "owner"
	r = ReceiptOfModificationRequest(request)
	if r.ApprovalMode != "automatic" || r.Executor != "owner" {
		t.Fatalf("automatic: %+v", r)
	}
}
