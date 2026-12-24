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
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// A ChangeRequest created with a status is persisted without that status by
// the status subresource. The first reconciliation initializes the empty phase
// to Pending and leaves the fixed approval basis untouched.
func TestEmptyPhaseInitializesPendingAndKeepsApprovalBasis(t *testing.T) {
	change := newChange()
	change.Status.Phase = ""
	change.Status.RequiredApprovers = 3
	snapshot := &appv1.ApprovalSnapshot{
		Kind:              appv1.ApprovalSnapshotKindChangeRequest,
		Environment:       appv1.EnvironmentProd,
		RequiredApprovers: 3,
		CapturedAt:        metav1.Now(),
		Digest:            testDigest,
	}
	change.Status.ApprovalSnapshot = snapshot
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), changeSession(), change)

	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
	}
	if got.Status.RequiredApprovers != 3 {
		t.Errorf("requiredApprovers = %d, want the recorded 3", got.Status.RequiredApprovers)
	}
	if got.Status.ApprovalSnapshot == nil || got.Status.ApprovalSnapshot.RequiredApprovers != 3 ||
		got.Status.ApprovalSnapshot.Digest != testDigest {
		t.Errorf("approvalSnapshot = %+v, want the recorded basis", got.Status.ApprovalSnapshot)
	}
}

// The state transition uses the initialized Pending phase rather than the empty
// phase that was read, so a record with sufficient approvals reaches Accepted.
func TestEmptyPhaseTransitionsFromInitializedPending(t *testing.T) {
	change := newChange()
	change.Status.Phase = ""
	change.Status.RequiredApprovers = 2
	change.Status.ApprovalSnapshot = &appv1.ApprovalSnapshot{
		Kind:              appv1.ApprovalSnapshotKindChangeRequest,
		Environment:       appv1.EnvironmentProd,
		RequiredApprovers: 2,
		CapturedAt:        metav1.Now(),
		Digest:            testDigest,
	}
	change.Status.Approvals = []appv1.ApprovalRecord{
		{User: "reviewer-a", At: metav1.NewTime(time.Now().Add(-2 * time.Second))},
		{User: "reviewer-b", At: metav1.Now()},
	}
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), changeSession(), change)

	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q, want %q: %v", got.Status.Phase, appv1.ChangeRequestPhaseAccepted, got.Status.Conditions)
	}
}

// A status write by a stale pass must not remove an approval recorded after it
// read the object, and must not overwrite a later phase transition.
func TestStatusWritePreservesConcurrentApprovalsAndPhase(t *testing.T) {
	t.Run("approval recorded after the pass read", func(t *testing.T) {
		r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), newChange())
		stale := readChange(t, fakeClient)
		desired := stale.Status
		desired.Message = "waiting"

		latest := readChange(t, fakeClient)
		approve(t, fakeClient, latest, "reviewer-a")

		if err := r.writeStatus(context.Background(),
			types.NamespacedName{Namespace: testNamespace, Name: testChange},
			stale.Status, desired); err != nil {
			t.Fatalf("writing status: %v", err)
		}
		got := readChange(t, fakeClient)
		if len(got.Status.Approvals) != 1 || got.Status.Approvals[0].User != "reviewer-a" {
			t.Fatalf("approvals = %+v, want reviewer-a preserved", got.Status.Approvals)
		}
	})

	t.Run("phase changed after the pass read", func(t *testing.T) {
		r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), newChange())
		stale := readChange(t, fakeClient)
		desired := stale.Status
		desired.Phase = appv1.ChangeRequestPhaseAccepted

		latest := readChange(t, fakeClient)
		latest.Status.Phase = appv1.ChangeRequestPhaseRejected
		if err := fakeClient.Status().Update(context.Background(), latest); err != nil {
			t.Fatalf("recording the later rejection: %v", err)
		}

		if err := r.writeStatus(context.Background(),
			types.NamespacedName{Namespace: testNamespace, Name: testChange},
			stale.Status, desired); err != nil {
			t.Fatalf("writing status: %v", err)
		}
		got := readChange(t, fakeClient)
		if got.Status.Phase != appv1.ChangeRequestPhaseRejected {
			t.Fatalf("phase = %q, want the later Rejected phase preserved", got.Status.Phase)
		}
	})
}

func changeNeedingTwoApprovals() *appv1.ChangeRequest {
	change := newChange()
	change.Status.RequiredApprovers = 2
	change.Status.ApprovalSnapshot = &appv1.ApprovalSnapshot{
		Kind:              appv1.ApprovalSnapshotKindChangeRequest,
		Environment:       appv1.EnvironmentProd,
		RequiredApprovers: 2,
		CapturedAt:        metav1.Now(),
		Digest:            testDigest,
	}
	change.Status.Approvals = []appv1.ApprovalRecord{
		{User: "reviewer-a", At: metav1.NewTime(time.Now().Add(-2 * time.Second))},
		{User: "reviewer-b", At: metav1.Now()},
	}
	return change
}

// A requester recorded nowhere is filled from the trusted session owner, and
// the approvals already recorded can then be counted against that identity.
func TestRequesterIsFilledFromTrustedSession(t *testing.T) {
	change := changeNeedingTwoApprovals()
	change.Status.Requester = ""
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), changeSession(), change)

	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Requester != "alice" {
		t.Fatalf("requester = %q, want the session owner alice", got.Status.Requester)
	}
	if got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhaseAccepted)
	}
}

// A requester already recorded on the change stays the requester when the
// trusted session confirms it.
func TestExistingRequesterIsPreserved(t *testing.T) {
	change := changeNeedingTwoApprovals()
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), changeSession(), change)

	mustReconcile(t, r, testChange)

	got := readChange(t, fakeClient)
	if got.Status.Requester != "alice" {
		t.Fatalf("requester = %q, want the recorded alice preserved", got.Status.Requester)
	}
	if got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhaseAccepted)
	}
}

// Without a trusted session identity no approval may be counted and the change
// cannot be accepted, even when the status field names somebody or approvals
// are already recorded.
func TestMissingOrMismatchedSessionCannotAcceptOrCount(t *testing.T) {
	t.Run("no session", func(t *testing.T) {
		change := changeNeedingTwoApprovals()
		change.Status.Requester = ""
		r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), change)

		mustReconcile(t, r, testChange)

		got := readChange(t, fakeClient)
		if got.Status.Phase != appv1.ChangeRequestPhasePending {
			t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
		}
		if condition := conditionOf(got, ApprovalsSatisfiedCondition); condition == nil || condition.Status != metav1.ConditionFalse {
			t.Errorf("approvals condition = %+v, want it false", condition)
		}
	})

	t.Run("session replaced", func(t *testing.T) {
		change := changeNeedingTwoApprovals()
		session := changeSession()
		session.UID = types.UID("other-session-uid")
		r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), session, change)

		mustReconcile(t, r, testChange)

		got := readChange(t, fakeClient)
		if got.Status.Phase != appv1.ChangeRequestPhasePending {
			t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
		}
	})

	t.Run("session owner missing", func(t *testing.T) {
		change := changeNeedingTwoApprovals()
		change.Status.Requester = ""
		session := changeSession()
		session.Spec.Owner.User = ""
		r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), session, change)

		mustReconcile(t, r, testChange)

		got := readChange(t, fakeClient)
		if got.Status.Phase != appv1.ChangeRequestPhasePending {
			t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.ChangeRequestPhasePending)
		}
		if got.Status.Requester != "" {
			t.Errorf("requester = %q, want no requester filled from an ownerless session", got.Status.Requester)
		}
	})
}
