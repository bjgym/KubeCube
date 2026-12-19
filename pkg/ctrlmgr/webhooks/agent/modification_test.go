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

package agent

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
)

func int32Value(v int32) *int32 { return &v }

func validModificationRequest(environment appv1.Environment, required int) *appv1.ModificationRequest {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	deadline := metav1.NewTime(now.Add(15 * time.Minute))
	request := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-0123456789abcdef", Namespace: "shop"},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: "shop", Name: "sess-1", UID: "session-uid"},
			GroupRef: appv1.GroupRef{
				Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "shop",
			},
			Target: appv1.ModificationTarget{
				Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment",
				Namespace: "shop", Name: "web", UID: "target-uid", ResourceVersion: "42",
			},
			Operation: appv1.ModificationOperation{
				Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: int32Value(3),
			},
			Preview: appv1.ModificationPreview{
				Summary: "Scale shop/web from 2 to 3 replicas",
				Changes: []appv1.ModificationFieldChange{{Field: "spec.replicas", From: "2", To: "3"}},
				Impact:  "one more Pod",
			},
			Reason:         "release needs capacity",
			IdempotencyKey: "mod-1",
			ArgsDigest:     "sha256:args",
		},
		Status: appv1.ModificationRequestStatus{
			Phase:                      appv1.ModificationRequestPhasePendingUser,
			Owner:                      "alice",
			Environment:                environment,
			RequiredAuthorityApprovers: required,
			DecisionDeadline:           &deadline,
		},
	}
	digest, err := modification.RequestDigest(request.Name, request.Spec.Target, request.Spec.Operation, request.Spec.Preview, request.Spec.RequestedTimeout)
	if err != nil {
		panic(err)
	}
	request.Spec.RequestDigest = digest
	return request
}

func consentApprove(request *appv1.ModificationRequest, user string) {
	request.Status.Consent = &appv1.ConsentRecord{
		User: user, Decision: appv1.ConsentDecisionApprove, At: metav1.Now(), Digest: request.Spec.RequestDigest,
	}
}

func appendApproval(request *appv1.ModificationRequest, user string) {
	request.Status.Approvals = append(request.Status.Approvals, appv1.ApprovalRecord{
		User: user, At: metav1.Now(), Digest: request.Spec.RequestDigest,
	})
}

func claim(request *appv1.ModificationRequest, executor string) {
	now := metav1.Now()
	request.Status.Phase = appv1.ModificationRequestPhaseExecuting
	request.Status.Execution = &appv1.ModificationExecution{
		AttemptUID: "attempt-1", Executor: executor, StartedAt: &now,
	}
}

func TestValidateModificationRequestCreate(t *testing.T) {
	valid := validModificationRequest(appv1.EnvironmentProd, 2)
	if err := ValidateModificationRequest(valid); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}

	// CRDs with a status subresource drop status on create: the empty record is
	// admitted, then the API writes the validated initial status.
	fresh := valid.DeepCopy()
	fresh.Status = appv1.ModificationRequestStatus{}
	if err := ValidateModificationRequest(fresh); err != nil {
		t.Fatalf("fresh record with no status refused: %v", err)
	}
	if err := ValidateModificationRequestUpdate(fresh, valid.DeepCopy()); err != nil {
		t.Fatalf("initial status update refused: %v", err)
	}
	badInitial := valid.DeepCopy()
	badInitial.Status.Phase = appv1.ModificationRequestPhaseExecuting
	if err := ValidateModificationRequestUpdate(fresh, badInitial); err == nil {
		t.Fatal("initial status update straight to Executing must be refused")
	}
	badPhase := valid.DeepCopy()
	badPhase.Status.Phase = appv1.ModificationRequestPhasePendingAuthority
	badPhase.Status.Escalation = &appv1.EscalationRecord{Reason: "QuorumNotMet", At: metav1.Now()}
	if err := ValidateModificationRequestUpdate(fresh, badPhase); err == nil {
		t.Fatal("initial status update to PendingAuthority must be refused")
	}

	// A policy rejection at creation carries the policy identity and no human ledger.
	rejected := valid.DeepCopy()
	rejected.Status.Phase = appv1.ModificationRequestPhaseRejected
	rejected.Status.RejectedByPolicy = &appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-platform-abc", UID: "policy-uid"}
	rejected.Status.Message = "rejected by policy"
	if err := ValidateModificationRequest(rejected); err != nil {
		t.Fatalf("policy rejection refused: %v", err)
	}

	tamperedDigest := valid.DeepCopy()
	tamperedDigest.Spec.RequestDigest = "sha256:other"
	if err := ValidateModificationRequest(tamperedDigest); err == nil {
		t.Fatal("tampered digest must be refused")
	}

	wrongQuorum := valid.DeepCopy()
	wrongQuorum.Status.RequiredAuthorityApprovers = 1
	if err := ValidateModificationRequest(wrongQuorum); err == nil {
		t.Fatal("a prod request with one required approver must be refused")
	}

	forgedPreview := valid.DeepCopy()
	forgedPreview.Spec.Preview.Changes[0].To = "5"
	if err := ValidateModificationRequest(forgedPreview); err == nil {
		t.Fatal("a preview that disagrees with the operation must be refused")
	}

	noSummary := valid.DeepCopy()
	noSummary.Spec.Preview.Summary = ""
	if err := ValidateModificationRequest(noSummary); err == nil {
		t.Fatal("a preview without summary must be refused")
	}

	badKind := valid.DeepCopy()
	badKind.Spec.Target.Kind = "Secret"
	if err := ValidateModificationRequest(badKind); err == nil {
		t.Fatal("a Secret target must be refused")
	}

	noPin := valid.DeepCopy()
	noPin.Spec.Target.ResourceVersion = ""
	if err := ValidateModificationRequest(noPin); err == nil {
		t.Fatal("a target without resourceVersion must be refused")
	}
}

func TestOwnerConsentEscalatesAndAuthorityExecutes(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentProd, 2)
	if err := ValidateModificationRequest(initial); err != nil {
		t.Fatalf("initial request refused: %v", err)
	}

	escalated := initial.DeepCopy()
	consentApprove(escalated, "alice")
	appendApproval(escalated, "alice")
	now := metav1.Now()
	escalated.Status.Escalation = &appv1.EscalationRecord{Reason: "QuorumNotMet", At: now}
	escalated.Status.Phase = appv1.ModificationRequestPhasePendingAuthority
	if err := ValidateModificationRequestUpdate(initial, escalated); err != nil {
		t.Fatalf("owner escalation refused: %v", err)
	}

	executing := escalated.DeepCopy()
	appendApproval(executing, "bob")
	claim(executing, "bob")
	if err := ValidateModificationRequestUpdate(escalated, executing); err != nil {
		t.Fatalf("final approval claim refused: %v", err)
	}

	// An execution claim cannot be rewritten to another executor.
	competing := escalated.DeepCopy()
	appendApproval(competing, "carol")
	claim(competing, "carol")
	if err := ValidateModificationRequestUpdate(executing, competing); err == nil {
		t.Fatal("rewriting the execution claim must be refused")
	}

	applied := executing.DeepCopy()
	finished := metav1.Now()
	applied.Status.Phase = appv1.ModificationRequestPhaseApplied
	applied.Status.Execution.FinishedAt = &finished
	applied.Status.Execution.Outcome = appv1.ModificationExecutionOutcomeApplied
	applied.Status.Execution.Message = "accepted"
	applied.Status.Message = "accepted"
	if err := ValidateModificationRequestUpdate(executing, applied); err != nil {
		t.Fatalf("finished execution refused: %v", err)
	}

	if err := ValidateModificationRequestUpdate(applied, applied.DeepCopy()); err != nil {
		t.Fatalf("unchanged terminal status refused: %v", err)
	}
	rewritten := applied.DeepCopy()
	rewritten.Status.Execution.Outcome = appv1.ModificationExecutionOutcomeFailed
	if err := ValidateModificationRequestUpdate(applied, rewritten); err == nil {
		t.Fatal("rewriting a terminal outcome must be refused")
	}
}

func TestOwnerWithLiveRBACExecutesDirectly(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentDev, 1)
	if err := ValidateModificationRequest(initial); err != nil {
		t.Fatalf("initial request refused: %v", err)
	}
	executing := initial.DeepCopy()
	consentApprove(executing, "alice")
	appendApproval(executing, "alice")
	claim(executing, "alice")
	if err := ValidateModificationRequestUpdate(initial, executing); err != nil {
		t.Fatalf("direct owner execution claim refused: %v", err)
	}
}

func TestAuthorityCannotApproveBeforeOwnerConsent(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentProd, 2)
	beforeConsent := initial.DeepCopy()
	appendApproval(beforeConsent, "bob")
	claim(beforeConsent, "bob")
	if err := ValidateModificationRequestUpdate(initial, beforeConsent); err == nil {
		t.Fatal("approval before owner consent must be refused")
	}
}

func TestOwnerRejectionAndTimeout(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentProd, 2)

	rejected := initial.DeepCopy()
	rejected.Status.Phase = appv1.ModificationRequestPhaseRejected
	rejected.Status.Consent = &appv1.ConsentRecord{
		User: "alice", Decision: appv1.ConsentDecisionReject, At: metav1.Now(), Digest: initial.Spec.RequestDigest,
	}
	rejected.Status.Message = "not now"
	if err := ValidateModificationRequestUpdate(initial, rejected); err != nil {
		t.Fatalf("owner rejection refused: %v", err)
	}

	timedOut := initial.DeepCopy()
	timedOut.Status.Phase = appv1.ModificationRequestPhaseTimedOut
	timedOut.Status.Message = "deadline passed"
	if err := ValidateModificationRequestUpdate(initial, timedOut); err != nil {
		t.Fatalf("timeout refused: %v", err)
	}

	cancelled := initial.DeepCopy()
	cancelled.Status.Phase = appv1.ModificationRequestPhaseCancelled
	cancelled.Status.Message = "withdrawn"
	if err := ValidateModificationRequestUpdate(initial, cancelled); err != nil {
		t.Fatalf("cancellation refused: %v", err)
	}

	// A terminal request cannot return to pending.
	if err := ValidateModificationRequestUpdate(timedOut, initial); err == nil {
		t.Fatal("TimedOut -> PendingUser must be refused")
	}
}

func TestSpecAndLedgerAreImmutable(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentProd, 2)
	edited := initial.DeepCopy()
	edited.Spec.Reason = "different reason"
	if err := ValidateModificationRequestUpdate(initial, edited); err == nil {
		t.Fatal("changing the reason must be refused")
	}

	first := initial.DeepCopy()
	consentApprove(first, "alice")
	appendApproval(first, "alice")
	first.Status.Escalation = &appv1.EscalationRecord{Reason: "QuorumNotMet", At: metav1.Now()}
	first.Status.Phase = appv1.ModificationRequestPhasePendingAuthority

	duplicate := first.DeepCopy()
	appendApproval(duplicate, "alice") // same digest but same user again
	duplicate.Status.Phase = appv1.ModificationRequestPhaseExecuting
	claim(duplicate, "alice")
	if err := ValidateModificationRequestUpdate(first, duplicate); err == nil {
		t.Fatal("duplicate approval by one user must be refused")
	}

	rewritten := first.DeepCopy()
	rewritten.Status.Approvals[0].Digest = "sha256:tampered"
	rewritten.Status.Approvals = append(rewritten.Status.Approvals, appv1.ApprovalRecord{User: "bob", At: metav1.Now(), Digest: rewritten.Spec.RequestDigest})
	rewritten.Status.Phase = appv1.ModificationRequestPhaseExecuting
	claim(rewritten, "bob")
	if err := ValidateModificationRequestUpdate(first, rewritten); err == nil {
		t.Fatal("rewriting a ledger entry must be refused")
	}

	removed := first.DeepCopy()
	removed.Status.Approvals = nil
	if err := ValidateModificationRequestUpdate(first, removed); err == nil {
		t.Fatal("removing an approval must be refused")
	}
}

func TestValidateModificationApprovalPolicy(t *testing.T) {
	valid := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-abc", Namespace: "kubecube-system"},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:           appv1.ModificationPolicyScopePlatform,
			DefaultAction:   appv1.ModificationPolicyDefaultActionReject,
			DecisionTimeout: &metav1.Duration{Duration: 5 * time.Minute},
			AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		},
	}
	if err := ValidateModificationApprovalPolicy(valid); err != nil {
		t.Fatalf("valid policy refused: %v", err)
	}
	moved := valid.DeepCopy()
	moved.Spec.Scope = appv1.ModificationPolicyScopeTenant
	moved.Spec.Tenant = "t1"
	if err := ValidateModificationApprovalPolicyUpdate(valid, moved); err == nil {
		t.Fatal("moving a policy's scope must be refused")
	}
	relaxed := valid.DeepCopy()
	relaxed.Spec.AllowedTools = []appv1.ToolName{appv1.ToolResourceApply}
	if err := ValidateModificationApprovalPolicy(relaxed); err == nil {
		t.Fatal("a policy naming a non-request tool must be refused")
	}
}
