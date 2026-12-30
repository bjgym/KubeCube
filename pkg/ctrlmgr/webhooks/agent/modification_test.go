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

// autoApproveRequest turns a pending request into the initial status a
// session's embedded policy writes: Executing with the single execution claim
// owned by the session owner and no human decisions. The recorded policy
// reference is the requesting session itself.
func autoApproveRequest(request *appv1.ModificationRequest, owner string) {
	now := metav1.Now()
	sessionRef := request.Spec.SessionRef
	request.Status.Phase = appv1.ModificationRequestPhaseExecuting
	request.Status.DefaultApproval = &appv1.DefaultApprovalRecord{
		Policy:  sessionRef,
		Tool:    request.Spec.Operation.Tool,
		Owner:   owner,
		At:      now,
		Digest:  request.Spec.RequestDigest,
		Message: "default-approved by session policy " + sessionRef.Namespace + "/" + sessionRef.Name + "; executing once as " + owner,
	}
	request.Status.Execution = &appv1.ModificationExecution{
		AttemptUID: "attempt-auto-1", Executor: owner, StartedAt: &now,
	}
	request.Status.Message = request.Status.DefaultApproval.Message
	request.Status.Policies = []appv1.ObjectRef{sessionRef}
}

func defaultApprovedRequest(environment appv1.Environment, required int) *appv1.ModificationRequest {
	request := validModificationRequest(environment, required)
	autoApproveRequest(request, "alice")
	return request
}

func TestValidateModificationRequestCreate(t *testing.T) {
	valid := validModificationRequest(appv1.EnvironmentProd, 1)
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
	wrongQuorum.Status.RequiredAuthorityApprovers = 2
	if err := ValidateModificationRequest(wrongQuorum); err == nil {
		t.Fatal("a new production request must use the owner-first approval rule")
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

func TestScopedDeploymentApproval(t *testing.T) {
	updateDigest := func(request *appv1.ModificationRequest) {
		t.Helper()
		spec := &request.Spec
		var err error
		spec.RequestDigest, err = modification.RequestDigest(request.Name, spec.Target, spec.Operation, spec.Preview, spec.RequestedTimeout)
		if err != nil {
			t.Fatal(err)
		}
	}
	create := validModificationRequest(appv1.EnvironmentProd, 1)
	create.Spec.GroupRef = appv1.GroupRef{}
	if err := ValidateModificationRequest(create); err != nil {
		t.Fatalf("scoped scale request refused: %v", err)
	}
	create.Spec.Target.UID = "namespace:shop-uid"
	create.Spec.Target.ResourceVersion = "absent"
	create.Spec.Operation = appv1.ModificationOperation{
		Tool: appv1.ToolRequestCreateDeployment, Version: "v1", Replicas: int32Value(0),
		Image: "registry.k8s.io/pause:3.10", Container: "pause",
	}
	desired, err := modification.DeploymentForCreate(create.Spec.Operation, create.Spec.Target)
	if err != nil {
		t.Fatal(err)
	}
	create.Spec.Preview, err = modification.BuildPreview(create.Spec.Operation.Tool, create.Spec.Operation, create.Spec.Target, desired, create.Name)
	if err != nil {
		t.Fatal(err)
	}
	updateDigest(create)
	remove := validModificationRequest(appv1.EnvironmentProd, 1)
	remove.Spec.GroupRef = appv1.GroupRef{}
	remove.Spec.Operation = appv1.ModificationOperation{Tool: appv1.ToolRequestDeleteWorkload, Version: "v1"}
	remove.Spec.Preview = appv1.ModificationPreview{Summary: "删除 shop/Deployment web"}
	updateDigest(remove)

	for _, request := range []*appv1.ModificationRequest{create, remove} {
		t.Run(string(request.Spec.Operation.Tool), func(t *testing.T) {
			if err := ValidateModificationRequest(request); err != nil {
				t.Fatalf("manual approval request refused: %v", err)
			}
			fresh := request.DeepCopy()
			fresh.Status = appv1.ModificationRequestStatus{}
			if err := ValidateModificationRequestUpdate(fresh, request); err != nil {
				t.Fatalf("manual approval initialization refused: %v", err)
			}
			auto := request.DeepCopy()
			autoApproveRequest(auto, "alice")
			if err := ValidateModificationRequestUpdate(fresh, auto); (err != nil) != (request == create) {
				t.Fatalf("unexpected standing approval result: %v", err)
			}
			partial := request.DeepCopy()
			partial.Spec.GroupRef.Name = "partial"
			if err := ValidateModificationRequest(partial); err == nil {
				t.Fatal("partial group reference accepted")
			}
			other := request.DeepCopy()
			other.Spec.Target.Kind = "StatefulSet"
			updateDigest(other)
			if err := ValidateModificationRequest(other); (err != nil) != (request == create) {
				t.Fatalf("unexpected StatefulSet validation result: %v", err)
			}
		})
	}
	forged := create.DeepCopy()
	forged.Spec.Preview.Changes[2].To = "example.invalid/other:v1"
	updateDigest(forged)
	if err := ValidateModificationRequest(forged); err == nil {
		t.Fatal("accepted forged image preview even with a matching digest")
	}
}

func TestOwnerConsentEscalatesAndAuthorityExecutes(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentProd, 1)
	if err := ValidateModificationRequest(initial); err != nil {
		t.Fatalf("initial request refused: %v", err)
	}

	escalated := initial.DeepCopy()
	consentApprove(escalated, "alice")
	now := metav1.Now()
	escalated.Status.Escalation = &appv1.EscalationRecord{Reason: modification.OwnerRequested, At: now}
	escalated.Status.Phase = appv1.ModificationRequestPhasePendingAuthority
	if err := ValidateModificationRequestUpdate(initial, escalated); err != nil {
		t.Fatalf("owner escalation refused: %v", err)
	}

	silent := escalated.DeepCopy()
	silent.Status.Escalation.Reason = "InsufficientAuthority"
	if err := ValidateModificationRequestUpdate(initial, silent); err == nil {
		t.Fatal("automatic escalation must not disclose a private request")
	}

	owner := escalated.DeepCopy()
	appendApproval(owner, "alice")
	claim(owner, "alice")
	if err := ValidateModificationRequestUpdate(escalated, owner); err == nil {
		t.Fatal("an escalated request cannot execute as its owner")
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
	initial := validModificationRequest(appv1.EnvironmentProd, 1)
	if err := ValidateModificationRequest(initial); err != nil {
		t.Fatalf("initial request refused: %v", err)
	}
	executing := initial.DeepCopy()
	consentApprove(executing, "alice")
	appendApproval(executing, "alice")
	claim(executing, "alice")
	forged := initial.DeepCopy()
	consentApprove(forged, "alice")
	appendApproval(forged, "bob")
	claim(forged, "bob")
	if err := ValidateModificationRequestUpdate(initial, forged); err == nil {
		t.Fatal("administrator execution requires a separate owner escalation")
	}
	if err := ValidateModificationRequestUpdate(initial, executing); err != nil {
		t.Fatalf("direct owner execution claim refused: %v", err)
	}
}

func TestAuthorityCannotApproveBeforeOwnerConsent(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentProd, 1)
	beforeConsent := initial.DeepCopy()
	appendApproval(beforeConsent, "bob")
	claim(beforeConsent, "bob")
	if err := ValidateModificationRequestUpdate(initial, beforeConsent); err == nil {
		t.Fatal("approval before owner consent must be refused")
	}
}

func TestOwnerRejectionAndTimeout(t *testing.T) {
	initial := validModificationRequest(appv1.EnvironmentProd, 1)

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

func TestValidateModificationRequestAcceptsInitialDefaultApproval(t *testing.T) {
	for _, tc := range []struct {
		name        string
		environment appv1.Environment
		required    int
	}{
		{"dev", appv1.EnvironmentDev, 1},
		{"prod", appv1.EnvironmentProd, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := defaultApprovedRequest(tc.environment, tc.required)
			if err := ValidateModificationRequest(request); err != nil {
				t.Fatalf("initial default-approved request refused: %v", err)
			}

			// The API creates the record first and writes this status next, so
			// the empty-status create and the initial status update must both
			// accept the exact same shape.
			fresh := request.DeepCopy()
			fresh.Status = appv1.ModificationRequestStatus{}
			if err := ValidateModificationRequest(fresh); err != nil {
				t.Fatalf("fresh record with a default-approved status refused: %v", err)
			}
			if err := ValidateModificationRequestUpdate(fresh, request.DeepCopy()); err != nil {
				t.Fatalf("initial status update with a default approval refused: %v", err)
			}

			// A guardrail policy recorded alongside the session policy is fine;
			// the default approval only has to name one of the recorded policies.
			guarded := request.DeepCopy()
			guarded.Status.Policies = append([]appv1.ObjectRef{
				{Namespace: "kubecube-system", Name: "map-platform-allow", UID: "policy-uid-platform"},
			}, guarded.Status.Policies...)
			if err := ValidateModificationRequest(guarded); err != nil {
				t.Fatalf("default approval with a guardrail policy refused: %v", err)
			}
		})
	}
}

func TestValidateModificationRequestRejectsMalformedDefaultApproval(t *testing.T) {
	now := metav1.Now()
	base := func() *appv1.ModificationRequest {
		return defaultApprovedRequest(appv1.EnvironmentDev, 1)
	}
	cases := []struct {
		name   string
		mutate func(*appv1.ModificationRequest)
	}{
		{"Executing without default approval", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval = nil
		}},
		{"pending with default approval", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhasePendingUser
		}},
		{"rejected with default approval", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhaseRejected
			r.Status.RejectedByPolicy = &appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-platform-deny", UID: "policy-uid-deny"}
			r.Status.Message = "rejected by policy"
		}},
		{"applied at creation", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhaseApplied
		}},
		{"failed at creation", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhaseFailed
		}},
		{"unknown at creation", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhaseUnknown
		}},
		{"timed out at creation", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhaseTimedOut
		}},
		{"cancelled at creation", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhaseCancelled
		}},
		{"PendingAuthority at creation", func(r *appv1.ModificationRequest) {
			r.Status.Phase = appv1.ModificationRequestPhasePendingAuthority
		}},
		{"default approval without execution claim", func(r *appv1.ModificationRequest) {
			r.Status.Execution = nil
		}},
		{"execution missing attempt UID", func(r *appv1.ModificationRequest) {
			r.Status.Execution.AttemptUID = ""
		}},
		{"execution missing executor", func(r *appv1.ModificationRequest) {
			r.Status.Execution.Executor = ""
		}},
		{"execution missing start time", func(r *appv1.ModificationRequest) {
			r.Status.Execution.StartedAt = nil
		}},
		{"execution already finished", func(r *appv1.ModificationRequest) {
			r.Status.Execution.FinishedAt = &now
		}},
		{"execution already has an outcome", func(r *appv1.ModificationRequest) {
			r.Status.Execution.Outcome = appv1.ModificationExecutionOutcomeApplied
		}},
		{"executor differs from default approver", func(r *appv1.ModificationRequest) {
			r.Status.Execution.Executor = "bob"
		}},
		{"default approval tool mismatch", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Tool = appv1.ToolRequestDeleteWorkload
		}},
		{"default approval tool not request-only", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Tool = appv1.ToolResourceApply
		}},
		{"default approval digest mismatch", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Digest = "sha256:other"
		}},
		{"default approval digest missing", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Digest = ""
		}},
		{"default approval owner mismatch", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Owner = "bob"
		}},
		{"default approval owner missing", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Owner = ""
		}},
		{"default approval time missing", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.At = metav1.Time{}
		}},
		{"default approval policy missing UID", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Policy.UID = ""
		}},
		{"default approval policy missing namespace", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Policy.Namespace = ""
		}},
		{"default approval policy missing name", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Policy.Name = ""
		}},
		{"default approval names another policy", func(r *appv1.ModificationRequest) {
			r.Status.DefaultApproval.Policy = appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-session-abc", UID: "policy-1"}
			r.Status.Policies = append(r.Status.Policies, r.Status.DefaultApproval.Policy)
		}},
		{"default approval policy not among recorded policies", func(r *appv1.ModificationRequest) {
			r.Status.Policies = []appv1.ObjectRef{{Namespace: "kubecube-system", Name: "map-other", UID: "policy-other"}}
		}},
		{"recorded policies missing", func(r *appv1.ModificationRequest) {
			r.Status.Policies = nil
		}},
		{"message missing", func(r *appv1.ModificationRequest) {
			r.Status.Message = ""
		}},
		{"owner consent recorded", func(r *appv1.ModificationRequest) {
			r.Status.Consent = &appv1.ConsentRecord{User: "alice", Decision: appv1.ConsentDecisionApprove, At: now, Digest: r.Spec.RequestDigest}
		}},
		{"authority approval recorded", func(r *appv1.ModificationRequest) {
			r.Status.Approvals = []appv1.ApprovalRecord{{User: "bob", At: now, Digest: r.Spec.RequestDigest}}
		}},
		{"escalation recorded", func(r *appv1.ModificationRequest) {
			r.Status.Escalation = &appv1.EscalationRecord{Reason: "InsufficientAuthority", At: now}
		}},
		{"policy rejection recorded", func(r *appv1.ModificationRequest) {
			r.Status.RejectedByPolicy = &appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-deny", UID: "policy-uid-deny"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := base()
			tc.mutate(request)
			if err := ValidateModificationRequest(request); err == nil {
				t.Fatal("ValidateModificationRequest accepted a malformed default-approved status")
			}
			fresh := base()
			fresh.Status = appv1.ModificationRequestStatus{}
			if err := ValidateModificationRequestUpdate(fresh, request); err == nil {
				t.Fatal("initial status update accepted a malformed default-approved status")
			}
		})
	}
}

func TestValidateModificationRequestDefaultApprovalTransitions(t *testing.T) {
	executing := defaultApprovedRequest(appv1.EnvironmentDev, 1)
	if err := ValidateModificationRequest(executing); err != nil {
		t.Fatalf("initial default-approved request refused: %v", err)
	}

	if err := ValidateModificationRequestUpdate(executing, executing.DeepCopy()); err != nil {
		t.Fatalf("unchanged Executing default-approved status refused: %v", err)
	}

	finish := func(phase appv1.ModificationRequestPhase, outcome appv1.ModificationExecutionOutcome, message string) *appv1.ModificationRequest {
		finishedAt := metav1.Now()
		request := executing.DeepCopy()
		request.Status.Phase = phase
		request.Status.Execution.FinishedAt = &finishedAt
		request.Status.Execution.Outcome = outcome
		request.Status.Execution.Message = message
		request.Status.Message = message
		return request
	}
	applied := finish(appv1.ModificationRequestPhaseApplied, appv1.ModificationExecutionOutcomeApplied, "the write was accepted")
	if err := ValidateModificationRequestUpdate(executing, applied); err != nil {
		t.Fatalf("Executing -> Applied refused: %v", err)
	}
	failed := finish(appv1.ModificationRequestPhaseFailed, appv1.ModificationExecutionOutcomeFailed, "the write definitely failed")
	if err := ValidateModificationRequestUpdate(executing, failed); err != nil {
		t.Fatalf("Executing -> Failed refused: %v", err)
	}
	unknown := finish(appv1.ModificationRequestPhaseUnknown, appv1.ModificationExecutionOutcomeUnknown, "the write outcome is unknown")
	if err := ValidateModificationRequestUpdate(executing, unknown); err != nil {
		t.Fatalf("Executing -> Unknown refused: %v", err)
	}

	// A terminal status is immutable.
	if err := ValidateModificationRequestUpdate(applied, applied.DeepCopy()); err != nil {
		t.Fatalf("unchanged terminal status refused: %v", err)
	}
	rewritten := applied.DeepCopy()
	rewritten.Status.Execution.Outcome = appv1.ModificationExecutionOutcomeFailed
	if err := ValidateModificationRequestUpdate(applied, rewritten); err == nil {
		t.Fatal("rewriting a terminal execution outcome of a default-approved request must be refused")
	}
	rephased := applied.DeepCopy()
	rephased.Status.Phase = appv1.ModificationRequestPhaseFailed
	if err := ValidateModificationRequestUpdate(applied, rephased); err == nil {
		t.Fatal("moving a default-approved request from Applied to Failed must be refused")
	}
	changedDefault := applied.DeepCopy()
	changedDefault.Status.DefaultApproval.Message = "a different explanation"
	if err := ValidateModificationRequestUpdate(applied, changedDefault); err == nil {
		t.Fatal("rewriting a recorded default approval must be refused")
	}
	removedDefault := applied.DeepCopy()
	removedDefault.Status.DefaultApproval = nil
	if err := ValidateModificationRequestUpdate(applied, removedDefault); err == nil {
		t.Fatal("removing a recorded default approval must be refused")
	}

	// While Executing, the attempt record and the default approval stay fixed.
	rewrittenAttempt := executing.DeepCopy()
	rewrittenAttempt.Status.Execution.AttemptUID = "attempt-auto-2"
	if err := ValidateModificationRequestUpdate(executing, rewrittenAttempt); err == nil {
		t.Fatal("rewriting the execution attempt of a default-approved request must be refused")
	}
	rewrittenApproval := executing.DeepCopy()
	rewrittenApproval.Status.DefaultApproval.Message = "rewritten"
	if err := ValidateModificationRequestUpdate(executing, rewrittenApproval); err == nil {
		t.Fatal("rewriting the default approval while Executing must be refused")
	}
	removedApproval := executing.DeepCopy()
	removedApproval.Status.DefaultApproval = nil
	if err := ValidateModificationRequestUpdate(executing, removedApproval); err == nil {
		t.Fatal("removing the default approval while Executing must be refused")
	}

	// An Executing claim can only finish; it cannot turn into a rejection,
	// cancellation or timeout.
	for _, phase := range []appv1.ModificationRequestPhase{
		appv1.ModificationRequestPhaseRejected, appv1.ModificationRequestPhaseCancelled, appv1.ModificationRequestPhaseTimedOut,
	} {
		other := executing.DeepCopy()
		other.Status.Phase = phase
		other.Status.Message = "withdrawn"
		other.Status.Execution = nil
		if err := ValidateModificationRequestUpdate(executing, other); err == nil {
			t.Fatalf("Executing default-approved request accepted transition to %s", phase)
		}
	}
}

func TestValidateModificationRequestDefaultApprovalCanOnlyBeRecordedAtCreation(t *testing.T) {
	now := metav1.Now()
	initial := validModificationRequest(appv1.EnvironmentDev, 1)
	if err := ValidateModificationRequest(initial); err != nil {
		t.Fatalf("initial pending request refused: %v", err)
	}
	humanExecuting := initial.DeepCopy()
	consentApprove(humanExecuting, "alice")
	appendApproval(humanExecuting, "alice")
	claim(humanExecuting, "alice")
	if err := ValidateModificationRequestUpdate(initial, humanExecuting); err != nil {
		t.Fatalf("human owner execution refused: %v", err)
	}
	lateDefault := &appv1.DefaultApprovalRecord{
		Policy:  humanExecuting.Spec.SessionRef,
		Tool:    appv1.ToolRequestScaleWorkload,
		Owner:   "alice",
		At:      now,
		Digest:  humanExecuting.Spec.RequestDigest,
		Message: "late default approval",
	}

	// A human-pending request cannot gain a default approval.
	pendingLate := initial.DeepCopy()
	pendingLate.Status.DefaultApproval = lateDefault
	if err := ValidateModificationRequestUpdate(initial, pendingLate); err == nil {
		t.Fatal("adding a default approval to a pending request must be refused")
	}

	// A human Executing request cannot gain one either, even with the owner
	// consent and authority approval that normally justify execution.
	autoHuman := humanExecuting.DeepCopy()
	autoHuman.Status.DefaultApproval = lateDefault
	autoHuman.Status.Message = lateDefault.Message
	if err := ValidateModificationRequestUpdate(humanExecuting, autoHuman); err == nil {
		t.Fatal("adding a default approval to an Executing request must be refused")
	}

	// A terminal human request cannot gain one.
	humanApplied := humanExecuting.DeepCopy()
	finishedAt := metav1.Now()
	humanApplied.Status.Phase = appv1.ModificationRequestPhaseApplied
	humanApplied.Status.Execution.FinishedAt = &finishedAt
	humanApplied.Status.Execution.Outcome = appv1.ModificationExecutionOutcomeApplied
	humanApplied.Status.Execution.Message = "applied"
	humanApplied.Status.Message = "applied"
	autoApplied := humanApplied.DeepCopy()
	autoApplied.Status.DefaultApproval = lateDefault
	if err := ValidateModificationRequestUpdate(humanApplied, autoApplied); err == nil {
		t.Fatal("adding a default approval to a terminal request must be refused")
	}
}

func TestValidateModificationApprovalPolicyRejectsSessionScope(t *testing.T) {
	// A session policy is not a standalone object: it lives on the AgentSession
	// (spec.modificationApproval). The webhook therefore refuses any policy that
	// still names the retired session scope, whatever else it carries.
	for _, scope := range []appv1.ModificationPolicyScope{
		appv1.ModificationPolicyScope("session"),
		appv1.ModificationPolicyScope("owner"),
		appv1.ModificationPolicyScope("cluster"),
		appv1.ModificationPolicyScope(""),
	} {
		policy := &appv1.ModificationApprovalPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "map-session-abc", Namespace: "kubecube-system"},
			Spec: appv1.ModificationApprovalPolicySpec{
				Scope:  scope,
				Tenant: "t1",
			},
		}
		if err := ValidateModificationApprovalPolicy(policy); err == nil {
			t.Fatalf("the webhook accepted a policy with scope %q; only tenant, project and platform are guardrails", scope)
		}
	}

	// The retired session-only fields are not part of the guardrail shape: an
	// update that tries to smuggle them in fails the JSON object's own shape
	// check only at the API boundary; here the typed policy proves the guardrail
	// scopes accept restrictions, never standing grants.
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
		t.Fatalf("valid platform guardrail refused: %v", err)
	}

	updated := valid.DeepCopy()
	updated.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
	updated.Spec.DecisionTimeout = &metav1.Duration{Duration: 10 * time.Minute}
	if err := ValidateModificationApprovalPolicyUpdate(valid, updated); err != nil {
		t.Fatalf("updating a guardrail's restrictions refused: %v", err)
	}

	// A guardrail cannot move to another scope or scope identity in place.
	movedScope := valid.DeepCopy()
	movedScope.Spec.Scope = appv1.ModificationPolicyScopeTenant
	movedScope.Spec.Tenant = "t1"
	if err := ValidateModificationApprovalPolicyUpdate(valid, movedScope); err == nil {
		t.Fatal("moving a guardrail to another scope must be refused")
	}
	movedKey := valid.DeepCopy()
	movedKey.Spec.Scope = appv1.ModificationPolicyScopeTenant
	movedKey.Spec.Tenant = "t1"
	oldTenant := valid.DeepCopy()
	oldTenant.Spec.Scope = appv1.ModificationPolicyScopeTenant
	oldTenant.Spec.Tenant = "t2"
	if err := ValidateModificationApprovalPolicyUpdate(oldTenant, movedKey); err == nil {
		t.Fatal("moving a tenant guardrail to another tenant must be refused")
	}

	// A session policy presented at a guardrail scope is still refused.
	rejecting := valid.DeepCopy()
	rejecting.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject
	if err := ValidateModificationApprovalPolicy(rejecting); err != nil {
		t.Fatalf("a rejecting guardrail without standing grants refused: %v", err)
	}
	if err := ValidateModificationApprovalPolicy(nil); err == nil {
		t.Fatal("a nil guardrail must be refused")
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
	if err := ValidateModificationApprovalPolicyUpdate(valid, relaxed); err == nil {
		t.Fatal("an update naming a non-request tool must be refused")
	}
	if err := ValidateModificationApprovalPolicyUpdate(nil, valid); err == nil {
		t.Fatal("an update with no previous object must be refused")
	}
	if err := ValidateModificationApprovalPolicyUpdate(valid, nil); err == nil {
		t.Fatal("an update with no current object must be refused")
	}

	// Tenant and project guardrails validate their own identity keys.
	tenant := &appv1.ModificationApprovalPolicy{Spec: appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant, Tenant: "t1"}}
	if err := ValidateModificationApprovalPolicy(tenant); err != nil {
		t.Fatalf("valid tenant guardrail refused: %v", err)
	}
	tenantWithProject := tenant.DeepCopy()
	tenantWithProject.Spec.Project = "p1"
	if err := ValidateModificationApprovalPolicy(tenantWithProject); err == nil {
		t.Fatal("a tenant guardrail naming a project must be refused")
	}
	project := &appv1.ModificationApprovalPolicy{Spec: appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject, Project: "p1"}}
	if err := ValidateModificationApprovalPolicy(project); err != nil {
		t.Fatalf("valid project guardrail refused: %v", err)
	}
	projectMissingKey := &appv1.ModificationApprovalPolicy{Spec: appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject}}
	if err := ValidateModificationApprovalPolicy(projectMissingKey); err == nil {
		t.Fatal("a project guardrail with no project must be refused")
	}
}

func TestDirectPreviewBindsArguments(t *testing.T) {
	r := validModificationRequest(appv1.EnvironmentDev, 1)
	s := &r.Spec
	s.Target.APIVersion, s.Target.Kind = "v1", "Pod"
	s.Operation = appv1.ModificationOperation{Tool: appv1.ToolPodExec, Version: modification.ToolVersion}
	s.Preview = appv1.ModificationPreview{Summary: "pod_exec Pod shop/web", Impact: s.ArgsDigest}
	s.RequestDigest, _ = modification.RequestDigest(r.Name, s.Target, s.Operation, s.Preview, nil)
	if err := ValidateModificationRequest(r); err != nil {
		t.Fatal(err)
	}
	s.GroupRef = appv1.GroupRef{Cluster: "member-a"}
	if ValidateModificationRequest(r) == nil {
		t.Fatal("incomplete group reference accepted")
	}
	s.GroupRef = appv1.GroupRef{}
	if err := ValidateModificationRequest(r); err != nil {
		t.Fatalf("scoped Pod exec: %v", err)
	}
	s.ArgsDigest = "other"
	if ValidateModificationRequest(r) == nil {
		t.Fatal("changed arguments accepted")
	}
}

func TestDirectLogicalTargetsAndCreationPins(t *testing.T) {
	live := func(apiVersion, kind string) appv1.ModificationTarget {
		return appv1.ModificationTarget{Cluster: "member-a", APIVersion: apiVersion, Kind: kind, Namespace: "shop", Name: "web", UID: "target-uid", ResourceVersion: "42"}
	}
	create := func(apiVersion, kind string) appv1.ModificationTarget {
		target := live(apiVersion, kind)
		target.UID = modification.CreationNamespacePrefix + "shop-uid"
		target.ResourceVersion = modification.CreationResourceVersion
		return target
	}
	const (
		envAPI = "app.kubecube.io/v1"
		appAPI = "agentenv.kubecube.io/v1"
	)
	cases := []struct {
		tool   appv1.ToolName
		target appv1.ModificationTarget
		create bool
	}{
		{appv1.ToolName("env_create"), create(envAPI, "AgentEnvironment"), true},
		{appv1.ToolName("app_env_create"), create(appAPI, "ApplicationEnvironment"), true},
		{appv1.ToolName("app_env_rebuild"), live(appAPI, "ApplicationEnvironment"), false},
		{appv1.ToolName("middleware_create"), live(envAPI, "AgentEnvironment"), false},
		{appv1.ToolResourceApply, live("apps/v1", "Deployment"), false},
		{appv1.ToolResourceApply, create("v1", "ConfigMap"), true},
		{appv1.ToolResourceDelete, live("v1", "Service"), false},
		{appv1.ToolName("project_create"), create(appAPI, "ProjectRepo"), true},
		{appv1.ToolName("project_delete"), live(appAPI, "ProjectRepo"), false},
		{appv1.ToolName("app_create"), create(appAPI, "ApplicationBlueprint"), true},
		{appv1.ToolName("app_update"), live(appAPI, "ApplicationBlueprint"), false},
		{appv1.ToolName("pipeline_run_cancel"), live(appAPI, "PipelineRun"), false},
	}
	for _, tc := range cases {
		t.Run(string(tc.tool), func(t *testing.T) {
			request := validModificationRequest(appv1.EnvironmentDev, 1)
			spec := &request.Spec
			spec.Target = tc.target
			spec.Operation = appv1.ModificationOperation{Tool: tc.tool, Version: modification.ToolVersion}
			spec.Preview = appv1.ModificationPreview{
				Summary: string(tc.tool) + " " + tc.target.Kind + " " + tc.target.Namespace + "/" + tc.target.Name,
				Impact:  spec.ArgsDigest,
			}
			var err error
			spec.RequestDigest, err = modification.RequestDigest(request.Name, spec.Target, spec.Operation, spec.Preview, spec.RequestedTimeout)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateModificationRequest(request); err != nil {
				t.Fatalf("direct request refused: %v", err)
			}
			if tc.create {
				unpinned := request.DeepCopy()
				unpinned.Spec.Target.UID, unpinned.Spec.Target.ResourceVersion = "", ""
				unpinned.Spec.RequestDigest, _ = modification.RequestDigest(unpinned.Name, unpinned.Spec.Target, unpinned.Spec.Operation, unpinned.Spec.Preview, nil)
				if ValidateModificationRequest(unpinned) == nil {
					t.Fatal("accepted an unpinned direct creation")
				}
			}
		})
	}
}
