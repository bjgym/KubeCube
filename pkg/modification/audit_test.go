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

package modification

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func auditTestRequest() *appv1.ModificationRequest {
	deadline := metav1.NewTime(time.Date(2026, 12, 20, 3, 30, 0, 0, time.UTC))
	consentAt := metav1.NewTime(time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC))
	firstAt := metav1.NewTime(time.Date(2026, 12, 20, 3, 5, 0, 0, time.UTC))
	escalatedAt := metav1.NewTime(time.Date(2026, 12, 20, 3, 0, 1, 0, time.UTC))
	return &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-audit-1", Namespace: "kubecube-system"},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: "kubecube-system", Name: "agent-a", UID: "sess-1"},
			GroupRef:   appv1.GroupRef{Namespace: "kubecube-system", Name: "grp-a", UID: "grp-1"},
			Target: appv1.ModificationTarget{
				Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web",
				UID: "target-uid", ResourceVersion: "42",
			},
			Operation:        appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1"},
			Preview:          appv1.ModificationPreview{Summary: "scale to 3", SnapshotRef: &appv1.ObjectRef{Namespace: "kubecube-system", Name: "mr-audit-1-tech", UID: "cm-1"}},
			Reason:           "capacity for a release",
			RequestDigest:    "sha256:req",
			RequestedTimeout: &metav1.Duration{Duration: 2 * time.Hour},
			ArgsDigest:       "sha256:args",
			IdempotencyKey:   "key-1",
		},
		Status: appv1.ModificationRequestStatus{
			Phase:                      appv1.ModificationRequestPhaseApplied,
			Owner:                      "alice",
			Environment:                appv1.EnvironmentProd,
			RequiredAuthorityApprovers: 2,
			DecisionDeadline:           &deadline,
			Approvals: []appv1.ApprovalRecord{
				{User: "bob", At: firstAt, Digest: "sha256:req"},
				{User: "carol", At: consentAt, Digest: "sha256:req"},
			},
			Consent:    &appv1.ConsentRecord{User: "alice", Decision: appv1.ConsentDecisionApprove, At: consentAt, Digest: "sha256:req"},
			Escalation: &appv1.EscalationRecord{Reason: "InsufficientAuthority", At: escalatedAt},
			Policies:   []appv1.ObjectRef{{Namespace: "kubecube-system", Name: "map-prod", UID: "policy-1"}},
			Execution: &appv1.ModificationExecution{
				AttemptUID: "attempt-1", Executor: "carol", Outcome: appv1.ModificationExecutionOutcomeApplied,
				MemberRequestUID: "member-1", Message: "applied",
				StartedAt: &consentAt, FinishedAt: &firstAt,
			},
			Message: "the change was applied by carol",
		},
	}
}

func TestNewAuditRecordCarriesChainAndLedger(t *testing.T) {
	request := auditTestRequest()
	record := NewAuditRecord("execute", request)

	if record.Event != "execute" || record.RequestID != "mr-audit-1" || record.RequestNamespace != "kubecube-system" {
		t.Fatalf("identity = %+v", record)
	}
	if record.Phase != "Applied" || record.Outcome != "" {
		t.Fatalf("phase/outcome = %q/%q, want Applied and unset outcome", record.Phase, record.Outcome)
	}
	if record.Owner != "alice" || record.SessionUID != "sess-1" || record.SessionName != "agent-a" ||
		record.GroupUID != "grp-1" || record.GroupName != "grp-a" {
		t.Fatalf("identities = %+v", record)
	}
	if record.Tool != string(appv1.ToolRequestScaleWorkload) {
		t.Fatalf("tool = %q", record.Tool)
	}
	wantTarget := AuditTarget{Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web", UID: "target-uid", ResourceVersion: "42"}
	if record.Target != wantTarget {
		t.Fatalf("target = %+v, want %+v", record.Target, wantTarget)
	}
	if record.ArgsDigest != "sha256:args" || record.RequestDigest != "sha256:req" || record.IdempotencyKey != "key-1" {
		t.Fatalf("digests = %+v", record)
	}
	if record.RequestedTimeout != "2h0m0s" {
		t.Fatalf("requested timeout = %q, want 2h0m0s", record.RequestedTimeout)
	}
	if record.DecisionDeadline != "2026-12-20T03:30:00Z" {
		t.Fatalf("deadline = %q", record.DecisionDeadline)
	}
	if record.RequiredAuthorityApprovers != 2 || record.RemainingApprovals != 0 {
		t.Fatalf("quorum = %d required, %d remaining, want 2/0", record.RequiredAuthorityApprovers, record.RemainingApprovals)
	}
	if len(record.Approvals) != 2 || record.Approvals[0].Order != 1 || record.Approvals[0].User != "bob" ||
		record.Approvals[1].Order != 2 || record.Approvals[1].User != "carol" || record.Approvals[1].Digest != "sha256:req" {
		t.Fatalf("approvals = %+v", record.Approvals)
	}
	if record.Consent == nil || record.Consent.User != "alice" || record.Consent.Decision != "approve" || record.Consent.At != "2026-12-20T03:00:00Z" {
		t.Fatalf("consent = %+v", record.Consent)
	}
	if record.Escalation == nil || record.Escalation.Reason != "InsufficientAuthority" {
		t.Fatalf("escalation = %+v", record.Escalation)
	}
	if len(record.Policies) != 1 || record.Policies[0] != (AuditRef{Namespace: "kubecube-system", Name: "map-prod", UID: "policy-1"}) {
		t.Fatalf("policies = %+v", record.Policies)
	}
	if record.SnapshotRef == nil || record.SnapshotRef.Name != "mr-audit-1-tech" || record.SnapshotRef.UID != "cm-1" {
		t.Fatalf("snapshot ref = %+v", record.SnapshotRef)
	}
	if record.Execution == nil || record.Execution.AttemptUID != "attempt-1" || record.Execution.Executor != "carol" ||
		record.Execution.Outcome != "Applied" || record.Execution.MemberRequestUID != "member-1" ||
		record.Execution.StartedAt != "2026-12-20T03:00:00Z" || record.Execution.FinishedAt != "2026-12-20T03:05:00Z" {
		t.Fatalf("execution = %+v", record.Execution)
	}
	if record.Message != "the change was applied by carol" {
		t.Fatalf("message = %q", record.Message)
	}

	encoded := record.JSON()
	if !json.Valid([]byte(encoded)) {
		t.Fatalf("audit record is not valid JSON: %s", encoded)
	}
	// The record carries digests and metadata, never the preview YAML or the
	// object content itself.
	if strings.Contains(encoded, "capacity for a release") {
		t.Fatalf("record leaked the untrusted request reason: %s", encoded)
	}
	for _, forbidden := range []string{"spec:", "replicas:", "example/web", "data:"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("record leaked object content %q: %s", forbidden, encoded)
		}
	}
}

func TestAuditRemainingQuorumReflectsMissingApprovals(t *testing.T) {
	cases := []struct {
		name      string
		phase     appv1.ModificationRequestPhase
		required  int
		approvals int
		remaining int
	}{
		{"pending-user", appv1.ModificationRequestPhasePendingUser, 2, 0, 2},
		{"owner-counted", appv1.ModificationRequestPhasePendingAuthority, 2, 1, 1},
		{"owner-escalated", appv1.ModificationRequestPhasePendingAuthority, 2, 0, 2},
		{"quorum-reached", appv1.ModificationRequestPhaseApplied, 2, 2, 0},
		{"rejected-before-quorum", appv1.ModificationRequestPhaseRejected, 2, 1, 1},
		{"timed-out-before-quorum", appv1.ModificationRequestPhaseTimedOut, 2, 0, 2},
		{"cancelled-before-quorum", appv1.ModificationRequestPhaseCancelled, 2, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := &appv1.ModificationRequest{}
			request.Status.Phase = tc.phase
			request.Status.RequiredAuthorityApprovers = tc.required
			for i := 0; i < tc.approvals; i++ {
				request.Status.Approvals = append(request.Status.Approvals, appv1.ApprovalRecord{User: "u", Digest: "sha256:req"})
			}
			record := NewAuditRecord("consent", request)
			if record.RemainingApprovals != tc.remaining {
				t.Fatalf("remaining = %d, want %d (required %d, approvals %d)", record.RemainingApprovals, tc.remaining, tc.required, tc.approvals)
			}
			record.SetAction("consent-approve", "alice", 0, false, time.Time{}, "sha256:req", "")
			if record.Action == nil || record.Action.RemainingApprovals != tc.remaining {
				t.Fatalf("action remaining = %+v, want %d", record.Action, tc.remaining)
			}
		})
	}
}

func TestApprovalOrderMatchesActorAndTime(t *testing.T) {
	request := auditTestRequest()
	first := time.Date(2026, 12, 20, 3, 5, 0, 0, time.UTC)
	second := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	if got := ApprovalOrder(request, "bob", time.Time{}); got != 1 {
		t.Fatalf("bob order = %d, want 1", got)
	}
	if got := ApprovalOrder(request, "carol", time.Time{}); got != 2 {
		t.Fatalf("carol order = %d, want 2", got)
	}
	if got := ApprovalOrder(request, "bob", first); got != 1 {
		t.Fatalf("bob at recorded time = %d, want 1", got)
	}
	if got := ApprovalOrder(request, "bob", second); got != 0 {
		t.Fatalf("bob at carol's time = %d, want 0", got)
	}
	if got := ApprovalOrder(request, "dave", time.Time{}); got != 0 {
		t.Fatalf("unrecorded actor order = %d, want 0", got)
	}
	record := NewAuditRecord("approve", request)
	record.SetAction("reject", "dave", len(request.Status.Approvals)+1, false, second, request.Spec.RequestDigest, "rejected")
	if record.Action == nil || record.Action.Order != 3 || record.Action.Recorded ||
		record.Action.Action != "reject" || record.Action.Actor != "dave" || record.Action.RemainingApprovals != 0 {
		t.Fatalf("rejection action = %+v", record.Action)
	}
}

func TestDefaultApprovedAuditRecordReportsNoRemainingApprovals(t *testing.T) {
	at := metav1.NewTime(time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC))
	started := metav1.NewTime(time.Date(2026, 12, 20, 3, 0, 1, 0, time.UTC))
	finished := metav1.NewTime(time.Date(2026, 12, 20, 3, 0, 2, 0, time.UTC))
	request := auditTestRequest()
	request.Status.Phase = appv1.ModificationRequestPhaseApplied
	request.Status.Consent = nil
	request.Status.Escalation = nil
	request.Status.Approvals = nil
	// A prod request still records two authority approvers, but the session's
	// embedded policy grant bypassed the human quorum so none are missing.
	request.Status.RequiredAuthorityApprovers = 2
	sessionRef := appv1.ObjectRef{Namespace: "kubecube-system", Name: "agent-a", UID: "sess-1"}
	request.Status.Policies = append([]appv1.ObjectRef{sessionRef}, request.Status.Policies...)
	request.Status.DefaultApproval = &appv1.DefaultApprovalRecord{
		Policy:  sessionRef,
		Tool:    appv1.ToolRequestScaleWorkload,
		Owner:   "alice",
		At:      at,
		Digest:  "sha256:req",
		Message: "default-approved by session policy kubecube-system/agent-a; executing once as alice",
	}
	request.Status.Execution = &appv1.ModificationExecution{
		AttemptUID: "attempt-1", Executor: "alice", Outcome: appv1.ModificationExecutionOutcomeApplied,
		MemberRequestUID: "member-1", Message: "applied", StartedAt: &started, FinishedAt: &finished,
	}
	request.Status.Message = "applied"

	record := NewAuditRecord("default-approve", request)
	if record.Event != "default-approve" || record.Phase != "Applied" || record.Owner != "alice" {
		t.Fatalf("identity = %+v", record)
	}
	if record.RemainingApprovals != 0 {
		t.Fatalf("remaining approvals = %d, want 0 for a default-approved request", record.RemainingApprovals)
	}
	if record.DefaultApproval == nil {
		t.Fatal("record lost the default approval")
	}
	if record.DefaultApproval.Policy != (AuditRef{Namespace: "kubecube-system", Name: "agent-a", UID: "sess-1"}) ||
		record.DefaultApproval.Tool != string(appv1.ToolRequestScaleWorkload) ||
		record.DefaultApproval.Owner != "alice" ||
		record.DefaultApproval.At != "2026-12-20T03:00:00Z" ||
		record.DefaultApproval.Digest != "sha256:req" ||
		record.DefaultApproval.Message != request.Status.DefaultApproval.Message {
		t.Fatalf("default approval = %+v", record.DefaultApproval)
	}
	if record.Consent != nil || len(record.Approvals) != 0 || record.Escalation != nil || record.RejectedByPolicy != nil {
		t.Fatalf("default-approved record carried a human decision: %+v", record)
	}
	if record.Execution == nil || record.Execution.Executor != "alice" || record.Execution.Outcome != "Applied" ||
		record.Execution.AttemptUID != "attempt-1" || record.Execution.MemberRequestUID != "member-1" {
		t.Fatalf("execution = %+v", record.Execution)
	}

	record.SetAction("default-approve", "alice", 0, true, at.Time, record.RequestDigest, record.Message)
	if record.Action == nil || record.Action.Action != "default-approve" || record.Action.Actor != "alice" ||
		!record.Action.Recorded || record.Action.Order != 0 || record.Action.RemainingApprovals != 0 ||
		record.Action.Digest != "sha256:req" {
		t.Fatalf("default-approve action = %+v", record.Action)
	}

	encoded := record.JSON()
	if !json.Valid([]byte(encoded)) {
		t.Fatalf("record is not valid JSON: %s", encoded)
	}
	for _, want := range []string{
		`"defaultApproval":{`,
		`"policy":{"namespace":"kubecube-system","name":"agent-a","uid":"sess-1"}`,
		`"owner":"alice"`,
		`"digest":"sha256:req"`,
		`"remainingApprovals":0`,
	} {
		if !strings.Contains(encoded, want) {
			t.Fatalf("record JSON %s does not contain %s", encoded, want)
		}
	}
	for _, forbidden := range []string{`"consent"`, `"approvals"`, `"escalation"`, "capacity for a release", "spec:", "data:"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("default-approved record JSON leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestNewAuditRecordHandlesPolicyRejectionAndNil(t *testing.T) {
	rejected := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-policy", Namespace: "kubecube-system"},
		Status: appv1.ModificationRequestStatus{
			Phase:                      appv1.ModificationRequestPhaseRejected,
			Owner:                      "alice",
			RequiredAuthorityApprovers: 2,
			RejectedByPolicy:           &appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-deny", UID: "policy-deny"},
			Message:                    "rejected by modification approval policy kubecube-system/map-deny",
		},
	}
	record := NewAuditRecord("create", rejected)
	if record.RejectedByPolicy == nil || record.RejectedByPolicy.Name != "map-deny" || record.RejectedByPolicy.UID != "policy-deny" {
		t.Fatalf("rejectedByPolicy = %+v", record.RejectedByPolicy)
	}
	if record.RemainingApprovals != 2 {
		t.Fatalf("remaining after policy rejection = %d, want 2 missing approvals", record.RemainingApprovals)
	}
	empty := NewAuditRecord("deny", nil)
	if empty.RequestID != "" || !json.Valid([]byte(empty.JSON())) {
		t.Fatalf("nil-request record = %+v", empty)
	}
}
