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
	"encoding/json"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	auditmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/modification"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

func captureReconcilerAudit(t *testing.T, r *Reconciler) *[]auditmw.Event {
	t.Helper()
	events := []auditmw.Event{}
	r.Audit = func(event *auditmw.Event) {
		if event != nil {
			events = append(events, *event)
		}
	}
	return &events
}

func decodeControllerAuditRecord(t *testing.T, event auditmw.Event) modification.AuditRecord {
	t.Helper()
	var record modification.AuditRecord
	if err := json.Unmarshal([]byte(event.RequestParameters), &record); err != nil {
		t.Fatalf("decoding audit record %q: %v", event.RequestParameters, err)
	}
	return record
}

func TestTimeoutEmitsStructuredInternalAuditEvent(t *testing.T) {
	deadline := testNow.Add(-time.Second)
	request := newRequest(appv1.ModificationRequestPhasePendingAuthority, deadline, nil)
	request.Spec.SessionRef = appv1.ObjectRef{Namespace: testNamespace, Name: "agent-a", UID: "sess-1"}
	request.Spec.GroupRef = appv1.GroupRef{Namespace: testNamespace, Name: "grp-a", UID: "grp-1"}
	request.Spec.ArgsDigest = "sha256:args"
	request.Spec.RequestDigest = "sha256:req"
	request.Status.RequiredAuthorityApprovers = 2
	request.Status.Approvals = []appv1.ApprovalRecord{
		{User: "bob", At: metav1.NewTime(testNow.Add(-time.Minute)), Digest: "sha256:req"},
	}
	r, _ := newReconciler(t, testNow, 0, request)
	events := captureReconcilerAudit(t, r)

	reconcileOnce(t, r)
	if len(*events) != 1 {
		t.Fatalf("timeout audit events = %d, want 1", len(*events))
	}
	event := (*events)[0]
	if event.EventName != auditutils.TimeoutModificationRequest.EventName {
		t.Fatalf("event name = %q, want %q", event.EventName, auditutils.TimeoutModificationRequest.EventName)
	}
	if event.EventType != "internal" || event.RequestMethod != "INTERNAL" || event.RequestID != testName {
		t.Fatalf("event envelope = %+v", event)
	}
	if event.Decision != "timeout" || event.Result != string(appv1.ModificationRequestPhaseTimedOut) || event.ArgsHash != "sha256:args" {
		t.Fatalf("event fields = decision %q result %q argsHash %q", event.Decision, event.Result, event.ArgsHash)
	}
	if event.SessionUID != "sess-1" || event.GroupUID != "grp-1" || event.Tool != string(appv1.ToolRequestScaleWorkload) {
		t.Fatalf("event identity = session %q group %q tool %q", event.SessionUID, event.GroupUID, event.Tool)
	}
	if len(event.ResourceReports) != 1 || event.ResourceReports[0].ResourceName != testName {
		t.Fatalf("resource reports = %+v", event.ResourceReports)
	}
	record := decodeControllerAuditRecord(t, event)
	if record.Event != "timeout" || record.Actor != "controller" || record.Outcome != "timedout" {
		t.Fatalf("record = %+v", record)
	}
	if record.Phase != string(appv1.ModificationRequestPhaseTimedOut) || record.Owner != "alice" {
		t.Fatalf("record phase/owner = %q/%q", record.Phase, record.Owner)
	}
	if record.Target.UID != "uid-1" || record.Target.ResourceVersion != "42" || record.Target.Namespace != "shop" {
		t.Fatalf("record target = %+v", record.Target)
	}
	if record.RemainingApprovals != 1 {
		t.Fatalf("remaining approvals = %d, want 1 missing approval", record.RemainingApprovals)
	}
	if record.Action == nil || record.Action.Action != "timeout" || record.Action.Actor != "controller" ||
		record.Action.RemainingApprovals != 1 {
		t.Fatalf("record action = %+v", record.Action)
	}
	if record.Reason == "" || record.Message == "" {
		t.Fatalf("timeout record lacks reason: %+v", record)
	}

	// A second pass on the terminal record writes nothing and emits nothing.
	reconcileOnce(t, r)
	if len(*events) != 1 {
		t.Fatalf("terminal request emitted %d events", len(*events))
	}
}

func TestExpiredExecutionEmitsUnknownAuditEvent(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-2 * time.Minute))
	execution := &appv1.ModificationExecution{
		AttemptUID: "attempt-1", Executor: "bob", StartedAt: &started, MemberRequestUID: "member-1",
	}
	request := newRequest(appv1.ModificationRequestPhaseExecuting, testNow.Add(time.Hour), execution)
	request.Spec.SessionRef = appv1.ObjectRef{Namespace: testNamespace, Name: "agent-a", UID: "sess-1"}
	request.Spec.GroupRef = appv1.GroupRef{Namespace: testNamespace, Name: "grp-a", UID: "grp-1"}
	request.Spec.ArgsDigest = "sha256:args"
	r, _ := newReconciler(t, testNow, 30*time.Second, request)
	events := captureReconcilerAudit(t, r)

	reconcileOnce(t, r)
	if len(*events) != 1 {
		t.Fatalf("expiry audit events = %d, want 1", len(*events))
	}
	event := (*events)[0]
	if event.EventName != auditutils.ExpireModificationRequest.EventName {
		t.Fatalf("event name = %q, want %q", event.EventName, auditutils.ExpireModificationRequest.EventName)
	}
	if event.Decision != "unknown" || event.Result != string(appv1.ModificationRequestPhaseUnknown) {
		t.Fatalf("event decision/result = %q/%q", event.Decision, event.Result)
	}
	if event.RequestID != testName || event.EventType != "internal" {
		t.Fatalf("event envelope = %+v", event)
	}
	record := decodeControllerAuditRecord(t, event)
	if record.Event != "expire" || record.Actor != "controller" || record.Outcome != "unknown" {
		t.Fatalf("record = %+v", record)
	}
	if record.Execution == nil || record.Execution.AttemptUID != "attempt-1" || record.Execution.Executor != "bob" ||
		record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeUnknown) ||
		record.Execution.MemberRequestUID != "member-1" || record.Execution.FinishedAt == "" {
		t.Fatalf("record execution = %+v", record.Execution)
	}
	if record.Action == nil || record.Action.Action != "expire" {
		t.Fatalf("record action = %+v", record.Action)
	}
}

func TestExpiredDefaultApprovedExecutionEmitsUnknownAuditEvent(t *testing.T) {
	started := metav1.NewTime(testNow.Add(-2 * time.Minute))
	execution := &appv1.ModificationExecution{
		AttemptUID: "attempt-auto-1", Executor: "alice", StartedAt: &started, MemberRequestUID: "member-1",
	}
	request := newDefaultApprovedRequest(started, execution)
	r, _ := newReconciler(t, testNow, 30*time.Second, request)
	events := captureReconcilerAudit(t, r)

	reconcileOnce(t, r)
	if len(*events) != 1 {
		t.Fatalf("expiry audit events = %d, want 1", len(*events))
	}
	event := (*events)[0]
	if event.EventName != auditutils.ExpireModificationRequest.EventName {
		t.Fatalf("event name = %q, want %q", event.EventName, auditutils.ExpireModificationRequest.EventName)
	}
	if event.Decision != "unknown" || event.Result != string(appv1.ModificationRequestPhaseUnknown) {
		t.Fatalf("event decision/result = %q/%q", event.Decision, event.Result)
	}
	if event.RequestID != testName || event.EventType != "internal" || event.SessionUID != "sess-1" || event.GroupUID != "grp-1" {
		t.Fatalf("event envelope = %+v", event)
	}
	record := decodeControllerAuditRecord(t, event)
	if record.Event != "expire" || record.Actor != "controller" || record.Outcome != "unknown" ||
		record.Phase != string(appv1.ModificationRequestPhaseUnknown) || record.Owner != "alice" {
		t.Fatalf("record = %+v", record)
	}
	if record.DefaultApproval == nil ||
		record.DefaultApproval.Policy != (modification.AuditRef{Namespace: testNamespace, Name: "map-session-abc", UID: "policy-uid-1"}) ||
		record.DefaultApproval.Tool != string(appv1.ToolRequestScaleWorkload) ||
		record.DefaultApproval.Owner != "alice" || record.DefaultApproval.Digest != "sha256:req" ||
		record.DefaultApproval.At == "" || record.DefaultApproval.Message == "" {
		t.Fatalf("record default approval = %+v", record.DefaultApproval)
	}
	// A standing grant skips the human quorum entirely: even though prod records
	// two required approvers and none are in the ledger, nothing is missing.
	if record.RequiredAuthorityApprovers != 2 || record.RemainingApprovals != 0 {
		t.Fatalf("record quorum = %d required, %d remaining; want 2/0", record.RequiredAuthorityApprovers, record.RemainingApprovals)
	}
	if record.Consent != nil || len(record.Approvals) != 0 {
		t.Fatalf("record carried a human decision: %+v", record)
	}
	if record.Execution == nil || record.Execution.AttemptUID != "attempt-auto-1" ||
		record.Execution.Executor != "alice" ||
		record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeUnknown) ||
		record.Execution.MemberRequestUID != "member-1" || record.Execution.FinishedAt == "" {
		t.Fatalf("record execution = %+v", record.Execution)
	}
	if record.Action == nil || record.Action.Action != "expire" ||
		record.Action.Actor != "controller" || record.Action.RemainingApprovals != 0 {
		t.Fatalf("record action = %+v", record.Action)
	}

	// A second pass over the Unknown record emits nothing.
	reconcileOnce(t, r)
	if len(*events) != 1 {
		t.Fatalf("terminal default-approved record emitted %d events", len(*events))
	}
}

func TestWaitingReconcileDoesNotEmitAuditEvent(t *testing.T) {
	deadline := testNow.Add(2 * time.Minute)
	pending := newRequest(appv1.ModificationRequestPhasePendingUser, deadline, nil)
	r, _ := newReconciler(t, testNow, 0, pending)
	events := captureReconcilerAudit(t, r)
	reconcileOnce(t, r)
	if len(*events) != 0 {
		t.Fatalf("waiting reconcile emitted %+v", *events)
	}

	started := metav1.NewTime(testNow.Add(-5 * time.Second))
	execution := &appv1.ModificationExecution{AttemptUID: "attempt-1", Executor: "bob", StartedAt: &started}
	fresh := newRequest(appv1.ModificationRequestPhaseExecuting, testNow.Add(time.Hour), execution)
	r2, _ := newReconciler(t, testNow, 30*time.Second, fresh)
	events2 := captureReconcilerAudit(t, r2)
	reconcileOnce(t, r2)
	if len(*events2) != 0 {
		t.Fatalf("fresh execution emitted %+v", *events2)
	}
}
