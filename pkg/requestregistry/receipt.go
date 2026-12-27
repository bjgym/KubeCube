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

// Package requestregistry answers "where does this request stand" for the four
// things an agent can leave behind, and waits on one of them without holding a
// connection forever.
//
// The four records are different objects with different status shapes: a
// permission request, a change request and a modification request each carry a
// phase on their own status, and a smoke test is one entry in a session's
// status. A caller polls one id and should not have to know which of the four it
// is holding, so the adapters here turn all four into one receipt, and the
// registry here reads that receipt back from the object rather than from a
// notification: a notification says "look again", and what a look finds is the
// truth.
package requestregistry

import (
	"net/url"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	// PendingPhase is what a record with no phase yet is reported as. The
	// controller writes the phase, and a record that exists but has not been
	// looked at yet is pending rather than unknown.
	PendingPhase = "Pending"

	// RetryAfterSeconds is how long a caller is told to wait before asking about a
	// request that is still open. It is a floor rather than a promise: the record
	// can move sooner, and a caller that waits on the request end learns that
	// sooner.
	RetryAfterSeconds = 5

	// SmokeTestLimit bounds the smoke test history a session keeps. A receipt
	// older than the bound is answered as not found rather than kept forever.
	SmokeTestLimit = 8
)

// ReceiptOfPermissionRequest is one permission request as a caller reads it.
func ReceiptOfPermissionRequest(request *appv1.PermissionRequest) agentapi.Receipt {
	phase := string(request.Status.Phase)
	if phase == "" {
		phase = PendingPhase
	}
	receipt := receipt(agentapi.Receipt{
		RequestID: request.Name,
		Kind:      agentapi.RequestKindPermission,
		Phase:     phase,
		ExpiresAt: PermissionRequestDeadline(request),
		Message:   request.Status.Message,
	})
	if phase == PendingPhase {
		switch {
		case ReadApproved(request, request.Status.Requester):
			receipt.WaitingOn = []string{"platform"}
		case ReadEscalated(request):
			receipt.WaitingOn = []string{"reviewer"}
		}
	}
	if grant := request.Status.GrantRef; grant != nil {
		receipt.GrantRef = &agentapi.RequestGrant{
			Namespace: grant.Namespace,
			Name:      grant.Name,
			UID:       grant.UID,
		}
	}
	return receipt
}

// ReceiptOfChangeRequest is one change request as a caller reads it.
func ReceiptOfChangeRequest(request *appv1.ChangeRequest) agentapi.Receipt {
	phase := string(request.Status.Phase)
	if phase == "" {
		phase = PendingPhase
	}
	return receipt(agentapi.Receipt{
		RequestID: request.Name,
		Kind:      agentapi.RequestKindChange,
		Phase:     phase,
		Message:   request.Status.Message,
	})
}

// ReceiptOfModificationRequest is one modification request as a caller reads it.
//
// Its expiry is the request's own decision deadline: the approval stages stop
// being answerable then. The deadline is recorded by the platform rather than
// derived from creation here, so a request that carried none reports none.
func ReceiptOfModificationRequest(request *appv1.ModificationRequest) agentapi.Receipt {
	phase := string(request.Status.Phase)
	if phase == "" {
		phase = PendingPhase
	}
	var deadlineAt *time.Time
	if request.Status.DecisionDeadline != nil {
		deadline := request.Status.DecisionDeadline.Time
		deadlineAt = &deadline
	}
	receipt := receipt(agentapi.Receipt{
		RequestID: request.Name,
		Kind:      agentapi.RequestKindModification,
		Phase:     phase,
		ExpiresAt: deadlineAt,
		Message:   request.Status.Message,
	})
	if target := request.Spec.Target; target.Name != "" {
		receipt.Target = &agentapi.ReceiptTarget{Cluster: target.Cluster, Namespace: target.Namespace, Kind: target.Kind, Name: target.Name}
	}
	if execution := request.Status.Execution; execution != nil {
		receipt.Executor = execution.Executor
	}
	switch {
	case request.Status.DefaultApproval != nil:
		receipt.ApprovalMode = "automatic"
	case request.Status.RejectedByPolicy != nil:
		receipt.ApprovalMode = "policy-rejected"
	case request.Status.Consent != nil || len(request.Status.Approvals) > 0 ||
		request.Status.Phase == appv1.ModificationRequestPhasePendingUser:
		receipt.ApprovalMode = "manual"
	}
	// The console detail URL is the same stable `request=namespace/name` deep
	// link the modification queue reads, so an agent can hand a human the exact
	// record without composing query state itself.
	if request.Namespace != "" && request.Name != "" {
		receipt.Links = map[string]string{
			"console": "/control/agent?tab=approvals&approval=modification&request=" + url.QueryEscape(request.Namespace+"/"+request.Name),
		}
	}
	return receipt
}

// ReceiptOfSmokeTest is one recorded smoke test as a caller reads it.
//
// The record is the receipt: the session's status is where a smoke test's
// result lives, and the name the caller polls with is the record's name, so the
// two cannot disagree about which run is being asked about.
func ReceiptOfSmokeTest(record appv1.SmokeTestRecord) agentapi.Receipt {
	phase := record.Phase
	if phase == "" {
		phase = PendingPhase
	}
	var expiresAt *time.Time
	if record.FinishedAt != nil {
		finished := record.FinishedAt.Time
		expiresAt = &finished
	}
	return receipt(agentapi.Receipt{
		RequestID: record.Name,
		Kind:      agentapi.RequestKindSmoke,
		Phase:     phase,
		ExpiresAt: expiresAt,
	})
}

// receipt fills in the fields every kind derives the same way from its kind and
// phase: who it is waiting for, what the caller should do next, and how long to
// wait before asking again.
func receipt(base agentapi.Receipt) agentapi.Receipt {
	base.WaitingOn = agentapi.WaitingOnFor(base.Kind, base.Phase)
	base.NextAction = agentapi.NextActionFor(base.Kind, base.Phase)

	// A retry interval is only meaningful while there is something to wait for.
	// A terminal receipt that carried one would suggest the answer can still move.
	if base.NextAction == agentapi.ActionAwait {
		retry := RetryAfterSeconds
		base.RetryAfterSeconds = &retry
	}
	return base
}

// PermissionRequestDeadline is the same cutoff for the receipt, the review
// ledger and the controller. A partial approval never resets the clock.
func PermissionRequestDeadline(request *appv1.PermissionRequest) *time.Time {
	ttl := request.Spec.TTL
	if ttl == nil || ttl.Duration <= 0 || request.CreationTimestamp.IsZero() {
		return nil
	}
	at := request.CreationTimestamp.Add(ttl.Duration)
	return &at
}
