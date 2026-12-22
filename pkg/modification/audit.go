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
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// AuditTarget identifies the exact object a modification event concerns.
type AuditTarget struct {
	Cluster         string `json:"cluster,omitempty"`
	APIVersion      string `json:"apiVersion,omitempty"`
	Kind            string `json:"kind,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name,omitempty"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

// AuditRef is the identity of a Kubernetes object an audit record references
// (a policy or a technical snapshot).
type AuditRef struct {
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	UID       string `json:"uid,omitempty"`
}

// AuditApproval is one entry in the authority approval ledger, in ledger order.
type AuditApproval struct {
	Order  int    `json:"order"`
	User   string `json:"user"`
	At     string `json:"at"`
	Digest string `json:"digest,omitempty"`
}

// AuditConsent is the session owner's one decision.
type AuditConsent struct {
	User     string `json:"user"`
	Decision string `json:"decision"`
	At       string `json:"at"`
	Digest   string `json:"digest,omitempty"`
	Message  string `json:"message,omitempty"`
}

// AuditEscalation explains why the request moved to authority approval.
type AuditEscalation struct {
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// AuditDefaultApproval is the standing session-policy pre-approval that
// replaced owner consent and the authority ledger. The owner it names is also
// the single executor of the member write.
type AuditDefaultApproval struct {
	Policy  AuditRef `json:"policy"`
	Tool    string   `json:"tool,omitempty"`
	Owner   string   `json:"owner,omitempty"`
	At      string   `json:"at,omitempty"`
	Digest  string   `json:"digest,omitempty"`
	Message string   `json:"message,omitempty"`
}

// AuditAction is the decision or state transition this event records.
//
// Order is the 1-based position in the authority approval ledger. For an
// approval that was recorded it is the entry's position with Recorded=true; an
// authority rejection has the position it would have occupied with
// Recorded=false; owner consent has the owner's ledger position when it counted
// toward quorum and 0 otherwise. RemainingApprovals is the quorum still missing
// after the action, and is 0 once the request reaches a terminal phase.
type AuditAction struct {
	Action             string `json:"action"`
	Actor              string `json:"actor"`
	Order              int    `json:"order,omitempty"`
	Recorded           bool   `json:"recorded"`
	At                 string `json:"at,omitempty"`
	Digest             string `json:"digest,omitempty"`
	Message            string `json:"message,omitempty"`
	RemainingApprovals int    `json:"remainingApprovals"`
}

// AuditExecution is the one execution attempt recorded for a final approval or
// an expired claim. It names the human executor, never the agent session.
type AuditExecution struct {
	AttemptUID       string `json:"attemptUID,omitempty"`
	Executor         string `json:"executor,omitempty"`
	Outcome          string `json:"outcome,omitempty"`
	MemberRequestUID string `json:"memberRequestUID,omitempty"`
	StartedAt        string `json:"startedAt,omitempty"`
	FinishedAt       string `json:"finishedAt,omitempty"`
	Message          string `json:"message,omitempty"`
}

// AuditRecord is the structured body attached to a modification audit event.
//
// It connects creation, consent, authority decisions, escalation, policy
// rejection, execution, timeout, expiry and refusal without conflating the AI
// requester, the owner and the authority who executed the write. It contains
// decisions, references and digests; never object content or Secret data.
type AuditRecord struct {
	Event                      string                `json:"event"`
	RequestID                  string                `json:"requestId"`
	RequestNamespace           string                `json:"requestNamespace,omitempty"`
	Phase                      string                `json:"phase,omitempty"`
	Outcome                    string                `json:"outcome,omitempty"`
	Actor                      string                `json:"actor,omitempty"`
	Owner                      string                `json:"owner,omitempty"`
	Environment                string                `json:"environment,omitempty"`
	SessionUID                 string                `json:"sessionUID,omitempty"`
	SessionName                string                `json:"sessionName,omitempty"`
	GroupUID                   string                `json:"groupUID,omitempty"`
	GroupName                  string                `json:"groupName,omitempty"`
	Tool                       string                `json:"tool,omitempty"`
	Target                     AuditTarget           `json:"target"`
	ArgsDigest                 string                `json:"argsDigest,omitempty"`
	RequestDigest              string                `json:"requestDigest,omitempty"`
	IdempotencyKey             string                `json:"idempotencyKey,omitempty"`
	RequestedTimeout           string                `json:"requestedTimeout,omitempty"`
	DecisionDeadline           string                `json:"decisionDeadline,omitempty"`
	RequiredAuthorityApprovers int                   `json:"requiredAuthorityApprovers,omitempty"`
	RemainingApprovals         int                   `json:"remainingApprovals"`
	Approvals                  []AuditApproval       `json:"approvals,omitempty"`
	Consent                    *AuditConsent         `json:"consent,omitempty"`
	Action                     *AuditAction          `json:"action,omitempty"`
	Escalation                 *AuditEscalation      `json:"escalation,omitempty"`
	DefaultApproval            *AuditDefaultApproval `json:"defaultApproval,omitempty"`
	Policies                   []AuditRef            `json:"policies,omitempty"`
	RejectedByPolicy           *AuditRef             `json:"rejectedByPolicy,omitempty"`
	SnapshotRef                *AuditRef             `json:"snapshotRef,omitempty"`
	Execution                  *AuditExecution       `json:"execution,omitempty"`
	RefusalStage               string                `json:"refusalStage,omitempty"`
	Reason                     string                `json:"reason,omitempty"`
	Message                    string                `json:"message,omitempty"`
}

// NewAuditRecord captures the immutable and ledger facts of one request. The
// caller fills Event, Actor, Outcome, Action and any refusal/timeout reason.
func NewAuditRecord(event string, request *appv1.ModificationRequest) AuditRecord {
	record := AuditRecord{Event: event}
	if request == nil {
		return record
	}
	record.RequestID = request.Name
	record.RequestNamespace = request.Namespace
	record.Phase = string(request.Status.Phase)
	record.Owner = request.Status.Owner
	record.Environment = string(request.Status.Environment)
	record.SessionUID = request.Spec.SessionRef.UID
	record.SessionName = request.Spec.SessionRef.Name
	record.GroupUID = request.Spec.GroupRef.UID
	record.GroupName = request.Spec.GroupRef.Name
	record.Tool = string(request.Spec.Operation.Tool)
	record.Target = AuditTarget{
		Cluster:         request.Spec.Target.Cluster,
		APIVersion:      request.Spec.Target.APIVersion,
		Kind:            request.Spec.Target.Kind,
		Namespace:       request.Spec.Target.Namespace,
		Name:            request.Spec.Target.Name,
		UID:             request.Spec.Target.UID,
		ResourceVersion: request.Spec.Target.ResourceVersion,
	}
	record.ArgsDigest = request.Spec.ArgsDigest
	record.RequestDigest = request.Spec.RequestDigest
	record.IdempotencyKey = request.Spec.IdempotencyKey
	if request.Spec.RequestedTimeout != nil {
		record.RequestedTimeout = request.Spec.RequestedTimeout.Duration.String()
	}
	if request.Status.DecisionDeadline != nil {
		record.DecisionDeadline = auditTime(request.Status.DecisionDeadline.Time)
	}
	record.RequiredAuthorityApprovers = request.Status.RequiredAuthorityApprovers
	if record.RequiredAuthorityApprovers < 1 {
		record.RequiredAuthorityApprovers = 1
	}
	record.RemainingApprovals = auditRemainingApprovals(request)
	for i := range request.Status.Approvals {
		approval := &request.Status.Approvals[i]
		record.Approvals = append(record.Approvals, AuditApproval{
			Order:  i + 1,
			User:   approval.User,
			At:     auditTime(approval.At.Time),
			Digest: approval.Digest,
		})
	}
	if consent := request.Status.Consent; consent != nil {
		record.Consent = &AuditConsent{
			User:     consent.User,
			Decision: string(consent.Decision),
			At:       auditTime(consent.At.Time),
			Digest:   consent.Digest,
			Message:  consent.Message,
		}
	}
	if escalation := request.Status.Escalation; escalation != nil {
		record.Escalation = &AuditEscalation{Reason: escalation.Reason, At: auditTime(escalation.At.Time)}
	}
	if approval := request.Status.DefaultApproval; approval != nil {
		record.DefaultApproval = &AuditDefaultApproval{
			Policy:  auditRef(&approval.Policy),
			Tool:    string(approval.Tool),
			Owner:   approval.Owner,
			At:      auditTime(approval.At.Time),
			Digest:  approval.Digest,
			Message: approval.Message,
		}
	}
	if len(request.Status.Policies) > 0 {
		record.Policies = make([]AuditRef, 0, len(request.Status.Policies))
		for i := range request.Status.Policies {
			record.Policies = append(record.Policies, auditRef(&request.Status.Policies[i]))
		}
	}
	if request.Status.RejectedByPolicy != nil {
		ref := auditRef(request.Status.RejectedByPolicy)
		record.RejectedByPolicy = &ref
	}
	if request.Spec.Preview.SnapshotRef != nil {
		ref := auditRef(request.Spec.Preview.SnapshotRef)
		record.SnapshotRef = &ref
	}
	if execution := request.Status.Execution; execution != nil {
		record.Execution = &AuditExecution{
			AttemptUID:       execution.AttemptUID,
			Executor:         execution.Executor,
			Outcome:          string(execution.Outcome),
			MemberRequestUID: execution.MemberRequestUID,
			Message:          execution.Message,
		}
		if execution.StartedAt != nil {
			record.Execution.StartedAt = auditTime(execution.StartedAt.Time)
		}
		if execution.FinishedAt != nil {
			record.Execution.FinishedAt = auditTime(execution.FinishedAt.Time)
		}
	}
	record.Message = request.Status.Message
	return record
}

// ApprovalOrder returns the 1-based ledger position of an actor's recorded
// approval, or 0 when the actor is not in the approval ledger. It matches the
// actor and, when at is non-zero, the recorded time; the last match wins.
func ApprovalOrder(request *appv1.ModificationRequest, actor string, at time.Time) int {
	if request == nil || actor == "" {
		return 0
	}
	order := 0
	for i := range request.Status.Approvals {
		approval := &request.Status.Approvals[i]
		if approval.User != actor {
			continue
		}
		if !at.IsZero() && !approval.At.Time.Equal(at) {
			continue
		}
		order = i + 1
	}
	return order
}

// SetAction records the decision or transition represented by this event.
func (r *AuditRecord) SetAction(action, actor string, order int, recorded bool, at time.Time, digest, message string) {
	if r == nil {
		return
	}
	r.Action = &AuditAction{
		Action:             action,
		Actor:              actor,
		Order:              order,
		Recorded:           recorded,
		Digest:             digest,
		Message:            message,
		RemainingApprovals: r.RemainingApprovals,
	}
	if !at.IsZero() {
		r.Action.At = auditTime(at)
	}
}

// JSON returns the record as the RequestParameters/body payload of an audit
// event. Marshaling a plain struct cannot fail; an empty string would only mean
// a caller passed an unmarshalable custom value, which this type does not hold.
func (r AuditRecord) JSON() string {
	encoded, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func auditRemainingApprovals(request *appv1.ModificationRequest) int {
	if request == nil {
		return 0
	}
	required := request.Status.RequiredAuthorityApprovers
	if required < 1 {
		required = 1
	}
	// The count says how much authority quorum was still missing when the event
	// happened, including when the action ended the request (a rejection or
	// cancellation before quorum). A completed quorum is always zero.
	if request.Status.DefaultApproval != nil {
		return 0
	}
	remaining := required - len(request.Status.Approvals)
	if remaining < 0 {
		return 0
	}
	return remaining
}

func auditRef(ref *appv1.ObjectRef) AuditRef {
	if ref == nil {
		return AuditRef{}
	}
	return AuditRef{Namespace: ref.Namespace, Name: ref.Name, UID: ref.UID}
}

func auditTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
