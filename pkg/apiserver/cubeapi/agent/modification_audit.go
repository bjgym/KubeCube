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
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	auditmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/modification"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// sendDetachedModificationEvent is a package variable so a test can observe the
// create/timeout/deny records the handler sends outside an HTTP response. The
// controller has its own Audit hook for the same reason.
var sendDetachedModificationEvent = auditmw.SendDetached

func auditTargetFromRequest(request *appv1.ModificationRequest) *auditutils.Target {
	if request == nil {
		return nil
	}
	target := request.Spec.Target
	return &auditutils.Target{
		Cluster:         target.Cluster,
		APIVersion:      target.APIVersion,
		Kind:            target.Kind,
		Namespace:       target.Namespace,
		Name:            target.Name,
		UID:             target.UID,
		ResourceVersion: target.ResourceVersion,
	}
}

func auditChainForRecord(record modification.AuditRecord, decision, result string) auditutils.Chain {
	return auditutils.Chain{
		SessionUID:  record.SessionUID,
		GroupUID:    record.GroupUID,
		RequestID:   record.RequestID,
		Owner:       record.Owner,
		SessionName: record.SessionName,
		GroupName:   record.GroupName,
		Tool:        record.Tool,
		Decision:    decision,
		ArgsHash:    record.ArgsDigest,
		Result:      result,
		Target: &auditutils.Target{
			Cluster:         record.Target.Cluster,
			APIVersion:      record.Target.APIVersion,
			Kind:            record.Target.Kind,
			Namespace:       record.Target.Namespace,
			Name:            record.Target.Name,
			UID:             record.Target.UID,
			ResourceVersion: record.Target.ResourceVersion,
		},
	}
}

// setModificationAudit attaches both halves of a human-route audit event: the
// structured record becomes RequestParameters (via SetAuditInfo), while the
// chain fills Event fields the generic audit middleware copies. The middleware
// sends it when the route finishes, whether the response is a success or a
// refusal.
func setModificationAudit(c *gin.Context, event *auditutils.EventInfo, record modification.AuditRecord, decision, result string) {
	if c == nil || event == nil {
		return
	}
	auditutils.SetAuditInfo(c, event, record.RequestID, record)
	auditutils.SetChain(c, auditChainForRecord(record, decision, result))
}

func modificationAuditAction(event *auditutils.EventInfo) string {
	switch event {
	case auditutils.ConsentModificationRequest:
		return "consent"
	case auditutils.ApproveModificationRequest:
		return "approve"
	case auditutils.RejectModificationRequest:
		return "reject"
	case auditutils.CancelModificationRequest:
		return "cancel"
	case auditutils.ExecuteModificationRequest:
		return "execute"
	default:
		return "decision"
	}
}

func modificationAuditOutcome(phase appv1.ModificationRequestPhase) string {
	switch phase {
	case appv1.ModificationRequestPhasePendingUser, appv1.ModificationRequestPhasePendingAuthority:
		return "pending"
	case appv1.ModificationRequestPhaseExecuting:
		return "executing"
	case appv1.ModificationRequestPhaseApplied:
		return "applied"
	case appv1.ModificationRequestPhaseRejected:
		return "rejected"
	case appv1.ModificationRequestPhaseTimedOut:
		return "timedout"
	case appv1.ModificationRequestPhaseCancelled:
		return "cancelled"
	case appv1.ModificationRequestPhaseFailed:
		return "failed"
	case appv1.ModificationRequestPhaseUnknown:
		return "unknown"
	default:
		return "unknown"
	}
}

func modificationFailureReason(err error) string {
	if err == nil {
		return ""
	}
	var failure *modificationFailure
	if errors.As(err, &failure) {
		return failure.message
	}
	return err.Error()
}

// auditModificationDecisionRefusal records a refused human decision attempt
// (contacting/RBAC/scope/concurrency refusal) before the API writes its error
// response. If the request is readable its immutable identity and ledger are
// included; otherwise the attempted request name is still recorded.
func (h *Handler) auditModificationDecisionRefusal(c *gin.Context, event *auditutils.EventInfo, namespace, name, caller, stage string, err error) {
	if c == nil || event == nil {
		return
	}
	action := modificationAuditAction(event)
	record := modification.AuditRecord{}
	if request, getErr := h.getModificationRequestFor(c.Request.Context(), namespace, name); getErr == nil {
		record = modification.NewAuditRecord(action, request)
	}
	if record.RequestID == "" {
		record.Event = action
		record.RequestID = name
		record.RequestNamespace = namespace
	}
	reason := modificationFailureReason(err)
	record.Event = "deny"
	record.Actor = caller
	record.Outcome = "refused"
	record.RefusalStage = stage
	record.Reason = reason
	record.Message = reason
	record.SetAction("deny", caller, 0, false, time.Now(), record.RequestDigest, reason)
	setModificationAudit(c, event, record, "deny", "refused")
}

// sendModificationDeny writes a detached Deny event for a GET-side relation or
// target-RBAC refusal, which the generic write-audit middleware does not cover.
func sendModificationDeny(c *gin.Context, request *appv1.ModificationRequest, actor, stage, reason string, status int) {
	record := modification.NewAuditRecord("deny", request)
	record.Actor = actor
	record.Outcome = "refused"
	record.RefusalStage = stage
	record.Reason = reason
	record.Message = reason
	record.SetAction("deny", actor, 0, false, time.Now(), record.RequestDigest, reason)
	sendDetachedModificationEvent(modificationDenyEvent(c, record, actor, status))
}

func modificationDenyEvent(c *gin.Context, record modification.AuditRecord, actor string, status int) *auditmw.Event {
	event := &auditmw.Event{
		EventName:         auditutils.DenyModificationRequest.EventName,
		EventType:         constants.EventTypeUserWrite,
		RequestMethod:     http.MethodGet,
		ResponseStatus:    status,
		Url:               "/api/v1/cube/modificationrequests",
		SessionUID:        record.SessionUID,
		GroupUID:          record.GroupUID,
		RequestID:         record.RequestID,
		Tool:              record.Tool,
		Decision:          "deny",
		ArgsHash:          record.ArgsDigest,
		Result:            "refused",
		RequestParameters: record.JSON(),
		UserIdentity:      &auditmw.UserIdentity{AccountId: actor},
		ResourceReports:   []auditmw.Resource{{ResourceType: "modificationrequest", ResourceName: record.RequestID}},
	}
	if c != nil && c.Request != nil {
		event.RequestMethod = c.Request.Method
		event.Url = c.Request.URL.Path
		event.SourceIpAddress = c.ClientIP()
		event.UserAgent = c.Request.UserAgent()
	}
	return event
}

func modificationCreationRecord(request *appv1.ModificationRequest, session *appv1.AgentSession) modification.AuditRecord {
	record := modification.NewAuditRecord("create", request)
	now := time.Now()
	record.Outcome = "accepted"
	record.Actor = "agent:" + session.Name
	if request.Status.RejectedByPolicy != nil {
		record.Outcome = "rejected"
		record.Reason = request.Status.Message
		policy := request.Status.RejectedByPolicy
		record.SetAction("policy-reject", "policy:"+policy.Namespace+"/"+policy.Name, 0, false, now, request.Spec.RequestDigest, request.Status.Message)
		return record
	}
	record.SetAction("request", record.Actor, 0, false, now, request.Spec.ArgsDigest, "")
	return record
}

// setModificationSubmitChain attaches the persisted request's identity, pinned
// target and structured creation/replay record to the tool-call audit chain.
// The agent audit middleware serializes this chain as the AgentTool.Call
// RequestParameters and also copies its scalar fields onto the event.
func setModificationSubmitChain(c *gin.Context, request *appv1.ModificationRequest, session *appv1.AgentSession, record modification.AuditRecord) {
	if c == nil || request == nil || session == nil {
		return
	}
	auditutils.SetChain(c, auditutils.Chain{
		SessionUID:   string(session.UID),
		GroupUID:     session.Spec.GroupRef.UID,
		RequestID:    request.Name,
		SessionName:  session.Name,
		GroupName:    session.Spec.GroupRef.Name,
		Cluster:      sessionScopeCluster(session),
		Owner:        session.Spec.Owner.User,
		Tool:         string(request.Spec.Operation.Tool),
		ArgsHash:     request.Spec.ArgsDigest,
		Result:       string(request.Status.Phase),
		Target:       auditTargetFromRequest(request),
		ResultDigest: request.Spec.RequestDigest,
		Details:      record,
	})
}

// auditModificationReplay records an idempotent retry without pretending a new
// request was created; the request and its snapshot are answered from the
// deterministic record and only the replay outcome is audited.
func auditModificationReplay(c *gin.Context, request *appv1.ModificationRequest, session *appv1.AgentSession) {
	if request == nil || session == nil {
		return
	}
	record := modification.NewAuditRecord("create", request)
	record.Actor = "agent:" + session.Name
	record.Outcome = "replayed"
	record.SetAction("replay", record.Actor, 0, false, time.Now(), request.Spec.ArgsDigest, "idempotent replay")
	setModificationSubmitChain(c, request, session, record)
}

// sendModificationCreate writes the request-creation audit record. The agent
// tool route is outside the generic human audit middleware, so this event is
// posted explicitly; the matching AgentTool.Call is emitted by the agent audit
// middleware.
func sendModificationCreate(c *gin.Context, request *appv1.ModificationRequest, session *appv1.AgentSession) {
	if request == nil || session == nil {
		return
	}
	record := modificationCreationRecord(request, session)
	event := &auditmw.Event{
		EventName:         auditutils.CreateModificationRequest.EventName,
		EventType:         constants.EventTypeAgentCall,
		RequestMethod:     http.MethodPost,
		ResponseStatus:    http.StatusAccepted,
		Url:               "/api/v1/cube/agent/modification-requests",
		SessionUID:        record.SessionUID,
		GroupUID:          record.GroupUID,
		RequestID:         request.Name,
		Tool:              record.Tool,
		Decision:          "create",
		ArgsHash:          record.ArgsDigest,
		Result:            string(request.Status.Phase),
		RequestParameters: record.JSON(),
		ResourceReports:   []auditmw.Resource{{ResourceType: "modificationrequest", ResourceName: request.Name}},
	}
	if c != nil && c.Request != nil {
		event.Url = c.Request.URL.Path
		event.SourceIpAddress = c.ClientIP()
		event.UserAgent = c.Request.UserAgent()
	}
	sendDetachedModificationEvent(event)
}

// sendModificationDefaultApprove records the session policy's standing
// approval together with the one execution it claimed. It replaces the human
// final-approval event: the owner pre-authorized this member, but the owner is
// still the executor, and the record carries both the policy reference and the
// attempt/outcome.
func sendModificationDefaultApprove(c *gin.Context, request *appv1.ModificationRequest, session *appv1.AgentSession) {
	if request == nil || session == nil || request.Status.DefaultApproval == nil {
		return
	}
	record := modification.NewAuditRecord("default-approve", request)
	record.Actor = request.Status.DefaultApproval.Owner
	record.Outcome = modificationAuditOutcome(request.Status.Phase)
	at := request.Status.DefaultApproval.At.Time
	if at.IsZero() {
		at = time.Now()
	}
	digest := request.Status.DefaultApproval.Digest
	if digest == "" {
		digest = request.Spec.RequestDigest
	}
	record.SetAction("default-approve", record.Actor, 0, true, at, digest, request.Status.Message)
	event := &auditmw.Event{
		EventName:         auditutils.DefaultApproveModificationRequest.EventName,
		EventType:         constants.EventTypeAgentCall,
		RequestMethod:     http.MethodPost,
		ResponseStatus:    http.StatusAccepted,
		Url:               "/api/v1/cube/agent/modification-requests",
		SessionUID:        record.SessionUID,
		GroupUID:          record.GroupUID,
		RequestID:         request.Name,
		Tool:              record.Tool,
		Decision:          "approve",
		ArgsHash:          record.ArgsDigest,
		Result:            string(request.Status.Phase),
		RequestParameters: record.JSON(),
		ResourceReports:   []auditmw.Resource{{ResourceType: "modificationrequest", ResourceName: request.Name}},
	}
	if c != nil && c.Request != nil {
		event.Url = c.Request.URL.Path
		event.SourceIpAddress = c.ClientIP()
		event.UserAgent = c.Request.UserAgent()
	}
	sendDetachedModificationEvent(event)
}

// auditModificationDecision records one successful consent, approval, rejection,
// cancellation or final execution. The final approval and its execution are one
// record: the approver, ledger position, digest and the attempt/executor/outcome
// are never split across events or inferred from the last approval later.
func (h *Handler) auditModificationDecision(c *gin.Context, event *auditutils.EventInfo, caller string, request *appv1.ModificationRequest, claimed bool) {
	if c == nil || event == nil || request == nil {
		return
	}
	actionName := modificationAuditAction(event)
	auditEvent := event
	eventLabel := actionName
	if claimed {
		auditEvent = auditutils.ExecuteModificationRequest
		eventLabel = "execute"
	}
	record := modification.NewAuditRecord(eventLabel, request)
	record.Actor = caller
	record.Outcome = modificationAuditOutcome(request.Status.Phase)
	now := time.Now()
	at := now
	order := modification.ApprovalOrder(request, caller, time.Time{})
	recorded := order > 0
	digest := request.Spec.RequestDigest
	action := actionName
	decision := actionName
	message := request.Status.Message

	if claimed {
		decision = "approve"
		action = "approve"
		if event == auditutils.ConsentModificationRequest {
			action = "consent-approve"
		}
		if order > 0 && order <= len(request.Status.Approvals) {
			recorded = true
			approval := request.Status.Approvals[order-1]
			if approval.Digest != "" {
				digest = approval.Digest
			}
			if !approval.At.IsZero() {
				at = approval.At.Time
			}
		}
		if execution := request.Status.Execution; execution != nil {
			if execution.Outcome != "" {
				record.Outcome = strings.ToLower(string(execution.Outcome))
			}
			if execution.Message != "" {
				message = execution.Message
			}
		}
	} else {
		switch event {
		case auditutils.ConsentModificationRequest:
			if consent := request.Status.Consent; consent != nil && consent.User == caller {
				decision = string(consent.Decision)
				action = "consent-" + string(consent.Decision)
				digest = consent.Digest
				at = consent.At.Time
				if consent.Message != "" {
					message = consent.Message
				}
				order = modification.ApprovalOrder(request, caller, consent.At.Time)
				recorded = order > 0
			} else if request.Status.Phase == appv1.ModificationRequestPhaseTimedOut {
				action, decision, order, recorded = "timeout", "timeout", 0, false
			}
		case auditutils.ApproveModificationRequest:
			if request.Status.Phase == appv1.ModificationRequestPhaseTimedOut {
				action, decision, order, recorded = "timeout", "timeout", 0, false
			} else {
				action, decision = "approve", "approve"
				recorded = order > 0 && order <= len(request.Status.Approvals)
				if recorded {
					approval := request.Status.Approvals[order-1]
					if approval.Digest != "" {
						digest = approval.Digest
					}
					if !approval.At.IsZero() {
						at = approval.At.Time
					}
				} else {
					order = len(request.Status.Approvals) + 1
				}
			}
		case auditutils.RejectModificationRequest:
			if request.Status.Phase == appv1.ModificationRequestPhaseTimedOut {
				action, decision, order, recorded = "timeout", "timeout", 0, false
			} else if consent := request.Status.Consent; consent != nil && consent.User == caller &&
				consent.Decision == appv1.ConsentDecisionReject && len(request.Status.Approvals) == 0 {
				action, decision = "consent-reject", "reject"
				order = modification.ApprovalOrder(request, caller, consent.At.Time)
				recorded = order > 0
				digest = consent.Digest
				at = consent.At.Time
				if consent.Message != "" {
					message = consent.Message
				}
			} else {
				action, decision = "reject", "reject"
				order = len(request.Status.Approvals) + 1
				recorded = false
			}
		case auditutils.CancelModificationRequest:
			if request.Status.Phase == appv1.ModificationRequestPhaseTimedOut {
				action, decision, order, recorded = "timeout", "timeout", 0, false
			} else {
				action, decision, order, recorded = "cancel", "cancel", 0, false
			}
		}
	}
	record.SetAction(action, caller, order, recorded, at, digest, message)
	setModificationAudit(c, auditEvent, record, decision, string(request.Status.Phase))
}

// modificationPolicyAudit is the structured record of a policy management
// action or refusal. Policy specs are configuration, not Secret content, so
// the changed restriction can be reconstructed from the audit record.
type modificationPolicyAudit struct {
	Event     string                                `json:"event"`
	Actor     string                                `json:"actor,omitempty"`
	Policy    string                                `json:"policy,omitempty"`
	Namespace string                                `json:"namespace,omitempty"`
	UID       string                                `json:"uid,omitempty"`
	Scope     string                                `json:"scope,omitempty"`
	Tenant    string                                `json:"tenant,omitempty"`
	Project   string                                `json:"project,omitempty"`
	Spec      *appv1.ModificationApprovalPolicySpec `json:"spec,omitempty"`
	Outcome   string                                `json:"outcome,omitempty"`
	Reason    string                                `json:"reason,omitempty"`
}

// auditPolicyMutation records a policy create/update/delete or a refused
// management attempt. Refusals are RBAC refusals of the modification policy
// surface and must appear in the audit trail instead of being dropped because
// no success event was reached.
func auditPolicyMutation(c *gin.Context, event *auditutils.EventInfo, caller, action, outcome, reason string, policy *appv1.ModificationApprovalPolicy) {
	if c == nil || event == nil {
		return
	}
	payload := modificationPolicyAudit{Event: action, Actor: caller, Outcome: outcome, Reason: reason}
	name := ""
	if policy != nil {
		name = policy.Name
		payload.Policy = policy.Name
		payload.Namespace = policy.Namespace
		payload.UID = string(policy.UID)
		payload.Scope = string(policy.Spec.Scope)
		payload.Tenant = policy.Spec.Tenant
		payload.Project = policy.Spec.Project
		spec := policy.Spec.DeepCopy()
		payload.Spec = spec
	}
	decision, result := "allow", "ok"
	if outcome == "refused" {
		decision, result = "deny", "refused"
	}
	auditutils.SetAuditInfo(c, event, name, payload)
	auditutils.SetChain(c, auditutils.Chain{Decision: decision, Result: result})
}

// sessionPolicyAudit is the structured record of a session's embedded
// modification-approval policy change. The policy is part of the session, so
// the record names the session itself; the spec is configuration, not Secret
// content, and can be reconstructed from the audit trail.
type sessionPolicyAudit struct {
	Event            string                             `json:"event"`
	Actor            string                             `json:"actor,omitempty"`
	SessionNamespace string                             `json:"sessionNamespace,omitempty"`
	SessionName      string                             `json:"sessionName,omitempty"`
	SessionUID       string                             `json:"sessionUID,omitempty"`
	Owner            string                             `json:"owner,omitempty"`
	Spec             *appv1.SessionModificationApproval `json:"spec,omitempty"`
	// Approval is the session's unified approval block when a PATCH changed it.
	Approval *appv1.SessionApproval `json:"approval,omitempty"`
	Outcome  string                 `json:"outcome,omitempty"`
	Reason   string                 `json:"reason,omitempty"`
}

// auditSessionApprovalMutation records a create/update/clear of the policy
// embedded in one session, or a refused attempt. The session supplied is the
// one being changed; spec is the requested policy (nil when cleared).
// auditSessionApprovalMutation records a create/update/clear of the policy
// embedded in one session, or a refused attempt. The session supplied is the
// one being changed; spec is the requested policy (nil when cleared). A PATCH
// that changes the session's unified approval block passes that block as
// unified instead, so both routes write one payload shape.
func auditSessionApprovalMutation(c *gin.Context, event *auditutils.EventInfo, caller, action, outcome, reason string, session *appv1.AgentSession, spec *appv1.SessionModificationApproval, unified ...*appv1.SessionApproval) {
	if c == nil || event == nil {
		return
	}
	payload := sessionPolicyAudit{Event: action, Actor: caller, Outcome: outcome, Reason: reason}
	if len(unified) > 0 && unified[0] != nil {
		payload.Approval = unified[0]
	}
	name := ""
	if session != nil {
		name = session.Name
		payload.SessionNamespace = session.Namespace
		payload.SessionName = session.Name
		payload.SessionUID = string(session.UID)
		payload.Owner = session.Spec.Owner.User
	}
	if spec != nil {
		payload.Spec = spec.DeepCopy()
	}
	decision, result := "allow", "ok"
	if outcome == "refused" {
		decision, result = "deny", "refused"
	}
	auditutils.SetAuditInfo(c, event, name, payload)
	auditutils.SetChain(c, auditutils.Chain{Decision: decision, Result: result})
}

// sessionRebuildAudit records replacing a terminal same-name session with a new
// one. The old session UID is retained in the record because the object itself
// is removed to free the name.
type sessionRebuildAudit struct {
	Event            string                             `json:"event"`
	Actor            string                             `json:"actor,omitempty"`
	SessionNamespace string                             `json:"sessionNamespace,omitempty"`
	SessionName      string                             `json:"sessionName,omitempty"`
	PreviousUID      string                             `json:"previousUID,omitempty"`
	PreviousPhase    string                             `json:"previousPhase,omitempty"`
	SessionUID       string                             `json:"sessionUID,omitempty"`
	Owner            string                             `json:"owner,omitempty"`
	Spec             *appv1.SessionModificationApproval `json:"spec,omitempty"`
	Outcome          string                             `json:"outcome,omitempty"`
	Reason           string                             `json:"reason,omitempty"`
}

func auditSessionRebuild(c *gin.Context, caller, outcome, reason string, previous, current *appv1.AgentSession, spec *appv1.SessionModificationApproval) {
	if c == nil {
		return
	}
	payload := sessionRebuildAudit{Event: "rebuild", Actor: caller, Outcome: outcome, Reason: reason}
	name := ""
	if previous != nil {
		name = previous.Name
		payload.SessionNamespace = previous.Namespace
		payload.SessionName = previous.Name
		payload.PreviousUID = string(previous.UID)
		payload.PreviousPhase = string(previous.Status.Phase)
	}
	if current != nil {
		name = current.Name
		payload.SessionNamespace = current.Namespace
		payload.SessionName = current.Name
		payload.SessionUID = string(current.UID)
		payload.Owner = current.Spec.Owner.User
	}
	if spec != nil {
		payload.Spec = spec.DeepCopy()
	}
	decision, result := "allow", "ok"
	if outcome == "refused" {
		decision, result = "deny", "refused"
	}
	auditutils.SetAuditInfo(c, auditutils.RebuildAgentSession, name, payload)
	auditutils.SetChain(c, auditutils.Chain{Decision: decision, Result: result})
}
