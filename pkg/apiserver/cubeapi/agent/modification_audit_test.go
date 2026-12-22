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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	auditmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/modification"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type capturedModificationAudit struct {
	eventName string
	eventBody string
	chain     auditutils.Chain
}

func captureModificationAudit(c *gin.Context, captured *capturedModificationAudit) {
	if captured == nil {
		return
	}
	captured.eventName = c.GetString(auditutils.EventName)
	captured.eventBody = c.GetString(auditutils.EventRequestBody)
	captured.chain = auditutils.ChainFrom(c)
}

func newModificationAgentAuditRouter(session *appv1.AgentSession, captured *capturedModificationAudit) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Next()
		captureModificationAudit(c, captured)
	})
	group := router.Group(agentapi.Prefix, func(c *gin.Context) {
		c.Set(agentmw.ContextAgentSession, *session)
		c.Set(agentmw.ContextAgentSessionUID, string(session.UID))
		c.Set(agentmw.ContextAgentGroupUID, session.Spec.GroupRef.UID)
		c.Set(agentmw.ContextAgentSessionNS, session.Namespace)
		c.Set(agentmw.ContextAgentSessionName, session.Name)
		c.Set(agentmw.ContextAgentOwner, session.Spec.Owner.User)
		c.Set(agentmw.ContextAgentSessionCluster, session.Spec.GroupRef.Cluster)
		c.Set(agentmw.ContextAgentMode, string(session.Spec.Mode))
		c.Set(constants.UserName, session.Spec.Owner.User)
		c.Next()
	})
	AddModificationRequestApisTo(group)
	return router
}

func newManualAuditRouter(captured *capturedModificationAudit) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if user := c.GetHeader("X-Test-User"); user != "" {
			c.Set(constants.UserName, user)
		}
		c.Next()
	})
	router.Use(func(c *gin.Context) {
		c.Next()
		captureModificationAudit(c, captured)
	})
	NewHandler().AddApisTo(router)
	return router
}

func captureDetachedModificationEvents(t *testing.T) *[]auditmw.Event {
	t.Helper()
	events := []auditmw.Event{}
	previous := sendDetachedModificationEvent
	sendDetachedModificationEvent = func(event *auditmw.Event) {
		if event != nil {
			events = append(events, *event)
		}
	}
	t.Cleanup(func() { sendDetachedModificationEvent = previous })
	return &events
}

func decodeModificationAuditRecord(t *testing.T, raw string) modification.AuditRecord {
	t.Helper()
	var record modification.AuditRecord
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		t.Fatalf("decoding modification audit record %q: %v", raw, err)
	}
	return record
}

func decodeSessionPolicyAudit(t *testing.T, raw string) sessionPolicyAudit {
	t.Helper()
	var payload sessionPolicyAudit
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("decoding session policy audit %q: %v", raw, err)
	}
	return payload
}

func decodeSessionRebuildAudit(t *testing.T, raw string) sessionRebuildAudit {
	t.Helper()
	var payload sessionRebuildAudit
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("decoding session rebuild audit %q: %v", raw, err)
	}
	return payload
}

func decodePolicyAudit(t *testing.T, raw string) modificationPolicyAudit {
	t.Helper()
	var payload modificationPolicyAudit
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("decoding policy audit %q: %v", raw, err)
	}
	return payload
}

func TestModificationCreationAuditRecordAndIdempotentReplay(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)
	body := scaleBody("audit-create", 3)

	submitted := submitModification(t, router, agentapi.ModificationActionScale, body)
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if len(*events) != 1 {
		t.Fatalf("creation events = %d, want 1", len(*events))
	}
	event := (*events)[0]
	if event.EventName != auditutils.CreateModificationRequest.EventName || event.EventType != constants.EventTypeAgentCall {
		t.Fatalf("creation event envelope = %+v", event)
	}
	if event.RequestID != receipt.RequestID || event.Decision != "create" || event.Result != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("creation event fields = %+v", event)
	}
	if event.SessionUID != string(session.UID) || event.GroupUID != session.Spec.GroupRef.UID ||
		event.Tool != string(appv1.ToolRequestScaleWorkload) || event.ArgsHash == "" {
		t.Fatalf("creation event identity = %+v", event)
	}
	record := decodeModificationAuditRecord(t, event.RequestParameters)
	if record.Event != "create" || record.RequestID != receipt.RequestID || record.Outcome != "accepted" {
		t.Fatalf("creation record = %+v", record)
	}
	if record.Owner != "alice" || record.SessionUID != string(session.UID) || record.SessionName != session.Name ||
		record.GroupUID != session.Spec.GroupRef.UID || record.Tool != string(appv1.ToolRequestScaleWorkload) {
		t.Fatalf("creation record identities = %+v", record)
	}
	if record.Target.UID == "" || record.Target.ResourceVersion == "" || record.Target.Name != "web" ||
		record.Target.Namespace != modTestNamespace || record.Target.Cluster != session.Spec.GroupRef.Cluster {
		t.Fatalf("creation record target = %+v", record.Target)
	}
	if record.ArgsDigest == "" || record.RequestDigest == "" || record.DecisionDeadline == "" || record.IdempotencyKey != "audit-create" {
		t.Fatalf("creation record digests/deadline = %+v", record)
	}
	if record.Action == nil || record.Action.Action != "request" || record.Action.Actor != "agent:"+session.Name ||
		record.Action.Recorded || record.Action.Order != 0 {
		t.Fatalf("creation record action = %+v", record.Action)
	}
	if record.RequiredAuthorityApprovers != 1 || record.RemainingApprovals != 1 {
		t.Fatalf("creation record quorum = %d required, %d remaining", record.RequiredAuthorityApprovers, record.RemainingApprovals)
	}

	chain := captured.chain
	if chain.RequestID != receipt.RequestID || chain.SessionUID != string(session.UID) || chain.Owner != "alice" ||
		chain.ArgsHash != record.ArgsDigest || chain.Result != string(appv1.ModificationRequestPhasePendingUser) ||
		chain.Target == nil || chain.Target.UID != record.Target.UID || chain.Target.ResourceVersion != record.Target.ResourceVersion {
		t.Fatalf("tool-call chain = %+v", chain)
	}
	details, ok := chain.Details.(modification.AuditRecord)
	if !ok || details.RequestID != receipt.RequestID || details.Outcome != "accepted" {
		t.Fatalf("tool-call chain details = %#v", chain.Details)
	}
	// The agent tool call must not carry raw arguments, object content or
	// Secret data; only digests and identity.
	for _, raw := range []string{event.RequestParameters, chain.ParametersJSON()} {
		for _, forbidden := range []string{"capacity for a release", "example/web:1", "spec:", "replicas:"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("audit payload leaked %q: %s", forbidden, raw)
			}
		}
	}

	// A retry is answered from the same record and audited as a replay rather
	// than a second creation.
	replayed := submitModification(t, router, agentapi.ModificationActionScale, body)
	if replayed.Code != http.StatusAccepted {
		t.Fatalf("replay = %d: %s", replayed.Code, replayed.Body.String())
	}
	if got := decodeReceipt(t, replayed); got.RequestID != receipt.RequestID {
		t.Fatalf("replay request id = %q, want %q", got.RequestID, receipt.RequestID)
	}
	if len(*events) != 1 {
		t.Fatalf("replay emitted a second creation event: %d", len(*events))
	}
	if captured.chain.RequestID != receipt.RequestID || captured.chain.Result != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("replay chain = %+v", captured.chain)
	}
	replayRecord, ok := captured.chain.Details.(modification.AuditRecord)
	if !ok || replayRecord.Event != "create" || replayRecord.Outcome != "replayed" ||
		replayRecord.Action == nil || replayRecord.Action.Action != "replay" {
		t.Fatalf("replay record = %#v", captured.chain.Details)
	}
}

func TestModificationPolicyRejectionAuditCarriesPolicyIdentity(t *testing.T) {
	policy := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-deny", Namespace: "kubecube-system", UID: types.UID("policy-uid-audit")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:         appv1.ModificationPolicyScopePlatform,
			DefaultAction: appv1.ModificationPolicyDefaultActionReject,
		},
	}
	_, session := modTestPlatform(t, appv1.EnvironmentProd, []client.Object{policy}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)

	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("audit-policy", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("policy-rejected submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseRejected) || len(*events) != 1 {
		t.Fatalf("policy rejection receipt=%+v events=%d", receipt, len(*events))
	}
	event := (*events)[0]
	if event.EventName != auditutils.CreateModificationRequest.EventName || event.Result != string(appv1.ModificationRequestPhaseRejected) {
		t.Fatalf("policy rejection event = %+v", event)
	}
	record := decodeModificationAuditRecord(t, event.RequestParameters)
	if record.Event != "create" || record.Outcome != "rejected" || record.Phase != string(appv1.ModificationRequestPhaseRejected) {
		t.Fatalf("policy rejection record = %+v", record)
	}
	if record.RejectedByPolicy == nil || record.RejectedByPolicy.Name != "map-platform-deny" ||
		record.RejectedByPolicy.UID != "policy-uid-audit" || len(record.Policies) != 1 {
		t.Fatalf("policy identity = rejectedBy %+v policies %+v", record.RejectedByPolicy, record.Policies)
	}
	if record.Action == nil || record.Action.Action != "policy-reject" ||
		record.Action.Actor != "policy:kubecube-system/map-platform-deny" || record.Action.Digest == "" ||
		!strings.Contains(record.Reason, "map-platform-deny") {
		t.Fatalf("policy rejection action = %+v reason=%q", record.Action, record.Reason)
	}
	if record.RequiredAuthorityApprovers != 2 || record.RemainingApprovals != 2 {
		t.Fatalf("policy rejection quorum = %d required, %d remaining", record.RequiredAuthorityApprovers, record.RemainingApprovals)
	}
	if record.Consent != nil || len(record.Approvals) != 0 || record.Execution != nil {
		t.Fatalf("policy rejection recorded a human decision: %+v", record)
	}
}

func TestModificationSubmissionRefusalAuditChain(t *testing.T) {
	otherNamespace := "other-space"
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, []client.Object{
		modTestNamespaceObject(otherNamespace, "t2", "p-other", appv1.EnvironmentDev),
		modTestDeploymentIn(otherNamespace, "api", 1),
	})
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)

	body := fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"api","replicas":2,"reason":"cross tenant","idempotencyKey":"audit-cross"}`, otherNamespace)
	refused := submitModification(t, router, agentapi.ModificationActionScale, body)
	if refused.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant submit = %d: %s", refused.Code, refused.Body.String())
	}
	if len(*events) != 0 {
		t.Fatalf("refused submission emitted a creation event: %+v", *events)
	}
	chain := captured.chain
	if chain.SessionUID != string(session.UID) || chain.GroupUID != session.Spec.GroupRef.UID ||
		chain.Owner != "alice" || chain.Tool != string(appv1.ToolRequestScaleWorkload) {
		t.Fatalf("refusal chain identity = %+v", chain)
	}
	if chain.RequestID == "" || chain.ArgsHash == "" {
		t.Fatalf("refusal chain lacks attempted request id/args digest = %+v", chain)
	}
	if chain.Target == nil || chain.Target.Namespace != otherNamespace || chain.Target.Kind != "Deployment" ||
		chain.Target.Cluster != session.Spec.GroupRef.Cluster {
		t.Fatalf("refusal chain target = %+v", chain.Target)
	}
	if chain.Details != nil {
		t.Fatalf("refused submission attached creation details: %#v", chain.Details)
	}
	if strings.Contains(chain.ParametersJSON(), "cross tenant") {
		t.Fatalf("refusal chain leaked the raw request reason: %s", chain.ParametersJSON())
	}

	// A body refused before a request identity exists still carries the acting
	// session, owner and tool for the AgentTool.Call record.
	captured = &capturedModificationAudit{}
	router = newModificationAgentAuditRouter(session, captured)
	bad := submitModification(t, router, agentapi.ModificationActionScale,
		`{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"web","replicas":2,"reason":"x","idempotencyKey":"k","manifest":"apiVersion: v1"}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("manifest-bearing submit = %d: %s", bad.Code, bad.Body.String())
	}
	if captured.chain.Tool != string(appv1.ToolRequestScaleWorkload) || captured.chain.Owner != "alice" ||
		captured.chain.SessionUID != string(session.UID) || captured.chain.Target != nil {
		t.Fatalf("invalid-body chain = %+v", captured.chain)
	}
}

func TestModificationOwnerConsentExecutionAudit(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	captureDetachedModificationEvents(t)
	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("audit-consent", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	name := decodeReceipt(t, submitted).RequestID

	captured := &capturedModificationAudit{}
	human := newManualAuditRouter(captured)
	consent := perform(human, http.MethodPost, modificationPath(name, "consent"), "alice", []byte(`{"decision":"approve"}`))
	if consent.Code != http.StatusOK {
		t.Fatalf("consent = %d: %s", consent.Code, consent.Body.String())
	}
	if captured.eventName != auditutils.ExecuteModificationRequest.EventName {
		t.Fatalf("claimed owner consent event = %q, want Execute", captured.eventName)
	}
	record := decodeModificationAuditRecord(t, captured.eventBody)
	if record.Event != "execute" || record.Actor != "alice" || record.Outcome != "applied" || record.Phase != "Applied" {
		t.Fatalf("owner execution record = %+v", record)
	}
	if record.Consent == nil || record.Consent.User != "alice" || record.Consent.Decision != "approve" ||
		record.Consent.Digest != record.RequestDigest {
		t.Fatalf("consent record = %+v", record.Consent)
	}
	if record.Action == nil || record.Action.Action != "consent-approve" || record.Action.Actor != "alice" ||
		!record.Action.Recorded || record.Action.Order != 1 || record.Action.RemainingApprovals != 0 ||
		record.Action.At == "" || record.Action.Digest == "" {
		t.Fatalf("owner consent action = %+v", record.Action)
	}
	if len(record.Approvals) != 1 || record.Approvals[0].Order != 1 || record.Approvals[0].User != "alice" ||
		record.Approvals[0].Digest != record.RequestDigest {
		t.Fatalf("owner approval ledger = %+v", record.Approvals)
	}
	if record.Execution == nil || record.Execution.Executor != "alice" || record.Execution.AttemptUID == "" ||
		record.Execution.MemberRequestUID == "" || record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeApplied) {
		t.Fatalf("owner execution = %+v", record.Execution)
	}
	if captured.chain.Decision != "approve" || captured.chain.RequestID != name ||
		captured.chain.Result != "Applied" || captured.chain.ArgsHash == "" {
		t.Fatalf("owner consent chain = %+v", captured.chain)
	}
}

func TestModificationProdApprovalAndRefusalAudit(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentProd, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return (user == "bob" || user == "dave" || user == "carol") && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	captureDetachedModificationEvents(t)
	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("audit-prod", 4))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	name := decodeReceipt(t, submitted).RequestID
	captured := &capturedModificationAudit{}
	human := newManualAuditRouter(captured)

	// Owner consent escalates to two authority approvals.
	consent := perform(human, http.MethodPost, modificationPath(name, "consent"), "alice", []byte(`{"decision":"approve"}`))
	if consent.Code != http.StatusOK {
		t.Fatalf("owner consent = %d: %s", consent.Code, consent.Body.String())
	}
	if captured.eventName != auditutils.ConsentModificationRequest.EventName {
		t.Fatalf("escalation event name = %q, want Consent", captured.eventName)
	}
	escalation := decodeModificationAuditRecord(t, captured.eventBody)
	if escalation.Outcome != "pending" || escalation.Phase != "PendingAuthority" {
		t.Fatalf("escalation record = %+v", escalation)
	}
	if escalation.Consent == nil || escalation.Consent.User != "alice" || escalation.Consent.Digest == "" {
		t.Fatalf("escalation consent = %+v", escalation.Consent)
	}
	if escalation.Action == nil || escalation.Action.Action != "consent-approve" || escalation.Action.Recorded ||
		escalation.Action.Order != 0 || escalation.Action.RemainingApprovals != 2 {
		t.Fatalf("escalation action = %+v", escalation.Action)
	}
	if escalation.Escalation == nil || escalation.Escalation.Reason != "InsufficientAuthority" ||
		escalation.Escalation.At == "" || len(escalation.Approvals) != 0 {
		t.Fatalf("escalation details = %+v approvals=%+v", escalation.Escalation, escalation.Approvals)
	}

	// A refused authority attempt is recorded, not silently dropped.
	carol := perform(human, http.MethodPost, modificationPath(name, "approve"), "carol", nil)
	if carol.Code != http.StatusForbidden {
		t.Fatalf("platform admin approve = %d: %s", carol.Code, carol.Body.String())
	}
	if captured.eventName != auditutils.ApproveModificationRequest.EventName {
		t.Fatalf("refusal event name = %q, want Approve", captured.eventName)
	}
	refusal := decodeModificationAuditRecord(t, captured.eventBody)
	if refusal.Event != "deny" || refusal.Actor != "carol" || refusal.Outcome != "refused" ||
		refusal.RefusalStage != "decision" || refusal.Reason == "" || refusal.Phase != "PendingAuthority" {
		t.Fatalf("approval refusal record = %+v", refusal)
	}
	if refusal.Action == nil || refusal.Action.Action != "deny" || refusal.Action.Actor != "carol" {
		t.Fatalf("approval refusal action = %+v", refusal.Action)
	}
	if refusal.Target.UID != modTestTargetUID || refusal.RemainingApprovals != 2 {
		t.Fatalf("approval refusal target/quorum = %+v / %d", refusal.Target, refusal.RemainingApprovals)
	}
	if captured.chain.Decision != "deny" || captured.chain.RequestID != name || captured.chain.Result != "refused" {
		t.Fatalf("approval refusal chain = %+v", captured.chain)
	}

	// First authority approval: recorded at ledger position 1, one still needed.
	bob := perform(human, http.MethodPost, modificationPath(name, "approve"), "bob", nil)
	if bob.Code != http.StatusOK {
		t.Fatalf("bob approve = %d: %s", bob.Code, bob.Body.String())
	}
	if captured.eventName != auditutils.ApproveModificationRequest.EventName {
		t.Fatalf("first approval event name = %q", captured.eventName)
	}
	first := decodeModificationAuditRecord(t, captured.eventBody)
	if first.Actor != "bob" || first.Outcome != "pending" || first.RemainingApprovals != 1 || len(first.Approvals) != 1 {
		t.Fatalf("first approval record = %+v", first)
	}
	if first.Action == nil || first.Action.Action != "approve" || first.Action.Actor != "bob" ||
		!first.Action.Recorded || first.Action.Order != 1 || first.Action.RemainingApprovals != 1 ||
		first.Action.Digest != first.RequestDigest || first.Action.At == "" {
		t.Fatalf("first approval action = %+v", first.Action)
	}

	// Second authority approval executes once as that approver; the execution
	// and the final approval share one record.
	dave := perform(human, http.MethodPost, modificationPath(name, "approve"), "dave", nil)
	if dave.Code != http.StatusOK {
		t.Fatalf("dave approve = %d: %s", dave.Code, dave.Body.String())
	}
	if captured.eventName != auditutils.ExecuteModificationRequest.EventName {
		t.Fatalf("final approval event name = %q, want Execute", captured.eventName)
	}
	executed := decodeModificationAuditRecord(t, captured.eventBody)
	if executed.Event != "execute" || executed.Actor != "dave" || executed.Outcome != "applied" ||
		executed.Phase != "Applied" || executed.RemainingApprovals != 0 {
		t.Fatalf("execution record = %+v", executed)
	}
	if len(executed.Approvals) != 2 || executed.Approvals[0].User != "bob" || executed.Approvals[1].Order != 2 ||
		executed.Approvals[1].User != "dave" || executed.Approvals[1].Digest != executed.RequestDigest {
		t.Fatalf("execution ledger = %+v", executed.Approvals)
	}
	if executed.Action == nil || executed.Action.Action != "approve" || executed.Action.Actor != "dave" ||
		!executed.Action.Recorded || executed.Action.Order != 2 || executed.Action.RemainingApprovals != 0 ||
		executed.Action.Digest == "" {
		t.Fatalf("execution action = %+v", executed.Action)
	}
	if executed.Execution == nil || executed.Execution.Executor != "dave" || executed.Execution.AttemptUID == "" ||
		executed.Execution.MemberRequestUID == "" || executed.Execution.Outcome != string(appv1.ModificationExecutionOutcomeApplied) {
		t.Fatalf("execution attempt = %+v", executed.Execution)
	}
	if executed.Consent == nil || executed.Consent.User != "alice" ||
		executed.Escalation == nil || executed.Escalation.Reason != "InsufficientAuthority" {
		t.Fatalf("execution lost consent/escalation: %+v", executed)
	}
	if captured.chain.Decision != "approve" || captured.chain.Result != "Applied" || captured.chain.Owner != "alice" {
		t.Fatalf("execution chain = %+v", captured.chain)
	}

	// A late approval is refused and audited as a refusal, not as an execution.
	late := perform(human, http.MethodPost, modificationPath(name, "approve"), "bob", nil)
	if late.Code != http.StatusConflict {
		t.Fatalf("late approval = %d: %s", late.Code, late.Body.String())
	}
	if captured.eventName != auditutils.ApproveModificationRequest.EventName {
		t.Fatalf("late refusal event name = %q", captured.eventName)
	}
	lateRecord := decodeModificationAuditRecord(t, captured.eventBody)
	if lateRecord.Event != "deny" || lateRecord.Actor != "bob" || lateRecord.Outcome != "refused" ||
		lateRecord.RefusalStage != "decision" || !strings.Contains(lateRecord.Reason, "Applied") {
		t.Fatalf("late refusal record = %+v", lateRecord)
	}
	if len(lateRecord.Approvals) != 2 || lateRecord.Execution == nil || lateRecord.Execution.Executor != "dave" {
		t.Fatalf("late refusal lost the terminal ledger/execution: %+v", lateRecord)
	}
}

func TestModificationTechnicalRefusalAudit(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	readAllowed := true
	readErr := error(nil)
	withModificationRBACDecision(t, func(user, verb, resource, namespace string) (bool, error) {
		if verb != constants.GetVerb || resource != "deployments" || namespace != modTestNamespace {
			return false, nil
		}
		if readErr != nil {
			return false, readErr
		}
		return readAllowed, nil
	})
	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("audit-technical", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	name := decodeReceipt(t, submitted).RequestID

	events := captureDetachedModificationEvents(t)
	human := newManualRouter()
	foreign := perform(human, http.MethodGet, modificationTechnicalPath(name), "erin", nil)
	if foreign.Code != http.StatusForbidden {
		t.Fatalf("foreign technical read = %d: %s", foreign.Code, foreign.Body.String())
	}
	if len(*events) != 1 {
		t.Fatalf("foreign technical read emitted %d deny events, want 1", len(*events))
	}
	foreignEvent := (*events)[0]
	if foreignEvent.EventName != auditutils.DenyModificationRequest.EventName || foreignEvent.Decision != "deny" ||
		foreignEvent.Result != "refused" || foreignEvent.RequestID != name || foreignEvent.RequestMethod != http.MethodGet {
		t.Fatalf("foreign deny event = %+v", foreignEvent)
	}
	if foreignEvent.UserIdentity == nil || foreignEvent.UserIdentity.AccountId != "erin" {
		t.Fatalf("foreign deny identity = %+v", foreignEvent.UserIdentity)
	}
	foreignRecord := decodeModificationAuditRecord(t, foreignEvent.RequestParameters)
	if foreignRecord.Event != "deny" || foreignRecord.Actor != "erin" || foreignRecord.Outcome != "refused" ||
		foreignRecord.RefusalStage != "visibility" || foreignRecord.Target.UID != modTestTargetUID {
		t.Fatalf("foreign deny record = %+v", foreignRecord)
	}
	if foreignEvent.RequestParameters == "null" || strings.Contains(foreignEvent.RequestParameters, "data:") {
		t.Fatalf("foreign deny record leaked content: %s", foreignEvent.RequestParameters)
	}

	readAllowed = false
	noRBAC := perform(human, http.MethodGet, modificationTechnicalPath(name), "alice", nil)
	if noRBAC.Code != http.StatusForbidden {
		t.Fatalf("owner without read RBAC = %d: %s", noRBAC.Code, noRBAC.Body.String())
	}
	if len(*events) != 2 {
		t.Fatalf("RBAC deny emitted %d total events, want 2", len(*events))
	}
	rbacRecord := decodeModificationAuditRecord(t, (*events)[1].RequestParameters)
	if rbacRecord.RefusalStage != "target-read-rbac" || rbacRecord.Actor != "alice" ||
		!strings.Contains(rbacRecord.Reason, "read RBAC") || rbacRecord.Target.Kind != "Deployment" {
		t.Fatalf("RBAC deny record = %+v", rbacRecord)
	}

	readErr = fmt.Errorf("authorizer unavailable")
	unavailable := perform(human, http.MethodGet, modificationTechnicalPath(name), "alice", nil)
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable RBAC = %d: %s", unavailable.Code, unavailable.Body.String())
	}
	if len(*events) != 3 {
		t.Fatalf("unavailable RBAC emitted %d total events, want 3", len(*events))
	}
	unavailableRecord := decodeModificationAuditRecord(t, (*events)[2].RequestParameters)
	if unavailableRecord.RefusalStage != "target-read-rbac-check" || !strings.Contains(unavailableRecord.Reason, "authorizer unavailable") {
		t.Fatalf("unavailable RBAC record = %+v", unavailableRecord)
	}

	// Direct GET of the request obeys the same visibility rule and is audited.
	directDenied := perform(human, http.MethodGet, "/api/v1/cube/modificationrequests/"+modTestNamespace+"/"+name, "erin", nil)
	if directDenied.Code != http.StatusForbidden {
		t.Fatalf("foreign direct GET = %d: %s", directDenied.Code, directDenied.Body.String())
	}
	if len(*events) != 4 {
		t.Fatalf("direct GET deny emitted %d total events, want 4", len(*events))
	}
	directRecord := decodeModificationAuditRecord(t, (*events)[3].RequestParameters)
	if directRecord.Event != "deny" || directRecord.Actor != "erin" || directRecord.RefusalStage != "visibility" {
		t.Fatalf("direct GET deny record = %+v", directRecord)
	}
}

func TestModificationRejectAndCancelAudit(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentProd, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return (user == "bob" || user == "dave") && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	captureDetachedModificationEvents(t)
	agentRouter := newModificationAgentRouter(session)
	submitted := submitModification(t, agentRouter, agentapi.ModificationActionScale, scaleBody("audit-reject", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	name := decodeReceipt(t, submitted).RequestID
	captured := &capturedModificationAudit{}
	human := newManualAuditRouter(captured)
	if got := perform(human, http.MethodPost, modificationPath(name, "consent"), "alice", []byte(`{"decision":"approve"}`)); got.Code != http.StatusOK {
		t.Fatalf("consent = %d: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodPost, modificationPath(name, "approve"), "bob", nil); got.Code != http.StatusOK {
		t.Fatalf("bob approve = %d: %s", got.Code, got.Body.String())
	}

	// An authority rejects after one approval: actor, the next ledger position,
	// the digest and the one still-missing approval are recorded on the reject.
	rejected := perform(human, http.MethodPost, modificationPath(name, "reject"), "dave", []byte(`{"message":"not during the freeze"}`))
	if rejected.Code != http.StatusOK {
		t.Fatalf("dave reject = %d: %s", rejected.Code, rejected.Body.String())
	}
	if captured.eventName != auditutils.RejectModificationRequest.EventName {
		t.Fatalf("reject event name = %q, want Reject", captured.eventName)
	}
	rejectRecord := decodeModificationAuditRecord(t, captured.eventBody)
	if rejectRecord.Event != "reject" || rejectRecord.Actor != "dave" || rejectRecord.Outcome != "rejected" ||
		rejectRecord.Phase != "Rejected" || rejectRecord.Message != "not during the freeze" {
		t.Fatalf("reject record = %+v", rejectRecord)
	}
	if rejectRecord.Action == nil || rejectRecord.Action.Action != "reject" || rejectRecord.Action.Actor != "dave" ||
		rejectRecord.Action.Order != 2 || rejectRecord.Action.Recorded || rejectRecord.Action.RemainingApprovals != 1 ||
		rejectRecord.Action.Digest != rejectRecord.RequestDigest || rejectRecord.Action.At == "" {
		t.Fatalf("reject action = %+v", rejectRecord.Action)
	}
	if len(rejectRecord.Approvals) != 1 || rejectRecord.Approvals[0].User != "bob" || rejectRecord.Approvals[0].Order != 1 ||
		rejectRecord.Execution != nil || rejectRecord.Consent == nil || rejectRecord.Escalation == nil {
		t.Fatalf("reject ledger = approvals %+v execution %+v", rejectRecord.Approvals, rejectRecord.Execution)
	}
	if captured.chain.Decision != "reject" || captured.chain.Result != "Rejected" || captured.chain.RequestID != name {
		t.Fatalf("reject chain = %+v", captured.chain)
	}

	// A second request is withdrawn before its decision; the cancel carries the
	// actor, zero ledger position and the missing quorum.
	second := submitModification(t, agentRouter, agentapi.ModificationActionScale, scaleBody("audit-cancel", 4))
	if second.Code != http.StatusAccepted {
		t.Fatalf("second submit = %d: %s", second.Code, second.Body.String())
	}
	secondID := decodeReceipt(t, second).RequestID
	cancelled := perform(human, http.MethodPost, modificationPath(secondID, "cancel"), "alice", []byte(`{"message":"no longer needed"}`))
	if cancelled.Code != http.StatusOK {
		t.Fatalf("owner cancel = %d: %s", cancelled.Code, cancelled.Body.String())
	}
	if captured.eventName != auditutils.CancelModificationRequest.EventName {
		t.Fatalf("cancel event name = %q, want Cancel", captured.eventName)
	}
	cancelRecord := decodeModificationAuditRecord(t, captured.eventBody)
	if cancelRecord.Event != "cancel" || cancelRecord.Actor != "alice" || cancelRecord.Outcome != "cancelled" ||
		cancelRecord.Phase != "Cancelled" || cancelRecord.Message != "no longer needed" {
		t.Fatalf("cancel record = %+v", cancelRecord)
	}
	if cancelRecord.Action == nil || cancelRecord.Action.Action != "cancel" || cancelRecord.Action.Actor != "alice" ||
		cancelRecord.Action.Order != 0 || cancelRecord.Action.Recorded || cancelRecord.Action.RemainingApprovals != 2 ||
		cancelRecord.Action.Digest != cancelRecord.RequestDigest {
		t.Fatalf("cancel action = %+v", cancelRecord.Action)
	}
	if len(cancelRecord.Approvals) != 0 || cancelRecord.Consent != nil || cancelRecord.Execution != nil {
		t.Fatalf("cancel recorded a decision/execution: %+v", cancelRecord)
	}
	if captured.chain.Decision != "cancel" || captured.chain.Result != "Cancelled" || captured.chain.RequestID != secondID {
		t.Fatalf("cancel chain = %+v", captured.chain)
	}
}

func TestModificationAllowedToolRefusalAuditChain(t *testing.T) {
	policy := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-restrict", Namespace: "kubecube-system", UID: types.UID("policy-uid-restrict")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:        appv1.ModificationPolicyScopePlatform,
			AllowedTools: []appv1.ToolName{appv1.ToolRequestRestartWorkload},
		},
	}
	_, session := modTestPlatform(t, appv1.EnvironmentDev, []client.Object{policy}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)

	refused := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("audit-restrict", 3))
	if refused.Code != http.StatusForbidden {
		t.Fatalf("disallowed tool submit = %d: %s", refused.Code, refused.Body.String())
	}
	if len(*events) != 0 {
		t.Fatalf("tool refusal emitted a creation event: %+v", *events)
	}
	chain := captured.chain
	if chain.Tool != string(appv1.ToolRequestScaleWorkload) || chain.RequestID == "" || chain.ArgsHash == "" ||
		chain.Target == nil || chain.Target.Name != "web" || chain.Target.UID != "" {
		t.Fatalf("tool refusal chain = %+v", chain)
	}
	details, ok := chain.Details.(map[string]interface{})
	if !ok {
		t.Fatalf("tool refusal details = %#v, want policy details", chain.Details)
	}
	if details["stage"] != "allowed-tools" || details["outcome"] != "refused" || details["actor"] != "agent:"+session.Name ||
		!strings.Contains(fmt.Sprint(details["reason"]), "not allowed") {
		t.Fatalf("tool refusal details = %+v", details)
	}
	policies, ok := details["policies"].([]appv1.ObjectRef)
	if !ok || len(policies) != 1 || policies[0].Name != policy.Name || policies[0].UID != "policy-uid-restrict" {
		t.Fatalf("tool refusal policies = %#v", details["policies"])
	}
	if strings.Contains(chain.ParametersJSON(), `"replicas":3`) || strings.Contains(chain.ParametersJSON(), "capacity for a release") {
		t.Fatalf("tool refusal chain leaked raw arguments: %s", chain.ParametersJSON())
	}
}
