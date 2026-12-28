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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// TestModificationGuardrailPolicyAuditRecordsChangesAndRefusals covers the
// administrator guardrail collection after session policies moved onto the
// AgentSession: scope, identity and refusals are audited, and no session-shaped
// field may appear in a guardrail record.
func TestModificationGuardrailPolicyAuditRecordsChangesAndRefusals(t *testing.T) {
	legacy := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-session-legacy", Namespace: "kubecube-system", UID: "legacy-uid"},
		Spec:       appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScope("session"), Tenant: modTestTenant},
	}
	projectAdmin := modTestUser("projadmin", false, userv1.ScopeBinding{
		ScopeType: userv1.ProjectScope, ScopeName: "p1", Role: constants.ProjectAdmin,
	})
	otherTenantAdmin := modTestTenantAdminFor("t2admin", "t2")
	_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		[]client.Object{legacy, projectAdmin, otherTenantAdmin}, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == "alice" && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	captured := &capturedModificationAudit{}
	human := newManualAuditRouter(captured)
	policyPath := "/api/v1/cube/modificationapprovalpolicies"

	listPolicies := func(user string) []appv1.ModificationApprovalPolicy {
		t.Helper()
		recorder := perform(human, http.MethodGet, policyPath, user, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s list policies = %d: %s", user, recorder.Code, recorder.Body.String())
		}
		var result struct {
			Total int                                `json:"total"`
			Items []appv1.ModificationApprovalPolicy `json:"items"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
			t.Fatalf("decoding policy list for %s: %v", user, err)
		}
		if result.Total != len(result.Items) {
			t.Fatalf("%s policy list total %d != items %d", user, result.Total, len(result.Items))
		}
		return result.Items
	}

	// Bob, tenant t1's administrator, creates the tenant guardrail. The audit
	// record names the scope and policy, never a session or owner context.
	created := perform(human, http.MethodPost, policyPath, "bob",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Reject","decisionTimeout":"10m","allowedTools":["request_scale_workload"]}}`))
	if created.Code != http.StatusOK {
		t.Fatalf("bob create tenant guardrail = %d: %s", created.Code, created.Body.String())
	}
	var tenantPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(created.Body.Bytes(), &tenantPolicy); err != nil {
		t.Fatalf("decoding created tenant guardrail: %v", err)
	}
	wantName := modification.PolicyName(appv1.ModificationPolicyScopeTenant, modTestTenant)
	if tenantPolicy.Name != wantName || tenantPolicy.Namespace != "kubecube-system" ||
		tenantPolicy.Spec.Scope != appv1.ModificationPolicyScopeTenant || tenantPolicy.Spec.Tenant != modTestTenant ||
		tenantPolicy.Spec.DefaultAction != appv1.ModificationPolicyDefaultActionReject ||
		tenantPolicy.Spec.DecisionTimeout == nil || tenantPolicy.Spec.DecisionTimeout.Duration != 10*time.Minute ||
		len(tenantPolicy.Spec.AllowedTools) != 1 {
		t.Fatalf("created tenant guardrail = %+v", tenantPolicy)
	}
	if captured.eventName != auditutils.CreateModificationApprovalPolicy.EventName {
		t.Fatalf("guardrail create event = %q", captured.eventName)
	}
	createPayload := decodePolicyAudit(t, captured.eventBody)
	if createPayload.Event != "create" || createPayload.Actor != "bob" || createPayload.Outcome != "ok" ||
		createPayload.Policy != wantName || createPayload.Namespace != "kubecube-system" ||
		createPayload.UID != string(tenantPolicy.UID) || createPayload.Scope != "tenant" ||
		createPayload.Tenant != modTestTenant || createPayload.Project != "" || createPayload.Reason != "" ||
		createPayload.Spec == nil || createPayload.Spec.Scope != appv1.ModificationPolicyScopeTenant ||
		createPayload.Spec.DecisionTimeout == nil || createPayload.Spec.DecisionTimeout.Duration != 10*time.Minute ||
		createPayload.Spec.DefaultAction != appv1.ModificationPolicyDefaultActionReject {
		t.Fatalf("guardrail create payload = %+v", createPayload)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("guardrail create chain = %+v", captured.chain)
	}
	for _, forbidden := range []string{"owner", "sessionNamespace", "sessionName", "sessionUID", "sessionRef", "defaultApprovedMembers"} {
		if strings.Contains(captured.eventBody, forbidden) {
			t.Fatalf("guardrail audit payload carries session field %q: %s", forbidden, captured.eventBody)
		}
	}

	// Other administrators create their own scoped guardrails.
	projectCreated := perform(human, http.MethodPost, policyPath, "projadmin",
		[]byte(`{"spec":{"scope":"project","project":"p1","defaultAction":"Manual"}}`))
	if projectCreated.Code != http.StatusOK {
		t.Fatalf("projadmin create project guardrail = %d: %s", projectCreated.Code, projectCreated.Body.String())
	}
	if captured.eventName != auditutils.CreateModificationApprovalPolicy.EventName {
		t.Fatalf("project guardrail create event = %q", captured.eventName)
	}
	if payload := decodePolicyAudit(t, captured.eventBody); payload.Scope != "project" || payload.Project != "p1" || payload.Tenant != "" {
		t.Fatalf("project guardrail create payload = %+v", payload)
	}
	platformCreated := perform(human, http.MethodPost, policyPath, "carol",
		[]byte(`{"spec":{"scope":"platform","defaultAction":"Reject"}}`))
	if platformCreated.Code != http.StatusOK {
		t.Fatalf("carol create platform guardrail = %d: %s", platformCreated.Code, platformCreated.Body.String())
	}
	if captured.eventName != auditutils.CreateModificationApprovalPolicy.EventName {
		t.Fatalf("platform guardrail create event = %q", captured.eventName)
	}
	if payload := decodePolicyAudit(t, captured.eventBody); payload.Scope != "platform" || payload.Tenant != "" || payload.Project != "" {
		t.Fatalf("platform guardrail create payload = %+v", payload)
	}
	otherTenantCreated := perform(human, http.MethodPost, policyPath, "t2admin",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t2","defaultAction":"Manual"}}`))
	if otherTenantCreated.Code != http.StatusOK {
		t.Fatalf("t2admin create tenant guardrail = %d: %s", otherTenantCreated.Code, otherTenantCreated.Body.String())
	}

	// Each administrator lists only the scopes they manage; the leftover
	// session-scoped object is never listed.
	for _, tc := range []struct {
		user  string
		count int
		check func(appv1.ModificationApprovalPolicy) bool
	}{
		{"alice", 0, nil},
		{"bob", 1, func(p appv1.ModificationApprovalPolicy) bool {
			return p.Spec.Scope == appv1.ModificationPolicyScopeTenant && p.Spec.Tenant == "t1"
		}},
		{"t2admin", 1, func(p appv1.ModificationApprovalPolicy) bool {
			return p.Spec.Scope == appv1.ModificationPolicyScopeTenant && p.Spec.Tenant == "t2"
		}},
		{"projadmin", 1, func(p appv1.ModificationApprovalPolicy) bool {
			return p.Spec.Scope == appv1.ModificationPolicyScopeProject && p.Spec.Project == "p1"
		}},
		{"carol", 1, func(p appv1.ModificationApprovalPolicy) bool {
			return p.Spec.Scope == appv1.ModificationPolicyScopePlatform
		}},
	} {
		items := listPolicies(tc.user)
		if len(items) != tc.count {
			t.Fatalf("%s sees %d guardrails, want %d: %+v", tc.user, len(items), tc.count, items)
		}
		for _, item := range items {
			if item.Name == legacy.Name {
				t.Fatalf("%s sees the leftover session-scoped policy", tc.user)
			}
			if tc.check != nil && !tc.check(item) {
				t.Fatalf("%s listed an out-of-scope guardrail: %+v", tc.user, item)
			}
		}
	}

	// A standalone session-scoped policy is refused with an explicit answer and
	// an audited refusal, before any permission or field check.
	refusedSession := perform(human, http.MethodPost, policyPath, "alice", []byte(`{"spec":{"scope":"session"}}`))
	if refusedSession.Code != http.StatusBadRequest {
		t.Fatalf("create session-scoped guardrail = %d, want 400: %s", refusedSession.Code, refusedSession.Body.String())
	}
	if msg := decodeAPIError(t, refusedSession).Message; !strings.Contains(msg, "session policies are configured on the AgentSession") {
		t.Fatalf("session-scoped refusal = %q", msg)
	}
	if captured.eventName != auditutils.CreateModificationApprovalPolicy.EventName {
		t.Fatalf("refused session-scoped create event = %q", captured.eventName)
	}
	refusedSessionPayload := decodePolicyAudit(t, captured.eventBody)
	if refusedSessionPayload.Event != "create" || refusedSessionPayload.Actor != "alice" || refusedSessionPayload.Outcome != "refused" ||
		refusedSessionPayload.Scope != "session" || refusedSessionPayload.Reason == "" ||
		refusedSessionPayload.Spec == nil || refusedSessionPayload.Spec.Scope != appv1.ModificationPolicyScope("session") {
		t.Fatalf("refused session-scoped create payload = %+v", refusedSessionPayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused session-scoped create chain = %+v", captured.chain)
	}

	// The retired session-only fields are unknown to the guardrail shape: the
	// strict decoder refuses them before any audit event is recorded.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"owner field", `{"spec":{"scope":"tenant","tenant":"t1","owner":"alice"}}`},
		{"sessionRef field", `{"spec":{"scope":"session","owner":"alice","sessionRef":{"namespace":"demo-space1","name":"sess-1","uid":"session-uid-1"}}}`},
		{"defaultApprovedMembers field", `{"spec":{"scope":"platform","defaultApprovedMembers":[{"cluster":"member-a","namespace":"demo-space1","kind":"Deployment","name":"web","uid":"target-uid-1","tools":["request_scale_workload"]}]}}`},
	} {
		t.Run("retired field "+tc.name, func(t *testing.T) {
			captured.eventName = ""
			got := perform(human, http.MethodPost, policyPath, "alice", []byte(tc.body))
			if got.Code != http.StatusBadRequest {
				t.Fatalf("create with %s = %d, want 400: %s", tc.name, got.Code, got.Body.String())
			}
			if captured.eventName != "" {
				t.Fatalf("a body carrying %s emitted audit event %q", tc.name, captured.eventName)
			}
		})
	}

	// A person who does not administer the scope is refused with an audit.
	refusedCreate := perform(human, http.MethodPost, policyPath, "alice",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual"}}`))
	if refusedCreate.Code != http.StatusForbidden {
		t.Fatalf("alice create tenant guardrail = %d, want 403: %s", refusedCreate.Code, refusedCreate.Body.String())
	}
	if captured.eventName != auditutils.CreateModificationApprovalPolicy.EventName {
		t.Fatalf("refused create event = %q", captured.eventName)
	}
	refusedCreatePayload := decodePolicyAudit(t, captured.eventBody)
	if refusedCreatePayload.Event != "create" || refusedCreatePayload.Actor != "alice" || refusedCreatePayload.Outcome != "refused" ||
		refusedCreatePayload.Scope != "tenant" || refusedCreatePayload.Tenant != "t1" || refusedCreatePayload.Reason == "" {
		t.Fatalf("refused create payload = %+v", refusedCreatePayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused create chain = %+v", captured.chain)
	}

	// The administrator updates the restrictions in place; an unrelated person
	// is refused and audited.
	updated := perform(human, http.MethodPut, policyPath+"/"+tenantPolicy.Name, "bob",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Reject","decisionTimeout":"5m","allowedTools":["request_scale_workload","request_delete_workload"]}}`))
	if updated.Code != http.StatusOK {
		t.Fatalf("bob update tenant guardrail = %d: %s", updated.Code, updated.Body.String())
	}
	if captured.eventName != auditutils.UpdateModificationApprovalPolicy.EventName {
		t.Fatalf("guardrail update event = %q", captured.eventName)
	}
	updateOK := decodePolicyAudit(t, captured.eventBody)
	if updateOK.Event != "update" || updateOK.Actor != "bob" || updateOK.Outcome != "ok" ||
		updateOK.Policy != tenantPolicy.Name || updateOK.Scope != "tenant" || updateOK.Tenant != modTestTenant ||
		updateOK.Spec == nil || updateOK.Spec.DecisionTimeout == nil ||
		updateOK.Spec.DecisionTimeout.Duration != 5*time.Minute || len(updateOK.Spec.AllowedTools) != 2 {
		t.Fatalf("guardrail update payload = %+v", updateOK)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("guardrail update chain = %+v", captured.chain)
	}

	refusedUpdate := perform(human, http.MethodPut, policyPath+"/"+tenantPolicy.Name, "alice",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual"}}`))
	if refusedUpdate.Code != http.StatusForbidden {
		t.Fatalf("alice update bob's guardrail = %d, want 403: %s", refusedUpdate.Code, refusedUpdate.Body.String())
	}
	if captured.eventName != auditutils.UpdateModificationApprovalPolicy.EventName {
		t.Fatalf("refused guardrail update event = %q", captured.eventName)
	}
	refusedUpdatePayload := decodePolicyAudit(t, captured.eventBody)
	if refusedUpdatePayload.Event != "update" || refusedUpdatePayload.Actor != "alice" || refusedUpdatePayload.Outcome != "refused" ||
		refusedUpdatePayload.Policy != tenantPolicy.Name || refusedUpdatePayload.UID != string(tenantPolicy.UID) ||
		refusedUpdatePayload.Reason == "" {
		t.Fatalf("refused guardrail update payload = %+v", refusedUpdatePayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused guardrail update chain = %+v", captured.chain)
	}

	// Moving the guardrail's scope key in place is refused.
	moved := perform(human, http.MethodPut, policyPath+"/"+tenantPolicy.Name, "bob",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t2","defaultAction":"Manual"}}`))
	if moved.Code != http.StatusBadRequest {
		t.Fatalf("bob move tenant guardrail = %d, want 400: %s", moved.Code, moved.Body.String())
	}

	// An unrelated person cannot delete it; its administrator can.
	refusedDelete := perform(human, http.MethodDelete, policyPath+"/"+tenantPolicy.Name, "alice", nil)
	if refusedDelete.Code != http.StatusForbidden {
		t.Fatalf("alice delete bob's guardrail = %d, want 403: %s", refusedDelete.Code, refusedDelete.Body.String())
	}
	if captured.eventName != auditutils.DeleteModificationApprovalPolicy.EventName {
		t.Fatalf("refused guardrail delete event = %q", captured.eventName)
	}
	deleteRefusedPayload := decodePolicyAudit(t, captured.eventBody)
	if deleteRefusedPayload.Event != "delete" || deleteRefusedPayload.Actor != "alice" || deleteRefusedPayload.Outcome != "refused" ||
		deleteRefusedPayload.Policy != tenantPolicy.Name || deleteRefusedPayload.Reason == "" {
		t.Fatalf("refused guardrail delete payload = %+v", deleteRefusedPayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused guardrail delete chain = %+v", captured.chain)
	}
	deleted := perform(human, http.MethodDelete, policyPath+"/"+tenantPolicy.Name, "bob", nil)
	if deleted.Code != http.StatusOK {
		t.Fatalf("bob delete tenant guardrail = %d: %s", deleted.Code, deleted.Body.String())
	}
	if captured.eventName != auditutils.DeleteModificationApprovalPolicy.EventName {
		t.Fatalf("guardrail delete event = %q", captured.eventName)
	}
	deleteOK := decodePolicyAudit(t, captured.eventBody)
	if deleteOK.Event != "delete" || deleteOK.Actor != "bob" || deleteOK.Outcome != "ok" ||
		deleteOK.Policy != tenantPolicy.Name || deleteOK.Spec == nil || deleteOK.Spec.Scope != "tenant" {
		t.Fatalf("guardrail delete payload = %+v", deleteOK)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("guardrail delete chain = %+v", captured.chain)
	}
	if items := listPolicies("bob"); len(items) != 0 {
		t.Fatalf("deleted guardrail still listed: %+v", items)
	}

	// A leftover session-scoped policy object can neither be updated nor
	// deleted through the guardrail API; both refusals are audited.
	staleUpdate := perform(human, http.MethodPut, policyPath+"/"+legacy.Name, "alice",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1"}}`))
	if staleUpdate.Code != http.StatusBadRequest {
		t.Fatalf("update leftover session policy = %d, want 400: %s", staleUpdate.Code, staleUpdate.Body.String())
	}
	if msg := decodeAPIError(t, staleUpdate).Message; !strings.Contains(msg, "configured on the AgentSession") {
		t.Fatalf("leftover session policy update message = %q", msg)
	}
	if captured.eventName != auditutils.UpdateModificationApprovalPolicy.EventName {
		t.Fatalf("leftover session policy update event = %q", captured.eventName)
	}
	staleUpdatePayload := decodePolicyAudit(t, captured.eventBody)
	if staleUpdatePayload.Event != "update" || staleUpdatePayload.Actor != "alice" || staleUpdatePayload.Outcome != "refused" ||
		staleUpdatePayload.Policy != legacy.Name || staleUpdatePayload.Scope != "session" || staleUpdatePayload.Reason == "" {
		t.Fatalf("leftover session policy update payload = %+v", staleUpdatePayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("leftover session policy update chain = %+v", captured.chain)
	}
	staleDelete := perform(human, http.MethodDelete, policyPath+"/"+legacy.Name, "bob", nil)
	if staleDelete.Code != http.StatusBadRequest {
		t.Fatalf("delete leftover session policy = %d, want 400: %s", staleDelete.Code, staleDelete.Body.String())
	}
	if msg := decodeAPIError(t, staleDelete).Message; !strings.Contains(msg, "configured on the AgentSession") {
		t.Fatalf("leftover session policy delete message = %q", msg)
	}
	if captured.eventName != auditutils.DeleteModificationApprovalPolicy.EventName {
		t.Fatalf("leftover session policy delete event = %q", captured.eventName)
	}
	staleDeletePayload := decodePolicyAudit(t, captured.eventBody)
	if staleDeletePayload.Event != "delete" || staleDeletePayload.Actor != "bob" || staleDeletePayload.Outcome != "refused" ||
		staleDeletePayload.Policy != legacy.Name || staleDeletePayload.Scope != "session" || staleDeletePayload.Reason == "" {
		t.Fatalf("leftover session policy delete payload = %+v", staleDeletePayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("leftover session policy delete chain = %+v", captured.chain)
	}
}

// TestSessionApprovalAuditRecordsChangesAndRefusals covers the embedded
// session policy's create/update/clear and refusal records, including the
// create path that configures the policy on a fresh AgentSession.
func TestSessionApprovalAuditRecordsChangesAndRefusals(t *testing.T) {
	_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
	withAuthorize(t, allowAll)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && (verb == "patch" || verb == "delete") &&
			resource == "deployments" && namespace == modTestNamespace
	})
	captured := &capturedModificationAudit{}
	router := newManualAuditRouter(captured)
	path := modTestSessionApprovalPath("sess-1")

	valid := &appv1.SessionModificationApproval{
		DecisionTimeout: &metav1.Duration{Duration: 10 * time.Minute},
		AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		}},
	}

	// The owner configures the embedded policy; the member's cluster and UID
	// are filled from the live declared object.
	created := perform(router, http.MethodPut, path, testUser, modTestApprovalBody(t, valid))
	if created.Code != http.StatusOK {
		t.Fatalf("alice set session policy = %d: %s", created.Code, created.Body.String())
	}
	if captured.eventName != auditutils.CreateAgentSessionModificationApproval.EventName {
		t.Fatalf("session policy create event = %q", captured.eventName)
	}
	createPayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if createPayload.Event != "create" || createPayload.Actor != testUser || createPayload.Outcome != "ok" ||
		createPayload.SessionNamespace != modTestNamespace || createPayload.SessionName != "sess-1" ||
		createPayload.SessionUID != modTestSessionUID || createPayload.Owner != testUser || createPayload.Reason != "" ||
		createPayload.Spec == nil || createPayload.Spec.DecisionTimeout == nil ||
		createPayload.Spec.DecisionTimeout.Duration != 10*time.Minute ||
		len(createPayload.Spec.DefaultApprovedMembers) != 1 ||
		createPayload.Spec.DefaultApprovedMembers[0].Cluster != testCluster ||
		createPayload.Spec.DefaultApprovedMembers[0].UID != modTestTargetUID {
		t.Fatalf("session policy create payload = %+v", createPayload)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("session policy create chain = %+v", captured.chain)
	}

	// Updating the embedded restrictions records the session identity again.
	updated := valid.DeepCopy()
	updated.DecisionTimeout = &metav1.Duration{Duration: 5 * time.Minute}
	updated.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	updated.DefaultApprovedMembers[0].Tools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	update := perform(router, http.MethodPut, path, testUser, modTestApprovalBody(t, updated))
	if update.Code != http.StatusOK {
		t.Fatalf("alice update session policy = %d: %s", update.Code, update.Body.String())
	}
	if captured.eventName != auditutils.UpdateAgentSessionModificationApproval.EventName {
		t.Fatalf("session policy update event = %q", captured.eventName)
	}
	updatePayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if updatePayload.Event != "update" || updatePayload.Actor != testUser || updatePayload.Outcome != "ok" ||
		updatePayload.SessionName != "sess-1" || updatePayload.SessionUID != modTestSessionUID ||
		updatePayload.Owner != testUser || updatePayload.Spec == nil ||
		updatePayload.Spec.DecisionTimeout == nil || updatePayload.Spec.DecisionTimeout.Duration != 5*time.Minute {
		t.Fatalf("session policy update payload = %+v", updatePayload)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("session policy update chain = %+v", captured.chain)
	}

	// A non-owner attempt is refused and audited with the session it targeted.
	refused := perform(router, http.MethodPut, path, "bob", modTestApprovalBody(t, updated))
	if refused.Code != http.StatusForbidden {
		t.Fatalf("bob update session policy = %d, want 403: %s", refused.Code, refused.Body.String())
	}
	if captured.eventName != auditutils.UpdateAgentSessionModificationApproval.EventName {
		t.Fatalf("refused session policy event = %q", captured.eventName)
	}
	refusedPayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if refusedPayload.Event != "update" || refusedPayload.Actor != "bob" || refusedPayload.Outcome != "refused" ||
		refusedPayload.SessionName != "sess-1" || refusedPayload.SessionUID != modTestSessionUID ||
		refusedPayload.Owner != testUser || refusedPayload.Reason == "" || refusedPayload.Spec == nil {
		t.Fatalf("refused session policy payload = %+v", refusedPayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused session policy chain = %+v", captured.chain)
	}

	// A live-fact refusal is audited too and names why.
	stale := updated.DeepCopy()
	stale.DefaultApprovedMembers[0].UID = "old-uid"
	staleRecorder := perform(router, http.MethodPut, path, testUser, modTestApprovalBody(t, stale))
	if staleRecorder.Code != http.StatusConflict {
		t.Fatalf("stale session policy = %d, want 409: %s", staleRecorder.Code, staleRecorder.Body.String())
	}
	if captured.eventName != auditutils.UpdateAgentSessionModificationApproval.EventName {
		t.Fatalf("stale session policy event = %q", captured.eventName)
	}
	stalePayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if stalePayload.Event != "update" || stalePayload.Actor != testUser || stalePayload.Outcome != "refused" ||
		stalePayload.Owner != testUser || !strings.Contains(stalePayload.Reason, "UID mismatch") ||
		stalePayload.Spec == nil || stalePayload.Spec.DefaultApprovedMembers[0].UID != "old-uid" {
		t.Fatalf("stale session policy payload = %+v", stalePayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("stale session policy chain = %+v", captured.chain)
	}

	// Clearing the policy records the delete event with no spec.
	cleared := perform(router, http.MethodPut, path, testUser, []byte(`{"spec":{}}`))
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear session policy = %d: %s", cleared.Code, cleared.Body.String())
	}
	if captured.eventName != auditutils.DeleteAgentSessionModificationApproval.EventName {
		t.Fatalf("session policy clear event = %q", captured.eventName)
	}
	clearPayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if clearPayload.Event != "delete" || clearPayload.Actor != testUser || clearPayload.Outcome != "ok" ||
		clearPayload.SessionName != "sess-1" || clearPayload.SessionUID != modTestSessionUID ||
		clearPayload.Owner != testUser || clearPayload.Spec != nil {
		t.Fatalf("session policy clear payload = %+v", clearPayload)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("session policy clear chain = %+v", captured.chain)
	}

	// A create path that carries an embedded policy records the create event
	// against the new session.
	sessionApproval := &appv1.SessionModificationApproval{
		AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}},
	}
	createdSession := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
		modTestCreateSessionBody(t, "sess-audit", sessionApproval, true, false))
	if createdSession.Code != http.StatusAccepted {
		t.Fatalf("create session with policy = %d, want 202: %s", createdSession.Code, createdSession.Body.String())
	}
	if captured.eventName != auditutils.CreateAgentSessionModificationApproval.EventName {
		t.Fatalf("session create policy event = %q", captured.eventName)
	}
	createSessionPayload := decodeSessionPolicyAudit(t, captured.eventBody)
	storedAuditSession := modTestStoredSession(t, "sess-audit")
	if createSessionPayload.Event != "create" || createSessionPayload.Actor != testUser || createSessionPayload.Outcome != "ok" ||
		createSessionPayload.SessionNamespace != modTestNamespace || createSessionPayload.SessionName != "sess-audit" ||
		createSessionPayload.SessionUID != string(storedAuditSession.UID) || createSessionPayload.Owner != testUser ||
		createSessionPayload.Spec == nil || len(createSessionPayload.Spec.DefaultApprovedMembers) != 1 ||
		createSessionPayload.Spec.DefaultApprovedMembers[0].UID != modTestTargetUID {
		t.Fatalf("session create policy payload = %+v", createSessionPayload)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("session create policy chain = %+v", captured.chain)
	}

	// A refused create records the refusal against the requested name and
	// policy, and stores no session.
	badApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
	badApproval.DefaultAction = appv1.ModificationPolicyDefaultActionReject
	refusedCreate := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
		modTestCreateSessionBody(t, "sess-bad", badApproval, true, false))
	if refusedCreate.Code != http.StatusBadRequest {
		t.Fatalf("create session with invalid policy = %d, want 400: %s", refusedCreate.Code, refusedCreate.Body.String())
	}
	if captured.eventName != auditutils.CreateAgentSessionModificationApproval.EventName {
		t.Fatalf("refused session create policy event = %q", captured.eventName)
	}
	refusedCreatePayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if refusedCreatePayload.Event != "create" || refusedCreatePayload.Actor != testUser || refusedCreatePayload.Outcome != "refused" ||
		refusedCreatePayload.SessionNamespace != modTestNamespace || refusedCreatePayload.SessionName != "sess-bad" ||
		refusedCreatePayload.SessionUID != "" || refusedCreatePayload.Owner != testUser ||
		refusedCreatePayload.Reason == "" || refusedCreatePayload.Spec == nil ||
		refusedCreatePayload.Spec.DefaultAction != appv1.ModificationPolicyDefaultActionReject {
		t.Fatalf("refused session create policy payload = %+v", refusedCreatePayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused session create policy chain = %+v", captured.chain)
	}
	if !modTestSessionMissing(t, "sess-bad") {
		t.Fatal("a refused create stored a session")
	}
}

// TestSessionApprovalPatchMergeSemantics covers the JSON merge patch a PATCH
// applies to a session's unified approval block, and the event/action a changed
// block is recorded under. No cluster is involved: the merge and the mapping are
// both pure.
func TestSessionApprovalPatchMergeSemantics(t *testing.T) {
	seed := modTestSession()
	seed.Spec.Approval = &appv1.SessionApproval{
		DefaultAction:   appv1.ApprovalActionManual,
		DecisionTimeout: &metav1.Duration{Duration: 10 * time.Minute},
		KindRules:       []appv1.KindApprovalRule{{Kind: "apps/v1/Deployment", Action: appv1.ApprovalActionManual}},
	}

	// Clearing only the timeout keeps the default action and the kind rule.
	merged, err := applySessionMergePatch(seed, []byte(`{"spec":{"approval":{"decisionTimeout":null}}}`))
	if err != nil {
		t.Fatalf("merge timeout clear: %v", err)
	}
	if merged.Spec.Approval == nil || merged.Spec.Approval.DecisionTimeout != nil ||
		merged.Spec.Approval.DefaultAction != appv1.ApprovalActionManual ||
		len(merged.Spec.Approval.KindRules) != 1 || merged.Spec.Approval.KindRules[0].Kind != "apps/v1/Deployment" {
		t.Fatalf("timeout clear lost the rest of the policy: %+v", merged.Spec.Approval)
	}

	// A whole-block null clears every rule, not just the timeout.
	cleared, err := applySessionMergePatch(seed, []byte(`{"spec":{"approval":null}}`))
	if err != nil {
		t.Fatalf("merge block clear: %v", err)
	}
	if cleared.Spec.Approval != nil {
		t.Fatalf("block clear kept %+v", cleared.Spec.Approval)
	}

	// The mapping names one event and action per transition.
	for _, tc := range []struct {
		name     string
		previous *appv1.SessionApproval
		next     *appv1.SessionApproval
		event    *auditutils.EventInfo
		action   string
	}{
		{"first block", nil, seed.Spec.Approval, auditutils.CreateAgentSessionModificationApproval, "create"},
		{"edited block", seed.Spec.Approval, merged.Spec.Approval, auditutils.UpdateAgentSessionModificationApproval, "update"},
		{"cleared block", seed.Spec.Approval, nil, auditutils.DeleteAgentSessionModificationApproval, "delete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event, action := approvalMutation(tc.previous, tc.next)
			if event != tc.event || action != tc.action {
				t.Fatalf("mutation = %v/%s, want %v/%s", event, action, tc.event, tc.action)
			}
		})
	}

	// The record names the session and carries the requested block, never a
	// reconstructed stored policy. A refusal writes the deny/refused chain.
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name    string
		action  string
		next    *appv1.SessionApproval
		outcome string
		chain   auditutils.Chain
	}{
		{"ok", "create", seed.Spec.Approval, "ok", auditutils.Chain{Decision: "allow", Result: "ok"}},
		{"refused", "delete", nil, "refused", auditutils.Chain{Decision: "deny", Result: "refused"}},
	} {
		t.Run("payload "+tc.name, func(t *testing.T) {
			captured := &capturedModificationAudit{}
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			c.Request = httptest.NewRequest(http.MethodPatch, "/", nil)
			event, _ := approvalMutation(nil, tc.next)
			auditSessionApprovalMutation(c, event, testUser, tc.action, tc.outcome, "", seed, nil, tc.next)
			captureModificationAudit(c, captured)
			if captured.eventName != event.EventName || captured.chain != tc.chain {
				t.Fatalf("audit = %q %+v, want %q %+v", captured.eventName, captured.chain, event.EventName, tc.chain)
			}
			payload := decodeSessionPolicyAudit(t, captured.eventBody)
			if payload.Event != tc.action || payload.Actor != testUser || payload.Outcome != tc.outcome ||
				payload.SessionName != seed.Name || payload.SessionUID != string(seed.UID) ||
				payload.Owner != seed.Spec.Owner.User || payload.Spec != nil ||
				(payload.Approval != nil) != (tc.next != nil) || strings.Contains(captured.eventBody, "defaultApprovedMembers") {
				t.Fatalf("payload = %+v", payload)
			}
		})
	}
}

// TestSessionRebuildAudit covers the AgentSession.Rebuild records for a// successful explicit recreate and for the refusal paths that leave the old
// session in place.
func TestSessionRebuildAudit(t *testing.T) {
	oldApproval := func() *appv1.SessionModificationApproval {
		return modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
	}

	t.Run("success inherits the policy", func(t *testing.T) {
		old := modTestTerminalSession(appv1.SessionPhaseRevoked, oldApproval())
		_, _ = modTestPlatformWithSession(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), old, nil, nil)
		withAuthorize(t, allowAll)
		withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
			return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
		})
		captured := &capturedModificationAudit{}
		router := newManualAuditRouter(captured)

		created := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
			modTestCreateSessionBody(t, "sess-1", nil, false, true))
		if created.Code != http.StatusAccepted {
			t.Fatalf("recreate = %d, want 202: %s", created.Code, created.Body.String())
		}
		stored := modTestStoredSession(t, "sess-1")
		if captured.eventName != auditutils.RebuildAgentSession.EventName {
			t.Fatalf("rebuild event = %q", captured.eventName)
		}
		payload := decodeSessionRebuildAudit(t, captured.eventBody)
		if payload.Event != "rebuild" || payload.Actor != testUser || payload.Outcome != "ok" || payload.Reason != "" ||
			payload.SessionNamespace != modTestNamespace || payload.SessionName != "sess-1" ||
			payload.PreviousUID != modTestSessionUID || payload.PreviousPhase != string(appv1.SessionPhaseRevoked) ||
			payload.SessionUID != string(stored.UID) || payload.Owner != testUser ||
			payload.Spec == nil || len(payload.Spec.DefaultApprovedMembers) != 1 ||
			payload.Spec.DefaultApprovedMembers[0].UID != modTestTargetUID {
			t.Fatalf("rebuild payload = %+v", payload)
		}
		if payload.SessionUID == payload.PreviousUID {
			t.Fatalf("rebuild payload reports the old identity as the new one: %q", payload.SessionUID)
		}
		if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
			t.Fatalf("rebuild chain = %+v", captured.chain)
		}
	})

	t.Run("refusals leave the old session and audit why", func(t *testing.T) {
		cases := []struct {
			name        string
			old         func() *appv1.AgentSession
			target      func() *appsv1.Deployment
			request     func(*testing.T) []byte
			wantCode    int
			wantMsg     string
			wantReason  string
			wantPrevPh  appv1.SessionPhase
			wantHasSpec bool
		}{
			{
				name: "active old session",
				old: func() *appv1.AgentSession {
					return modTestTerminalSession(appv1.SessionPhaseReady, oldApproval())
				},
				target: func() *appsv1.Deployment {
					return modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID)
				},
				request: func(t *testing.T) []byte {
					return modTestCreateSessionBody(t, "sess-1", nil, false, true)
				},
				wantCode:   http.StatusConflict,
				wantMsg:    "only a terminal session",
				wantReason: "only a terminal session",
				wantPrevPh: appv1.SessionPhaseReady,
			},
			{
				name: "non-owner",
				old: func() *appv1.AgentSession {
					session := modTestTerminalSession(appv1.SessionPhaseRevoked, oldApproval())
					session.Spec.Owner.User = "bob"
					return session
				},
				target: func() *appsv1.Deployment {
					return modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID)
				},
				request: func(t *testing.T) []byte {
					return modTestCreateSessionBody(t, "sess-1", nil, false, true)
				},
				wantCode:    http.StatusForbidden,
				wantMsg:     "only the owner of the terminal session may rebuild it",
				wantReason:  "only the owner of the terminal session may rebuild it",
				wantPrevPh:  appv1.SessionPhaseRevoked,
				wantHasSpec: false,
			},
			{
				name: "inherited policy no longer valid",
				old: func() *appv1.AgentSession {
					return modTestTerminalSession(appv1.SessionPhaseRevoked, oldApproval())
				},
				target: func() *appsv1.Deployment {
					deployment := modTestDeploymentIn(modTestNamespace, "web", 2)
					deployment.Labels = nil
					return deployment
				},
				request: func(t *testing.T) []byte {
					return modTestCreateSessionBody(t, "sess-1", nil, false, true)
				},
				wantCode:    http.StatusBadRequest,
				wantMsg:     "not a declared member",
				wantReason:  "not a declared member",
				wantPrevPh:  appv1.SessionPhaseRevoked,
				wantHasSpec: true,
			},
			{
				name: "explicit policy invalid",
				old: func() *appv1.AgentSession {
					return modTestTerminalSession(appv1.SessionPhaseRevoked, oldApproval())
				},
				target: func() *appsv1.Deployment {
					return modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID)
				},
				request: func(t *testing.T) []byte {
					invalid := oldApproval()
					invalid.DefaultAction = appv1.ModificationPolicyDefaultActionReject
					return modTestCreateSessionBody(t, "sess-1", invalid, true, true)
				},
				wantCode:    http.StatusBadRequest,
				wantMsg:     "cannot also list default-approved members",
				wantReason:  "cannot also list default-approved members",
				wantPrevPh:  appv1.SessionPhaseRevoked,
				wantHasSpec: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, _ = modTestPlatformWithSession(t, appv1.EnvironmentDev, tc.target(), tc.old(), nil, nil)
				withAuthorize(t, allowAll)
				withModificationRBAC(t, func(user, verb, resource, namespace string) bool { return true })
				captured := &capturedModificationAudit{}
				router := newManualAuditRouter(captured)

				got := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser, tc.request(t))
				if got.Code != tc.wantCode {
					t.Fatalf("recreate = %d, want %d: %s", got.Code, tc.wantCode, got.Body.String())
				}
				if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, tc.wantMsg) {
					t.Fatalf("refusal message = %q, want %q", msg, tc.wantMsg)
				}
				if stored := modTestStoredSession(t, "sess-1"); stored.UID != modTestSessionUID || stored.Status.Phase != tc.wantPrevPh {
					t.Fatalf("refused rebuild changed the old session: UID %q phase %q", stored.UID, stored.Status.Phase)
				}
				if captured.eventName != auditutils.RebuildAgentSession.EventName {
					t.Fatalf("refused rebuild event = %q", captured.eventName)
				}
				payload := decodeSessionRebuildAudit(t, captured.eventBody)
				if payload.Event != "rebuild" || payload.Actor != testUser || payload.Outcome != "refused" ||
					payload.SessionNamespace != modTestNamespace || payload.SessionName != "sess-1" ||
					payload.PreviousUID != modTestSessionUID || payload.PreviousPhase != string(tc.wantPrevPh) ||
					!strings.Contains(payload.Reason, tc.wantReason) ||
					(payload.Spec != nil) != tc.wantHasSpec {
					t.Fatalf("refused rebuild payload = %+v", payload)
				}
				if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
					t.Fatalf("refused rebuild chain = %+v", captured.chain)
				}
			})
		}
	})

	t.Run("no old session records a policy create not a rebuild", func(t *testing.T) {
		unrelated := modTestSession()
		unrelated.Name = "other-session"
		_, _ = modTestPlatformWithSession(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), unrelated, nil, nil)
		withAuthorize(t, allowAll)
		withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
			return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
		})
		captured := &capturedModificationAudit{}
		router := newManualAuditRouter(captured)

		approval := oldApproval()
		created := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
			modTestCreateSessionBody(t, "sess-new", approval, true, true))
		if created.Code != http.StatusAccepted {
			t.Fatalf("recreate with no old session = %d, want 202: %s", created.Code, created.Body.String())
		}
		if captured.eventName != auditutils.CreateAgentSessionModificationApproval.EventName {
			t.Fatalf("recreate with no old session event = %q", captured.eventName)
		}
		payload := decodeSessionPolicyAudit(t, captured.eventBody)
		if payload.Event != "create" || payload.Actor != testUser || payload.Outcome != "ok" ||
			payload.SessionName != "sess-new" || payload.Owner != testUser ||
			payload.Spec == nil || payload.Spec.DefaultApprovedMembers[0].UID != modTestTargetUID {
			t.Fatalf("recreate with no old session payload = %+v", payload)
		}
		if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
			t.Fatalf("recreate with no old session chain = %+v", captured.chain)
		}
	})
}
