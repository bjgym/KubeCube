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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// approvalTestSession is the ordinary session every approval-chain test starts
// from, with its owner, group and tool allowlist already established.
func approvalTestSession() *appv1.AgentSession {
	return modTestSession()
}

// Case 08: a kind-level automatic rule and a concrete-object manual exception
// both apply. The object exception wins for that object and the rest of the
// kind stays automatic.
func TestModificationApprovalKindAndObjectPriorityIntegration(t *testing.T) {
	t.Run("object manual overrides kind auto", func(t *testing.T) {
		session := approvalTestSession()
		session.Spec.Approval = &appv1.SessionApproval{
			KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
			ResourceRules: []appv1.ResourceApprovalRule{{
				UID: "payment-uid", Kind: "Deployment", Namespace: modTestNamespace, Name: "payment",
				Action: appv1.ApprovalActionManual,
			}},
		}
		recorder, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
			session, nil,
			[]client.Object{modTestGroupMemberDeployment(modTestNamespace, "payment", 2, "payment-uid")})
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		router := newModificationAgentRouter(session)

		automatic := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("kind-auto-1", 3))
		if automatic.Code != http.StatusAccepted {
			t.Fatalf("automatic kind submit = %d: %s", automatic.Code, automatic.Body.String())
		}
		automaticReceipt := decodeReceipt(t, automatic)
		if automaticReceipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
			t.Fatalf("automatic kind phase = %s, want Applied", automaticReceipt.Phase)
		}
		automaticRequest := getModification(t, session.Namespace, automaticReceipt.RequestID)
		if automaticRequest.Status.Execution == nil || automaticRequest.Status.Execution.Executor != testUser {
			t.Fatalf("automatic execution = %+v, want the session owner as executor", automaticRequest.Status.Execution)
		}
		if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 ||
			recorder.impersonations[0].UserName != testUser {
			t.Fatalf("automatic write identity = calls %+v impersonations %+v", recorder.calls, recorder.impersonations)
		}

		manual := submitModification(t, router, agentapi.ModificationActionScale, scaleBodyFor("payment", "object-manual-1", 3))
		if manual.Code != http.StatusAccepted {
			t.Fatalf("object manual submit = %d: %s", manual.Code, manual.Body.String())
		}
		manualReceipt := decodeReceipt(t, manual)
		if manualReceipt.Phase != string(appv1.ModificationRequestPhasePendingUser) {
			t.Fatalf("object manual phase = %s, want PendingUser", manualReceipt.Phase)
		}
		if len(recorder.calls) != 1 {
			t.Fatalf("the object manual exception wrote to the member: %+v", recorder.calls)
		}
	})

	t.Run("resource auto overrides kind manual", func(t *testing.T) {
		session := approvalTestSession()
		session.Spec.Approval = &appv1.SessionApproval{
			KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionManual}},
			ResourceRules: []appv1.ResourceApprovalRule{{
				UID: modTestTargetUID, Kind: "Deployment", Namespace: modTestNamespace, Name: "web",
				Action: appv1.ApprovalActionAuto,
			}},
		}
		recorder, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
			session, nil,
			[]client.Object{modTestGroupMemberDeployment(modTestNamespace, "api", 2, "api-uid")})
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		router := newModificationAgentRouter(session)

		automatic := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("resource-auto-1", 3))
		if automatic.Code != http.StatusAccepted {
			t.Fatalf("resource automatic submit = %d: %s", automatic.Code, automatic.Body.String())
		}
		if receipt := decodeReceipt(t, automatic); receipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
			t.Fatalf("resource automatic phase = %s, want Applied", receipt.Phase)
		}
		if len(recorder.calls) != 1 {
			t.Fatalf("resource automatic write = %+v", recorder.calls)
		}

		manual := submitModification(t, router, agentapi.ModificationActionScale, scaleBodyFor("api", "kind-manual-1", 3))
		if manual.Code != http.StatusAccepted {
			t.Fatalf("kind manual submit = %d: %s", manual.Code, manual.Body.String())
		}
		if receipt := decodeReceipt(t, manual); receipt.Phase != string(appv1.ModificationRequestPhasePendingUser) {
			t.Fatalf("kind manual phase = %s, want PendingUser", receipt.Phase)
		}
		if len(recorder.calls) != 1 {
			t.Fatalf("the kind manual fallback wrote to the member: %+v", recorder.calls)
		}
	})
}

// Case 12: losing target RBAC blocks automatic execution. Only the owner
// may decide whether to ask an administrator to perform the exact operation.
func TestModificationApprovalRechecksOwnerRBAC(t *testing.T) {
	session := approvalTestSession()
	session.Spec.Approval = &appv1.SessionApproval{
		KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
	}
	recorder, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, nil, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return false })
	router := newModificationAgentRouter(session)

	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("owner-rbac-lost", 3))
	if submitted.Code != http.StatusAccepted || decodeReceipt(t, submitted).Phase != "PendingUser" {
		t.Fatalf("owner RBAC loss = %d, want private review: %s", submitted.Code, submitted.Body.String())
	}
	owner := listModifications(t, testUser)
	if len(owner) != 1 || !hasModificationAction(&owner[0], "escalate") || owner[0].WillExecute ||
		len(listModifications(t, "bob")) != 0 {
		t.Fatalf("owner-directed review required: %+v", owner)
	}
	if len(recorder.calls) != 0 {
		t.Fatalf("the refused automatic rule wrote to the member: %+v", recorder.calls)
	}
}

// A session whose default is Deny refuses before a request exists; the
// default is not a permissive fallback.
func TestModificationApprovalDefaultDenyRefuses(t *testing.T) {
	session := approvalTestSession()
	session.Spec.Approval = &appv1.SessionApproval{DefaultAction: appv1.ApprovalActionDeny}
	recorder, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, nil, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	router := newModificationAgentRouter(session)

	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-deny", 3))
	if submitted.Code != http.StatusForbidden {
		t.Fatalf("default deny = %d, want 403: %s", submitted.Code, submitted.Body.String())
	}
	if len(recorder.calls) != 0 {
		t.Fatalf("the default deny wrote to the member: %+v", recorder.calls)
	}
}

// Case 09: the shared predicate classifies an apply that changes an image as
// set_image and applies the object exception instead of the kind default, so a
// direct apply entry cannot bypass the manual rule.
func TestSharedSessionApprovalRequiresManualForImageChange(t *testing.T) {
	session := approvalTestSession()
	session.Spec.Approval = &appv1.SessionApproval{
		KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
		ResourceRules: []appv1.ResourceApprovalRule{{
			UID: modTestTargetUID, Kind: "Deployment", Namespace: modTestNamespace, Name: "web",
			Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationSetImage},
			Action:     appv1.ApprovalActionManual,
		}},
	}
	_, session = modTestPlatformWithSession(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, nil, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })

	decision, err := DecideSessionModification(context.Background(), session, ModificationImpact{
		Operation:  appv1.ApprovalOperationSetImage,
		Tool:       appv1.ToolResourceApply,
		Cluster:    testCluster,
		APIVersion: "apps/v1",
		Kind:       "Deployment",
		Namespace:  modTestNamespace,
		Name:       "web",
		UID:        modTestTargetUID,
		Exists:     true,
	})
	if err != nil {
		t.Fatalf("deciding the apply image impact: %v", err)
	}
	if decision.Action != appv1.ApprovalActionManual {
		t.Fatalf("apply image decision = %s (%s), want Manual", decision.Action, decision.Reason)
	}
}

// An environment side effect is a write on a group resource, so the session's
// own approval rules and the group limits answer it through the same predicate
// the direct writers use. A manual kind rule for the environment kind is not
// allowed to execute, and an auto rule is.
func TestEnvironmentWriteUsesTheSharedApproval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action appv1.ApprovalAction
		want   appv1.ApprovalAction
	}{
		{"manual", appv1.ApprovalActionManual, appv1.ApprovalActionManual},
		{"auto", appv1.ApprovalActionAuto, appv1.ApprovalActionAuto},
		{"deny", appv1.ApprovalActionDeny, appv1.ApprovalActionDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := approvalTestSession()
			session.Spec.Approval = &appv1.SessionApproval{
				KindRules: []appv1.KindApprovalRule{{Kind: resourcegroup.AnchorKind, Action: tc.action}},
			}
			_, session = modTestPlatformWithSession(t, appv1.EnvironmentDev,
				modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, nil, nil)
			withModificationRBAC(t, func(string, string, string, string) bool { return true })

			decision, err := DecideSessionModification(context.Background(), session, ModificationImpact{
				Operation:  appv1.ApprovalOperationFileWrite,
				Cluster:    testCluster,
				APIVersion: appv1.GroupVersion.Group + "/" + appv1.GroupVersion.Version,
				Kind:       resourcegroup.AnchorKind,
				Namespace:  modTestNamespace,
				Name:       "env-web",
				UID:        modTestAnchorUID,
				Exists:     true,
			})
			if err != nil {
				t.Fatalf("deciding the environment write: %v", err)
			}
			if decision.Action != tc.want {
				t.Fatalf("environment file_write under a %s kind rule = %s (%s), want %s",
					tc.action, decision.Action, decision.Reason, tc.want)
			}
		})
	}
}

// A tenant-scoped session with no resource group can still submit a controlled
// modification request: the target cluster is explicit, the scope check uses
// the session's scope, and the automatic kind rule executes once as the owner.
func TestTenantScopedModificationApprovalCompletes(t *testing.T) {
	session := approvalTestSession()
	session.Spec.GroupRef = appv1.GroupRef{}
	session.Spec.Scope = &appv1.SessionScope{
		Kind: appv1.SessionScopeKindTenant,
		Ref:  appv1.ScopeRef{Name: modTestTenant, UID: "t1-uid", Cluster: testCluster},
	}
	session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
	session.Spec.Approval = &appv1.SessionApproval{
		KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
	}
	tenant := &tenantv1.Tenant{ObjectMeta: metav1.ObjectMeta{Name: modTestTenant, UID: "t1-uid"}}
	recorder, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, []client.Object{tenant}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	router := newModificationAgentRouter(session)

	body := fmt.Sprintf(`{"cluster":%q,"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","replicas":3,"reason":"tenant scoped change","idempotencyKey":"tenant-scope-1"}`,
		testCluster, modTestNamespace)
	submitted := submitModification(t, router, agentapi.ModificationActionScale, body)
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("tenant scoped submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("tenant scoped phase = %s, want Applied", receipt.Phase)
	}
	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Status.Execution == nil || request.Status.Execution.Executor != testUser ||
		request.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("tenant scoped execution = %+v, want the owner's applied write", request.Status.Execution)
	}
	if request.Spec.GroupRef.Name != "" {
		t.Fatalf("tenant scoped request carries a group: %+v", request.Spec.GroupRef)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 ||
		recorder.impersonations[0].UserName != testUser {
		t.Fatalf("tenant scoped write identity = calls %+v impersonations %+v", recorder.calls, recorder.impersonations)
	}
}

// A tenant Deployment request follows the session's own approval policy like
// any other member write; it has no forced human stage.
func TestTenantDeploymentAutoApprovalExecutes(t *testing.T) {
	for _, method := range []string{"create", "delete"} {
		t.Run(method, func(t *testing.T) {
			recorder, session := setupTenantDeployment(t, appv1.EnvironmentDev)
			modTestSetSessionApproval(t, session, &appv1.SessionApproval{DefaultAction: appv1.ApprovalActionAuto})
			withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
				return user == testUser && verb == method && resource == "deployments" && namespace == "mesh-runtime"
			})
			action, name := agentapi.ModificationActionDelete, "old"
			if method == "create" {
				action, name = agentapi.ModificationActionCreateDeployment, "new"
			}
			submitted := submitModification(t, newModificationAgentRouter(session), action,
				tenantDeploymentBody("auto-"+method, name, method == "create"))
			if submitted.Code != http.StatusAccepted {
				t.Fatalf("auto-approved %s = %d: %s", method, submitted.Code, submitted.Body.String())
			}
			receipt := decodeReceipt(t, submitted)
			if receipt.Phase != string(appv1.ModificationRequestPhaseApplied) || len(recorder.calls) != 1 {
				t.Fatalf("auto-approved %s phase = %s, writes = %d", method, receipt.Phase, len(recorder.calls))
			}
		})
	}
}

// The platform change-approval policy is audited on create, update, delete and
// refusal. The payload names the singleton, the administrator and the counts.
func TestChangeApprovalPolicyAuditRecordsMutationsAndRefusals(t *testing.T) {
	_, _ = modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	captured := &capturedModificationAudit{}
	human := newManualAuditRouter(captured)
	path := "/api/v1/cube/changeapprovalpolicies/" + appv1.ChangeApprovalPolicyName

	created := perform(human, http.MethodPut, path, "carol",
		[]byte(`{"spec":{"requiredApprovers":{"dev":2,"staging":3,"prod":4}}}`))
	if created.Code != http.StatusOK {
		t.Fatalf("create change approval policy = %d: %s", created.Code, created.Body.String())
	}
	if captured.eventName != changeApprovalPolicyCreateEvent.EventName {
		t.Fatalf("create audit event = %q, want %q", captured.eventName, changeApprovalPolicyCreateEvent.EventName)
	}
	createPayload := decodeChangeApprovalPolicyAudit(t, captured.eventBody)
	if createPayload.Event != "create" || createPayload.Actor != "carol" || createPayload.Outcome != "ok" ||
		createPayload.Policy != appv1.ChangeApprovalPolicyName || createPayload.Namespace == "" ||
		createPayload.Spec == nil || createPayload.Spec.RequiredApprovers[appv1.EnvironmentProd] != 4 {
		t.Fatalf("create audit payload = %+v", createPayload)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("create audit chain = %+v", captured.chain)
	}

	updated := perform(human, http.MethodPut, path, "carol",
		[]byte(`{"spec":{"requiredApprovers":{"dev":1,"staging":1,"prod":1}}}`))
	if updated.Code != http.StatusOK {
		t.Fatalf("update change approval policy = %d: %s", updated.Code, updated.Body.String())
	}
	if captured.eventName != changeApprovalPolicyUpdateEvent.EventName {
		t.Fatalf("update audit event = %q, want %q", captured.eventName, changeApprovalPolicyUpdateEvent.EventName)
	}
	updatePayload := decodeChangeApprovalPolicyAudit(t, captured.eventBody)
	if updatePayload.Event != "update" || updatePayload.Actor != "carol" || updatePayload.Outcome != "ok" ||
		updatePayload.Spec == nil || updatePayload.Spec.RequiredApprovers[appv1.EnvironmentDev] != 1 {
		t.Fatalf("update audit payload = %+v", updatePayload)
	}

	refused := perform(human, http.MethodPut, path, "alice",
		[]byte(`{"spec":{"requiredApprovers":{"dev":0,"staging":0,"prod":0}}}`))
	if refused.Code != http.StatusForbidden {
		t.Fatalf("non-admin change approval policy = %d, want 403: %s", refused.Code, refused.Body.String())
	}
	if captured.eventName != changeApprovalPolicyUpdateEvent.EventName {
		t.Fatalf("refused audit event = %q, want %q", captured.eventName, changeApprovalPolicyUpdateEvent.EventName)
	}
	refusedPayload := decodeChangeApprovalPolicyAudit(t, captured.eventBody)
	if refusedPayload.Actor != "alice" || refusedPayload.Outcome != "refused" || refusedPayload.Reason == "" {
		t.Fatalf("refused audit payload = %+v", refusedPayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused audit chain = %+v", captured.chain)
	}

	deleted := perform(human, http.MethodDelete, path, "carol", nil)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete change approval policy = %d: %s", deleted.Code, deleted.Body.String())
	}
	if captured.eventName != changeApprovalPolicyDeleteEvent.EventName {
		t.Fatalf("delete audit event = %q, want %q", captured.eventName, changeApprovalPolicyDeleteEvent.EventName)
	}
	deletePayload := decodeChangeApprovalPolicyAudit(t, captured.eventBody)
	if deletePayload.Event != "delete" || deletePayload.Actor != "carol" || deletePayload.Outcome != "ok" ||
		deletePayload.Policy != appv1.ChangeApprovalPolicyName {
		t.Fatalf("delete audit payload = %+v", deletePayload)
	}
}

func decodeChangeApprovalPolicyAudit(t *testing.T, raw string) changeApprovalPolicyAudit {
	t.Helper()
	var payload changeApprovalPolicyAudit
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatalf("decoding change approval policy audit %q: %v", raw, err)
	}
	return payload
}

func TestProjectLegacyChangeUsesSingleManualDecision(t *testing.T) {
	session := approvalTestSession()
	session.Spec.GroupRef = appv1.GroupRef{}
	session.Spec.Scope = &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{Name: modTestProject, UID: "p-uid", Cluster: testCluster}}
	session.Spec.Approval = &appv1.SessionApproval{DefaultAction: appv1.ApprovalActionChangeRequest}
	project := &tenantv1.Project{ObjectMeta: metav1.ObjectMeta{Name: modTestProject, UID: "p-uid"}}
	recorder, session := modTestPlatformWithSession(t, appv1.EnvironmentDev, modTestDeploymentIn(modTestNamespace, "web", 2), session, []client.Object{project}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	router := newModificationAgentRouter(session)
	submit := func() agentapi.Receipt {
		result := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("legacy-project", 3))
		if result.Code != http.StatusAccepted {
			t.Fatalf("submit: %d %s", result.Code, result.Body.String())
		}
		return decodeReceipt(t, result)
	}
	receipt := submit()
	if receipt.Phase != string(appv1.ModificationRequestPhasePendingUser) || len(recorder.calls) != 0 {
		t.Fatalf("legacy manual review: %+v", receipt)
	}
	result := perform(newManualRouter(), http.MethodPost, modificationPath(receipt.RequestID, "consent"), testUser, []byte(`{"decision":"approve"}`))
	if result.Code != http.StatusOK || len(recorder.calls) != 1 {
		t.Fatalf("consent: %d %s", result.Code, result.Body.String())
	}
	if replay := submit(); replay.RequestID != receipt.RequestID || replay.Phase != string(appv1.ModificationRequestPhaseApplied) || len(recorder.calls) != 1 {
		t.Fatalf("unexpected replay: %+v", replay)
	}
}
