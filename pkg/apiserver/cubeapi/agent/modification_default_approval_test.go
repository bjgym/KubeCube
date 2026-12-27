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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	auditmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/modification"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// modTestDefaultApprovalRouter builds the standard sandbox session, a member
// Deployment the session's group declares and a matching session policy whose
// standing grant pre-approves scaling that Deployment. The optional rbac
// callback replaces the live authorizer (nil allows alice's patch on the
// member Deployment).
func modTestDefaultApprovalRouter(t *testing.T, rbac func(user, verb, resource, namespace string) bool) (*writeRecorder, *appv1.AgentSession, *[]auditmw.Event, *capturedModificationAudit, *gin.Engine) {
	t.Helper()
	approval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
	recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), approval, nil, nil)
	if rbac == nil {
		rbac = func(user, verb, resource, namespace string) bool {
			return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
		}
	}
	withModificationRBAC(t, rbac)
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)
	return recorder, session, events, captured, router
}

func restartBody(key string) string {
	return fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","reason":"roll the pods","idempotencyKey":%q}`, modTestNamespace, key)
}

func deleteBody(key string) string {
	return fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","reason":"cleanup","idempotencyKey":%q}`, modTestNamespace, key)
}

func TestModificationSessionDefaultApprovalExecutesOnceAsOwner(t *testing.T) {
	sessionApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
	platformPolicy := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-allow", Namespace: "kubecube-system", UID: types.UID("policy-uid-platform")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:        appv1.ModificationPolicyScopePlatform,
			AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		},
	}
	recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		sessionApproval, []client.Object{platformPolicy}, nil)
	var rbacCalls []string
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		rbacCalls = append(rbacCalls, fmt.Sprintf("%s:%s:%s:%s", user, verb, resource, namespace))
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)

	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-ok", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("default-approved submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Kind != agentapi.RequestKindModification || receipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("receipt = %+v, want an Applied modification request", receipt)
	}
	if !agentapi.Terminal(agentapi.RequestKindModification, receipt.Phase) || receipt.NextAction != agentapi.ActionDone ||
		len(receipt.WaitingOn) != 0 || receipt.RetryAfterSeconds != nil {
		t.Fatalf("receipt outcome = %+v, want terminal done with no waiting", receipt)
	}
	if receipt.Message == "" || receipt.Links["console"] == "" {
		t.Fatalf("receipt = %+v, want the execution message and console link", receipt)
	}

	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Spec.Target.UID != modTestTargetUID || request.Spec.Target.ResourceVersion != modTestTargetRV {
		t.Fatalf("pinned target = %+v, want UID/RV from the live object", request.Spec.Target)
	}
	if request.Status.Phase != appv1.ModificationRequestPhaseApplied ||
		request.Status.RequiredAuthorityApprovers != 1 || request.Status.DecisionDeadline == nil {
		t.Fatalf("request status = %+v, want Applied with the normal dev environment fields", request.Status)
	}
	approval := request.Status.DefaultApproval
	if approval == nil {
		t.Fatal("Applied request has no default approval record")
	}
	wantPolicyRef := appv1.ObjectRef{Namespace: modTestNamespace, Name: "sess-1", UID: modTestSessionUID}
	if approval.Policy != wantPolicyRef || approval.Tool != appv1.ToolRequestScaleWorkload || approval.Owner != testUser ||
		approval.Digest != request.Spec.RequestDigest || approval.At.IsZero() || approval.Message == "" {
		t.Fatalf("default approval = %+v, want the session policy's grant by alice", approval)
	}
	if !strings.Contains(approval.Message, "default-approved by session policy "+modTestNamespace+"/sess-1") {
		t.Fatalf("default approval message = %q, want the session reference", approval.Message)
	}
	if request.Status.Consent != nil || len(request.Status.Approvals) != 0 || request.Status.Escalation != nil ||
		request.Status.RejectedByPolicy != nil {
		t.Fatalf("default-approved request recorded a human decision: %+v", request.Status)
	}
	if len(request.Status.Policies) != 2 ||
		request.Status.Policies[0] != wantPolicyRef ||
		request.Status.Policies[1].Name != platformPolicy.Name ||
		request.Status.Policies[1].UID != string(platformPolicy.UID) {
		t.Fatalf("recorded policies = %+v, want the session identity first and then the platform guardrail", request.Status.Policies)
	}
	execution := request.Status.Execution
	if execution == nil || execution.AttemptUID == "" || execution.Executor != testUser ||
		execution.Outcome != appv1.ModificationExecutionOutcomeApplied || execution.MemberRequestUID == "" ||
		execution.StartedAt == nil || execution.FinishedAt == nil {
		t.Fatalf("execution = %+v, want one finished attempt executed by alice", execution)
	}
	if !execution.StartedAt.Time.Equal(approval.At.Time) {
		t.Fatalf("execution start %s != default approval time %s", execution.StartedAt.Time, approval.At.Time)
	}
	if !strings.Contains(request.Status.Message, "alice") {
		t.Fatalf("request message = %q, want the execution identity", request.Status.Message)
	}

	// One member write, performed as the session owner without agent groups.
	if len(recorder.calls) != 1 {
		t.Fatalf("member writes = %d, want exactly one: %+v", len(recorder.calls), recorder.calls)
	}
	call := recorder.calls[0]
	if call.method != "patch" || call.namespace != modTestNamespace || call.name != "web" ||
		call.resource != "deployments" || call.patchType != types.JSONPatchType {
		t.Fatalf("member write = %+v", call)
	}
	if len(recorder.impersonations) != 1 || recorder.impersonations[0].UserName != testUser || len(recorder.impersonations[0].Groups) != 0 {
		t.Fatalf("executor impersonation = %+v, want alice with no agent session group", recorder.impersonations)
	}
	var patch []map[string]interface{}
	if err := json.Unmarshal(call.body, &patch); err != nil {
		t.Fatalf("decoding member patch: %v", err)
	}
	foundUID, foundReplicas := false, false
	for _, op := range patch {
		switch op["path"] {
		case "/metadata/uid":
			if op["op"] == "test" && op["value"] == modTestTargetUID {
				foundUID = true
			}
		case "/spec/replicas":
			if op["op"] == "add" && op["value"] == float64(3) {
				foundReplicas = true
			}
		}
	}
	if !foundUID || !foundReplicas {
		t.Fatalf("member patch = %s, want a UID test and replicas=3", call.body)
	}
	// The standing grant and its execution both checked alice's live RBAC.
	if len(rbacCalls) != 2 {
		t.Fatalf("live RBAC checks = %+v, want the pre-check and the executor check", rbacCalls)
	}
	for _, check := range rbacCalls {
		if check != testUser+":patch:deployments:"+modTestNamespace {
			t.Fatalf("live RBAC check = %q, want alice patch deployments in the target namespace", check)
		}
	}

	// The submission still carries its declared-member snapshot.
	if request.Spec.Preview.SnapshotRef == nil {
		t.Fatal("default-approved request has no snapshotRef")
	}
	snapshot := storedModificationSnapshot(t, request)
	if !strings.Contains(snapshot.Before, "replicas: 2") || !strings.Contains(snapshot.After, "replicas: 3") {
		t.Fatalf("snapshot = %+v, want the scaled member", snapshot)
	}

	// The default-approved view carries no remaining approvals and no actions.
	items := listModifications(t, testUser)
	if len(items) != 1 {
		t.Fatalf("owner sees %d requests, want 1", len(items))
	}
	view := items[0]
	if view.Access != "readonly" || view.RemainingApprovals != 0 || view.Decidable || view.WillExecute ||
		view.CanCancel || len(view.Actions) != 0 {
		t.Fatalf("default-approved view = %+v, want read-only with no remaining approvals or actions", view)
	}

	// An Executing default-approved request reports the session policy as the
	// reason the execution claim exists.
	executing := request.DeepCopy()
	executing.Status.Phase = appv1.ModificationRequestPhaseExecuting
	executing.Status.Execution.FinishedAt = nil
	executing.Status.Execution.Outcome = ""
	executingView, visible := modificationViewOf(context.Background(), testUser, executing)
	if !visible || executingView.RemainingApprovals != 0 || executingView.Decidable ||
		executingView.CanCancel || len(executingView.Actions) != 0 {
		t.Fatalf("Executing default-approved view = %+v (visible %v)", executingView, visible)
	}
	if executingView.Why != "the session policy's default approval claimed the one execution attempt as the owner" {
		t.Fatalf("Executing default-approved why = %q", executingView.Why)
	}

	// Detached audit events: creation, then the default approval joined to its
	// one execution.
	if len(*events) != 2 {
		t.Fatalf("default-approved submission emitted %d detached events, want creation and default approval: %+v", len(*events), *events)
	}
	createEvent := (*events)[0]
	if createEvent.EventName != auditutils.CreateModificationRequest.EventName || createEvent.EventType != constants.EventTypeAgentCall ||
		createEvent.RequestID != receipt.RequestID || createEvent.Decision != "create" ||
		createEvent.Result != string(appv1.ModificationRequestPhaseExecuting) ||
		createEvent.SessionUID != string(session.UID) || createEvent.GroupUID != session.Spec.GroupRef.UID ||
		createEvent.Tool != string(appv1.ToolRequestScaleWorkload) || createEvent.ArgsHash == "" {
		t.Fatalf("creation event = %+v", createEvent)
	}
	createRecord := decodeModificationAuditRecord(t, createEvent.RequestParameters)
	if createRecord.Event != "create" || createRecord.Phase != "Executing" || createRecord.Outcome != "accepted" ||
		createRecord.DefaultApproval == nil || createRecord.DefaultApproval.Owner != testUser ||
		createRecord.Execution == nil || createRecord.Execution.Executor != testUser ||
		createRecord.Execution.FinishedAt != "" || createRecord.RemainingApprovals != 0 ||
		createRecord.Consent != nil || len(createRecord.Approvals) != 0 {
		t.Fatalf("creation record = %+v", createRecord)
	}

	defaultEvent := (*events)[1]
	if defaultEvent.EventName != auditutils.DefaultApproveModificationRequest.EventName || defaultEvent.EventType != constants.EventTypeAgentCall ||
		defaultEvent.RequestID != receipt.RequestID || defaultEvent.Decision != "approve" ||
		defaultEvent.Result != string(appv1.ModificationRequestPhaseApplied) ||
		defaultEvent.RequestMethod != http.MethodPost || defaultEvent.ResponseStatus != http.StatusAccepted ||
		defaultEvent.SessionUID != string(session.UID) || defaultEvent.GroupUID != session.Spec.GroupRef.UID ||
		defaultEvent.Tool != string(appv1.ToolRequestScaleWorkload) || defaultEvent.ArgsHash == "" {
		t.Fatalf("default-approval event = %+v", defaultEvent)
	}
	defaultRecord := decodeModificationAuditRecord(t, defaultEvent.RequestParameters)
	if defaultRecord.Event != "default-approve" || defaultRecord.Actor != testUser || defaultRecord.Outcome != "applied" ||
		defaultRecord.Phase != "Applied" || defaultRecord.Owner != testUser || defaultRecord.RemainingApprovals != 0 {
		t.Fatalf("default-approval record = %+v", defaultRecord)
	}
	if defaultRecord.DefaultApproval == nil ||
		defaultRecord.DefaultApproval.Policy != (modification.AuditRef{Namespace: modTestNamespace, Name: "sess-1", UID: modTestSessionUID}) ||
		defaultRecord.DefaultApproval.Tool != string(appv1.ToolRequestScaleWorkload) ||
		defaultRecord.DefaultApproval.Owner != testUser ||
		defaultRecord.DefaultApproval.Digest != request.Spec.RequestDigest ||
		defaultRecord.DefaultApproval.At == "" || defaultRecord.DefaultApproval.Message == "" {
		t.Fatalf("default-approval payload = %+v", defaultRecord.DefaultApproval)
	}
	if defaultRecord.Execution == nil || defaultRecord.Execution.AttemptUID != execution.AttemptUID ||
		defaultRecord.Execution.Executor != testUser ||
		defaultRecord.Execution.Outcome != string(appv1.ModificationExecutionOutcomeApplied) ||
		defaultRecord.Execution.MemberRequestUID != execution.MemberRequestUID ||
		defaultRecord.Execution.StartedAt == "" || defaultRecord.Execution.FinishedAt == "" {
		t.Fatalf("default-approval execution = %+v", defaultRecord.Execution)
	}
	if defaultRecord.Action == nil || defaultRecord.Action.Action != "default-approve" ||
		defaultRecord.Action.Actor != testUser || !defaultRecord.Action.Recorded ||
		defaultRecord.Action.Order != 0 || defaultRecord.Action.RemainingApprovals != 0 ||
		defaultRecord.Action.Digest != request.Spec.RequestDigest || defaultRecord.Action.At == "" {
		t.Fatalf("default-approval action = %+v", defaultRecord.Action)
	}
	if defaultRecord.Consent != nil || len(defaultRecord.Approvals) != 0 || defaultRecord.Escalation != nil ||
		defaultRecord.RejectedByPolicy != nil {
		t.Fatalf("default-approval record carried a human decision: %+v", defaultRecord)
	}
	for _, raw := range []string{createEvent.RequestParameters, defaultEvent.RequestParameters, captured.chain.ParametersJSON()} {
		for _, forbidden := range []string{"capacity for a release", "example/web:1", "spec:", "replicas:"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("default-approval audit payload leaked %q: %s", forbidden, raw)
			}
		}
	}

	// The tool-call chain carries the finished status and its creation record.
	chain := captured.chain
	if chain.RequestID != receipt.RequestID || chain.SessionUID != string(session.UID) ||
		chain.GroupUID != session.Spec.GroupRef.UID || chain.Owner != testUser ||
		chain.Tool != string(appv1.ToolRequestScaleWorkload) ||
		chain.Result != string(appv1.ModificationRequestPhaseApplied) ||
		chain.ResultDigest != request.Spec.RequestDigest ||
		chain.Target == nil || chain.Target.UID != modTestTargetUID || chain.Target.ResourceVersion != modTestTargetRV {
		t.Fatalf("tool-call chain = %+v", chain)
	}
	chainRecord, ok := chain.Details.(modification.AuditRecord)
	if !ok || chainRecord.Event != "create" || chainRecord.Phase != "Applied" || chainRecord.Outcome != "accepted" ||
		chainRecord.DefaultApproval == nil || chainRecord.Execution == nil ||
		chainRecord.Execution.Outcome != string(appv1.ModificationExecutionOutcomeApplied) {
		t.Fatalf("tool-call chain record = %#v", chain.Details)
	}

	// An idempotent retry answers from the same record and never executes or
	// audits the default approval twice.
	replayed := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-ok", 3))
	if replayed.Code != http.StatusAccepted {
		t.Fatalf("replay = %d: %s", replayed.Code, replayed.Body.String())
	}
	replayReceipt := decodeReceipt(t, replayed)
	if replayReceipt.RequestID != receipt.RequestID || replayReceipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("replay receipt = %+v, want the same Applied request", replayReceipt)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 {
		t.Fatalf("idempotent replay executed the default-approved write again: calls=%+v impersonations=%+v", recorder.calls, recorder.impersonations)
	}
	if len(*events) != 2 {
		t.Fatalf("idempotent replay emitted another event: %+v", *events)
	}
	if captured.chain.Result != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("replay chain = %+v", captured.chain)
	}
	replayRecord, ok := captured.chain.Details.(modification.AuditRecord)
	if !ok || replayRecord.Event != "create" || replayRecord.Outcome != "replayed" ||
		replayRecord.Action == nil || replayRecord.Action.Action != "replay" ||
		replayRecord.DefaultApproval == nil || replayRecord.Execution == nil {
		t.Fatalf("replay record = %#v", captured.chain.Details)
	}

	// A different submission under the same key is still a conflict and writes
	// nothing.
	conflict := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-ok", 4))
	if conflict.Code != http.StatusConflict {
		t.Fatalf("same key with other arguments = %d, want 409: %s", conflict.Code, conflict.Body.String())
	}
	if len(recorder.calls) != 1 || len(*events) != 2 {
		t.Fatalf("conflicting replay produced side effects: calls=%d events=%d", len(recorder.calls), len(*events))
	}
}

// A session policy may auto-approve a resource type instead of naming every
// member: a declared Deployment of that kind executes once as the owner with
// the same live membership, UID and RBAC checks, while an unlisted kind keeps
// the normal owner-consent path.
func TestModificationSessionAutoApprovedKindAndUnlistedKind(t *testing.T) {
	sessionApproval := &appv1.SessionModificationApproval{
		AutoApprovedKinds: []string{"Deployment"},
	}
	recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		sessionApproval, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	captureDetachedModificationEvents(t)
	router := newModificationAgentAuditRouter(session, &capturedModificationAudit{})

	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("auto-kind-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("auto-approved kind submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("receipt phase = %q, want Applied", receipt.Phase)
	}
	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Status.DefaultApproval == nil || request.Status.DefaultApproval.Policy != modTestSessionRef() ||
		request.Status.DefaultApproval.Owner != testUser || request.Status.DefaultApproval.Tool != appv1.ToolRequestScaleWorkload {
		t.Fatalf("default approval = %+v, want the session policy applied for the owner and tool", request.Status.DefaultApproval)
	}
	if len(recorder.calls) != 1 {
		t.Fatalf("member writes = %d, want exactly one", len(recorder.calls))
	}

	// A kind that is not in the session's switch still needs the normal path.
	unlisted := &appv1.SessionModificationApproval{AutoApprovedKinds: []string{"StatefulSet"}}
	recorder, session = modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		unlisted, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	captureDetachedModificationEvents(t)
	router = newModificationAgentAuditRouter(session, &capturedModificationAudit{})
	submitted = submitModification(t, router, agentapi.ModificationActionScale, scaleBody("unlisted-kind-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("unlisted-kind submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt = decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("unlisted-kind receipt phase = %q, want PendingUser", receipt.Phase)
	}

	// A rejecting administrator guardrail still wins over the type switch: the
	// request is refused at submission and never executes as the owner.
	deny := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-deny-auto-kind", Namespace: "kubecube-system", UID: types.UID("policy-uid-deny-auto-kind")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:         appv1.ModificationPolicyScopePlatform,
			DefaultAction: appv1.ModificationPolicyDefaultActionReject,
		},
	}
	recorder, session = modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		sessionApproval, []client.Object{deny}, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	captureDetachedModificationEvents(t)
	router = newModificationAgentAuditRouter(session, &capturedModificationAudit{})
	submitted = submitModification(t, router, agentapi.ModificationActionScale, scaleBody("auto-kind-rejected", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("guardrail-rejected auto-kind submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt = decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseRejected) {
		t.Fatalf("guardrail-rejected auto-kind receipt phase = %q, want Rejected", receipt.Phase)
	}
	rejected := getModification(t, session.Namespace, receipt.RequestID)
	if rejected.Status.RejectedByPolicy == nil || rejected.Status.RejectedByPolicy.Name != deny.Name ||
		rejected.Status.DefaultApproval != nil || rejected.Status.Execution != nil {
		t.Fatalf("guardrail-rejected auto-kind request = %+v, want the guardrail rejection without default approval", rejected.Status)
	}
	if len(recorder.calls) != 0 {
		t.Fatalf("guardrail rejection still wrote to the member: %+v", recorder.calls)
	}
}

func TestModificationSessionDefaultApprovalExecutesDeleteAsOwner(t *testing.T) {
	sessionApproval := modTestSessionApproval(appv1.ModificationDefaultApproval{
		Cluster: testCluster, Namespace: modTestNamespace, Kind: "Deployment", Name: "web", UID: modTestTargetUID,
		Tools: []appv1.ToolName{appv1.ToolRequestDeleteWorkload},
	})
	recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), sessionApproval, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "delete" && resource == "deployments" && namespace == modTestNamespace
	})
	events := captureDetachedModificationEvents(t)
	router := newModificationAgentAuditRouter(session, &capturedModificationAudit{})

	submitted := submitModification(t, router, agentapi.ModificationActionDelete, deleteBody("default-delete"))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("default-approved delete = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("delete receipt phase = %s, want Applied", receipt.Phase)
	}
	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Spec.Operation.Tool != appv1.ToolRequestDeleteWorkload || request.Status.Phase != appv1.ModificationRequestPhaseApplied {
		t.Fatalf("delete request = %+v", request)
	}
	approval := request.Status.DefaultApproval
	if approval == nil || approval.Tool != appv1.ToolRequestDeleteWorkload || approval.Owner != testUser ||
		approval.Digest != request.Spec.RequestDigest ||
		approval.Policy != modTestSessionRef() {
		t.Fatalf("delete default approval = %+v, want the session's standing grant", approval)
	}
	if request.Status.Execution == nil || request.Status.Execution.Executor != testUser ||
		request.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("delete execution = %+v", request.Status.Execution)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 {
		t.Fatalf("delete calls = %+v impersonations = %+v, want one write as alice", recorder.calls, recorder.impersonations)
	}
	call := recorder.calls[0]
	if call.method != "delete" || call.namespace != modTestNamespace || call.name != "web" || call.resource != "deployments" {
		t.Fatalf("delete write = %+v", call)
	}
	if call.deleteOptions.Preconditions == nil ||
		call.deleteOptions.Preconditions.UID == nil || string(*call.deleteOptions.Preconditions.UID) != modTestTargetUID ||
		call.deleteOptions.Preconditions.ResourceVersion == nil || *call.deleteOptions.Preconditions.ResourceVersion != modTestTargetRV {
		t.Fatalf("delete preconditions = %+v, want the pinned UID and resourceVersion", call.deleteOptions.Preconditions)
	}
	if call.deleteOptions.PropagationPolicy == nil || *call.deleteOptions.PropagationPolicy != metav1.DeletePropagationBackground {
		t.Fatalf("delete propagation = %+v, want Background", call.deleteOptions.PropagationPolicy)
	}
	if recorder.impersonations[0].UserName != testUser || len(recorder.impersonations[0].Groups) != 0 {
		t.Fatalf("delete impersonation = %+v", recorder.impersonations[0])
	}
	if len(*events) != 2 {
		t.Fatalf("default-approved delete emitted %d events, want creation and default approval", len(*events))
	}
	defaultEvent := (*events)[1]
	if defaultEvent.EventName != auditutils.DefaultApproveModificationRequest.EventName ||
		defaultEvent.Tool != string(appv1.ToolRequestDeleteWorkload) ||
		defaultEvent.Result != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("delete default-approval event = %+v", defaultEvent)
	}
	record := decodeModificationAuditRecord(t, defaultEvent.RequestParameters)
	if record.Outcome != "applied" || record.DefaultApproval == nil ||
		record.DefaultApproval.Tool != string(appv1.ToolRequestDeleteWorkload) ||
		record.Execution == nil || record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeApplied) {
		t.Fatalf("delete default-approval record = %+v", record)
	}
}

func TestModificationDefaultApprovalEmptyStatusRecoveryExecutesOnce(t *testing.T) {
	recorder, session := modTestPlatformWithTarget(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)
	body := scaleBody("default-recover", 3)

	// The first attempt records the request without any policy in place.
	first := submitModification(t, router, agentapi.ModificationActionScale, body)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first submit = %d: %s", first.Code, first.Body.String())
	}
	firstReceipt := decodeReceipt(t, first)
	if firstReceipt.Phase != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("first receipt phase = %s, want PendingUser", firstReceipt.Phase)
	}
	if len(recorder.calls) != 0 {
		t.Fatalf("first submit wrote to the member: %+v", recorder.calls)
	}

	// The owner then configures the standing policy on the session itself, and
	// the status write of the first attempt is lost: the immutable record, its
	// snapshot and its empty status are all that remain.
	setSessionApproval(t, session, modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload)))
	request := getModification(t, session.Namespace, firstReceipt.RequestID)
	request.Status = appv1.ModificationRequestStatus{}
	if err := mustPivotClient(t).Direct().Status().Update(context.Background(), request); err != nil {
		t.Fatalf("clearing the initial status: %v", err)
	}
	*events = nil
	*captured = capturedModificationAudit{}

	// The retry must complete the default-approved request and execute it once,
	// because the first attempt never reached execution.
	second := submitModification(t, router, agentapi.ModificationActionScale, body)
	if second.Code != http.StatusAccepted {
		t.Fatalf("recovery submit = %d: %s", second.Code, second.Body.String())
	}
	recoveredReceipt := decodeReceipt(t, second)
	if recoveredReceipt.RequestID != firstReceipt.RequestID ||
		recoveredReceipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("recovered receipt = %+v, want the same request Applied", recoveredReceipt)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 || recorder.impersonations[0].UserName != testUser {
		t.Fatalf("recovered execution writes = %+v impersonations = %+v, want one write as alice", recorder.calls, recorder.impersonations)
	}
	current := getModification(t, session.Namespace, firstReceipt.RequestID)
	if current.Status.Phase != appv1.ModificationRequestPhaseApplied ||
		current.Status.DefaultApproval == nil || current.Status.Execution == nil ||
		current.Status.Execution.Executor != testUser ||
		current.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("recovered request = %+v, want the default-approved execution Applied as alice", current.Status)
	}
	defaultApproved := false
	for _, event := range *events {
		if event.EventName == auditutils.DefaultApproveModificationRequest.EventName &&
			event.Result == string(appv1.ModificationRequestPhaseApplied) {
			defaultApproved = true
		}
	}
	if !defaultApproved {
		t.Fatalf("recovered execution emitted no default-approval audit event: %+v", *events)
	}

	// A further retry of the now-finished request answers from the record and
	// never executes a second time.
	third := submitModification(t, router, agentapi.ModificationActionScale, body)
	if third.Code != http.StatusAccepted {
		t.Fatalf("third submit = %d: %s", third.Code, third.Body.String())
	}
	if receipt := decodeReceipt(t, third); receipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("third receipt = %+v, want Applied", receipt)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 {
		t.Fatalf("retry of the recovered request executed again: %+v", recorder.calls)
	}
}

// modTestRacingPivotClient wraps the pivot client so a test can interleave a
// competing status write into one recovery attempt.
type modTestRacingPivotClient struct {
	mgrclient.Client
	direct client.Client
}

func (c *modTestRacingPivotClient) Direct() client.Client { return c.direct }

type modTestRacingDirectClient struct {
	client.Client
	beforeStatusUpdate func(ctx context.Context, obj client.Object) error
}

func (c *modTestRacingDirectClient) Status() client.SubResourceWriter {
	return &modTestRacingStatusWriter{SubResourceWriter: c.Client.Status(), before: c.beforeStatusUpdate}
}

type modTestRacingStatusWriter struct {
	client.SubResourceWriter
	before func(ctx context.Context, obj client.Object) error
}

func (w *modTestRacingStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	if w.before != nil {
		if err := w.before(ctx, obj); err != nil {
			return err
		}
	}
	return w.SubResourceWriter.Update(ctx, obj, opts...)
}

func TestModificationDefaultApprovalRecoveryDoesNotExecuteAnotherInitializersClaim(t *testing.T) {
	recorder, session := modTestPlatformWithTarget(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	events := captureDetachedModificationEvents(t)
	router := newModificationAgentAuditRouter(session, &capturedModificationAudit{})
	body := scaleBody("default-race", 3)

	// Put an empty-status record and a matching embedded session policy in
	// place, then clear the first attempt's status so a recovery initializer
	// runs.
	first := submitModification(t, router, agentapi.ModificationActionScale, body)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first submit = %d: %s", first.Code, first.Body.String())
	}
	requestID := decodeReceipt(t, first).RequestID
	setSessionApproval(t, session, modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload)))
	existing := getModification(t, session.Namespace, requestID)
	existing.Status = appv1.ModificationRequestStatus{}
	if err := mustPivotClient(t).Direct().Status().Update(context.Background(), existing); err != nil {
		t.Fatalf("clearing the initial status: %v", err)
	}
	recorder.calls = nil
	recorder.impersonations = nil
	*events = nil

	base, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	injected := false
	racing := &modTestRacingPivotClient{
		Client: base,
		direct: &modTestRacingDirectClient{
			Client: base.Direct(),
			beforeStatusUpdate: func(ctx context.Context, obj client.Object) error {
				attempted, ok := obj.(*appv1.ModificationRequest)
				if injected || !ok {
					return nil
				}
				injected = true
				// Another initializer wins the status write first with its own
				// execution claim; this call's write now conflicts.
				current := &appv1.ModificationRequest{}
				if err := base.Direct().Get(ctx, types.NamespacedName{Namespace: attempted.Namespace, Name: attempted.Name}, current); err != nil {
					return err
				}
				competing := attempted.DeepCopy()
				competing.ResourceVersion = current.ResourceVersion
				competing.Status.Execution.AttemptUID = "attempt-winner-1"
				if err := base.Direct().Status().Update(ctx, competing); err != nil {
					return err
				}
				return apierrors.NewConflict(schema.GroupResource{Group: "app.kubecube.io", Resource: "modificationrequests"},
					attempted.Name, errors.New("another initializer wrote the status first"))
			},
		},
	}

	initialized, err := initializeUninitializedModification(context.Background(), racing, session, existing)
	if err != nil {
		t.Fatalf("initializeUninitializedModification: %v", err)
	}
	if initialized == nil {
		t.Fatal("initializeUninitializedModification returned no request")
	}
	// The winner owns the execution claim it wrote; the initializer that lost
	// the write must adopt the record, not execute the winner's claim.
	if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
		t.Fatalf("the initializer that lost the status write executed another initializer's claim: calls=%+v impersonations=%+v", recorder.calls, recorder.impersonations)
	}
	if len(*events) != 0 {
		t.Fatalf("the initializer that lost the status write emitted a default-approval audit event: %+v", *events)
	}
	if initialized.Status.Phase != appv1.ModificationRequestPhaseExecuting || initialized.Status.Execution == nil ||
		initialized.Status.Execution.AttemptUID != "attempt-winner-1" {
		t.Fatalf("adopted status = %+v, want the winner's Executing claim", initialized.Status)
	}
	stored := getModification(t, session.Namespace, requestID)
	if stored.Status.Phase != appv1.ModificationRequestPhaseExecuting || stored.Status.Execution == nil ||
		stored.Status.Execution.AttemptUID != "attempt-winner-1" {
		t.Fatalf("stored request = %+v, want the winner's Executing claim left untouched", stored.Status)
	}
}

func TestModificationDefaultApprovalRejectGuardrailWins(t *testing.T) {
	deny := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-deny", Namespace: "kubecube-system", UID: types.UID("policy-uid-deny")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:         appv1.ModificationPolicyScopePlatform,
			DefaultAction: appv1.ModificationPolicyDefaultActionReject,
		},
	}
	sessionApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
	recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentProd,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		sessionApproval, []client.Object{deny}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)

	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("deny-default", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submission with a rejecting guardrail = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseRejected) {
		t.Fatalf("receipt phase = %s, want Rejected", receipt.Phase)
	}
	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Status.Phase != appv1.ModificationRequestPhaseRejected ||
		request.Status.RejectedByPolicy == nil || request.Status.RejectedByPolicy.Name != deny.Name {
		t.Fatalf("request = %+v, want a policy rejection by %s", request.Status, deny.Name)
	}
	if request.Status.DefaultApproval != nil || request.Status.Execution != nil ||
		request.Status.Consent != nil || len(request.Status.Approvals) != 0 {
		t.Fatalf("guardrail rejection used the default approval or a human decision: %+v", request.Status)
	}
	if len(request.Status.Policies) != 2 ||
		request.Status.Policies[0] != modTestSessionRef() ||
		request.Status.Policies[1].Name != deny.Name {
		t.Fatalf("rejected request policies = %+v, want the session identity and the guardrail", request.Status.Policies)
	}
	if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
		t.Fatalf("guardrail rejection wrote to the member: calls=%+v impersonations=%+v", recorder.calls, recorder.impersonations)
	}
	if len(*events) != 1 {
		t.Fatalf("guardrail rejection emitted %d events, want only creation: %+v", len(*events), *events)
	}
	event := (*events)[0]
	if event.EventName != auditutils.CreateModificationRequest.EventName || event.Result != string(appv1.ModificationRequestPhaseRejected) {
		t.Fatalf("guardrail rejection event = %+v", event)
	}
	record := decodeModificationAuditRecord(t, event.RequestParameters)
	if record.Event != "create" || record.Outcome != "rejected" ||
		record.RejectedByPolicy == nil || record.RejectedByPolicy.Name != deny.Name ||
		record.DefaultApproval != nil || record.Execution != nil ||
		record.Action == nil || record.Action.Action != "policy-reject" ||
		record.RemainingApprovals != 2 {
		t.Fatalf("guardrail rejection record = %+v", record)
	}
}

func TestModificationDefaultApprovalHonorsGuardrailAllowedTools(t *testing.T) {
	sessionApproval := &appv1.SessionModificationApproval{
		AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Cluster: testCluster, Namespace: modTestNamespace, Kind: "Deployment", Name: "web", UID: modTestTargetUID,
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		}},
	}
	narrow := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-narrow", Namespace: "kubecube-system", UID: types.UID("policy-uid-narrow")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:        appv1.ModificationPolicyScopePlatform,
			AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		},
	}
	recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		sessionApproval, []client.Object{narrow}, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && (verb == "patch" || verb == "delete") && resource == "deployments" && namespace == modTestNamespace
	})
	events := captureDetachedModificationEvents(t)
	captured := &capturedModificationAudit{}
	router := newModificationAgentAuditRouter(session, captured)

	// Scale is granted by the session policy and permitted by the guardrail's
	// allowedTools intersection, so it still executes as the owner.
	allowed := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("intersect-allow", 3))
	if allowed.Code != http.StatusAccepted {
		t.Fatalf("guardrail-permitted default approval = %d: %s", allowed.Code, allowed.Body.String())
	}
	allowedReceipt := decodeReceipt(t, allowed)
	if allowedReceipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("guardrail-permitted default approval phase = %s, want Applied", allowedReceipt.Phase)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 {
		t.Fatalf("guardrail-permitted default approval writes = %+v", recorder.calls)
	}
	if len(*events) != 2 {
		t.Fatalf("guardrail-permitted default approval events = %d, want 2", len(*events))
	}

	// Delete is granted by the session policy, but the guardrail's allowedTools
	// excludes it, so the submission is refused before a record exists.
	denied := submitModification(t, router, agentapi.ModificationActionDelete, deleteBody("intersect-deny"))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("guardrail-denied tool = %d, want 403: %s", denied.Code, denied.Body.String())
	}
	if msg := decodeAPIError(t, denied).Message; !strings.Contains(msg, "not allowed by the applicable modification approval policy") {
		t.Fatalf("guardrail-denied message = %q", msg)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 {
		t.Fatalf("guardrail-denied tool wrote to the member: calls=%+v", recorder.calls)
	}
	if len(*events) != 2 {
		t.Fatalf("guardrail-denied tool emitted an event: %+v", *events)
	}
	if items := listModifications(t, testUser); len(items) != 1 {
		t.Fatalf("guardrail-denied tool stored a request: %+v", items)
	}
	details, ok := captured.chain.Details.(map[string]interface{})
	if !ok || details["stage"] != "allowed-tools" || details["outcome"] != "refused" ||
		details["actor"] != "agent:"+session.Name || !strings.Contains(fmt.Sprint(details["reason"]), "not allowed") {
		t.Fatalf("guardrail-denied chain details = %#v", captured.chain.Details)
	}
	policies, ok := details["policies"].([]appv1.ObjectRef)
	if !ok || len(policies) != 2 || policies[0] != modTestSessionRef() || policies[1].Name != narrow.Name {
		t.Fatalf("guardrail-denied policies = %#v", details["policies"])
	}
}

func TestModificationDefaultApprovalUnmatchedStaysPendingUser(t *testing.T) {
	sessionApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
	apiDeployment := modTestGroupMemberDeployment(modTestNamespace, "api", 1, "target-uid-api")
	recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		sessionApproval, nil, []client.Object{apiDeployment})
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	events := captureDetachedModificationEvents(t)
	router := newModificationAgentAuditRouter(session, &capturedModificationAudit{})

	// A tool the session policy does not pre-approve for this target still
	// follows the normal owner-consent flow.
	restarted := submitModification(t, router, agentapi.ModificationActionRestart, restartBody("unmatched-tool"))
	if restarted.Code != http.StatusAccepted {
		t.Fatalf("unmatched tool submission = %d: %s", restarted.Code, restarted.Body.String())
	}
	restartReceipt := decodeReceipt(t, restarted)
	if restartReceipt.Phase != string(appv1.ModificationRequestPhasePendingUser) || len(restartReceipt.WaitingOn) == 0 {
		t.Fatalf("unmatched tool receipt = %+v, want PendingUser waiting on the owner", restartReceipt)
	}
	restartRequest := getModification(t, session.Namespace, restartReceipt.RequestID)
	if restartRequest.Status.Phase != appv1.ModificationRequestPhasePendingUser ||
		restartRequest.Status.DefaultApproval != nil || restartRequest.Status.Consent != nil ||
		len(restartRequest.Status.Approvals) != 0 || restartRequest.Status.Execution != nil {
		t.Fatalf("unmatched tool request = %+v, want a normal PendingUser request", restartRequest.Status)
	}
	if len(restartRequest.Status.Policies) != 1 || restartRequest.Status.Policies[0] != modTestSessionRef() {
		t.Fatalf("unmatched tool policies = %+v, want the matched session identity", restartRequest.Status.Policies)
	}
	if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
		t.Fatalf("unmatched tool wrote to the member: %+v", recorder.calls)
	}

	// The scale tool on a different member is not granted either.
	other := submitModification(t, router, agentapi.ModificationActionScale, scaleBodyFor("api", "unmatched-member", 3))
	if other.Code != http.StatusAccepted {
		t.Fatalf("unmatched member submission = %d: %s", other.Code, other.Body.String())
	}
	otherReceipt := decodeReceipt(t, other)
	if otherReceipt.Phase != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("unmatched member receipt = %+v, want PendingUser", otherReceipt)
	}
	otherRequest := getModification(t, session.Namespace, otherReceipt.RequestID)
	if otherRequest.Status.Phase != appv1.ModificationRequestPhasePendingUser ||
		otherRequest.Status.DefaultApproval != nil || otherRequest.Status.Execution != nil {
		t.Fatalf("unmatched member request = %+v, want a normal PendingUser request", otherRequest.Status)
	}
	if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
		t.Fatalf("unmatched member wrote to the member: %+v", recorder.calls)
	}

	if len(*events) != 2 {
		t.Fatalf("unmatched submissions emitted %d events, want one creation each: %+v", len(*events), *events)
	}
	for _, event := range *events {
		if event.EventName == auditutils.DefaultApproveModificationRequest.EventName {
			t.Fatalf("unmatched submission emitted a default-approval event: %+v", event)
		}
		if event.EventName != auditutils.CreateModificationRequest.EventName || event.Result != string(appv1.ModificationRequestPhasePendingUser) {
			t.Fatalf("unmatched creation event = %+v", event)
		}
		record := decodeModificationAuditRecord(t, event.RequestParameters)
		if record.DefaultApproval != nil || record.Execution != nil || record.Outcome != "accepted" ||
			record.Action == nil || record.Action.Action != "request" {
			t.Fatalf("unmatched creation record = %+v", record)
		}
	}

	// Both requests stay decidable by the owner with the normal quorum.
	items := listModifications(t, testUser)
	if len(items) != 2 {
		t.Fatalf("owner sees %d requests, want 2", len(items))
	}
	for _, view := range items {
		if !view.Decidable || view.RemainingApprovals != 1 || view.Access != "decide" ||
			!hasModificationAction(&view, "consent") || !hasModificationAction(&view, "reject") {
			t.Fatalf("unmatched request view = %+v, want the normal owner decision", view)
		}
		if view.Request == nil || view.Request.Status.DefaultApproval != nil {
			t.Fatalf("unmatched request view carries a default approval: %+v", view.Request)
		}
	}
}

func TestModificationDefaultApprovalStaleLiveFactsRefused(t *testing.T) {
	t.Run("stale member UID", func(t *testing.T) {
		sessionApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", "old-uid", appv1.ToolRequestScaleWorkload))
		recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, "new-uid"), sessionApproval, nil, nil)
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		events := captureDetachedModificationEvents(t)
		captured := &capturedModificationAudit{}
		router := newModificationAgentAuditRouter(session, captured)

		got := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("stale-uid", 3))
		if got.Code != http.StatusConflict {
			t.Fatalf("default approval with a stale member UID = %d, want 409: %s", got.Code, got.Body.String())
		}
		if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, "replaced (UID mismatch)") {
			t.Fatalf("stale member UID message = %q", msg)
		}
		if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
			t.Fatalf("stale member UID wrote to the member: %+v", recorder.calls)
		}
		if len(*events) != 0 {
			t.Fatalf("stale member UID emitted an event: %+v", *events)
		}
		if items := listModifications(t, testUser); len(items) != 0 {
			t.Fatalf("stale member UID stored a request: %+v", items)
		}
		details, ok := captured.chain.Details.(map[string]interface{})
		if !ok || details["stage"] != "default-approval" || details["outcome"] != "refused" ||
			details["actor"] != "agent:"+session.Name || details["owner"] != testUser ||
			details["tool"] != string(appv1.ToolRequestScaleWorkload) ||
			!strings.Contains(fmt.Sprint(details["reason"]), "UID mismatch") {
			t.Fatalf("stale member UID chain details = %#v", captured.chain.Details)
		}
		if captured.chain.RequestID == "" || captured.chain.Target == nil ||
			captured.chain.Target.UID != "new-uid" || captured.chain.Target.ResourceVersion != modTestTargetRV {
			t.Fatalf("stale member UID chain = %+v", captured.chain)
		}
	})

	for _, tc := range []struct {
		name   string
		labels map[string]string
	}{
		{"member without group label", nil},
		{"member in another group", map[string]string{resourcegroup.Label: "other-group"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := modTestDeploymentIn(modTestNamespace, "web", 2)
			target.Labels = tc.labels
			sessionApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
			recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev, target, sessionApproval, nil, nil)
			withModificationRBAC(t, func(string, string, string, string) bool { return true })
			events := captureDetachedModificationEvents(t)
			captured := &capturedModificationAudit{}
			router := newModificationAgentAuditRouter(session, captured)

			got := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("stale-label", 3))
			if got.Code != http.StatusConflict {
				t.Fatalf("default approval of an undeclared member = %d, want 409: %s", got.Code, got.Body.String())
			}
			if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, "no longer a declared member") {
				t.Fatalf("undeclared member message = %q", msg)
			}
			if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
				t.Fatalf("undeclared member wrote to the member: %+v", recorder.calls)
			}
			if len(*events) != 0 {
				t.Fatalf("undeclared member emitted an event: %+v", *events)
			}
			if items := listModifications(t, testUser); len(items) != 0 {
				t.Fatalf("undeclared member stored a request: %+v", items)
			}
			details, ok := captured.chain.Details.(map[string]interface{})
			if !ok || details["stage"] != "default-approval" || details["outcome"] != "refused" ||
				!strings.Contains(fmt.Sprint(details["reason"]), "declared member") {
				t.Fatalf("undeclared member chain details = %#v", captured.chain.Details)
			}
		})
	}

	t.Run("owner lost live RBAC", func(t *testing.T) {
		sessionApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
		recorder, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), sessionApproval, nil, nil)
		var asked []string
		withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
			asked = append(asked, fmt.Sprintf("%s:%s:%s:%s", user, verb, resource, namespace))
			return false
		})
		events := captureDetachedModificationEvents(t)
		captured := &capturedModificationAudit{}
		router := newModificationAgentAuditRouter(session, captured)

		got := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("lost-rbac", 3))
		if got.Code != http.StatusForbidden {
			t.Fatalf("default approval without owner RBAC = %d, want 403: %s", got.Code, got.Body.String())
		}
		if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, "no longer holds live modification RBAC") {
			t.Fatalf("missing owner RBAC message = %q", msg)
		}
		if len(asked) != 1 || asked[0] != testUser+":patch:deployments:"+modTestNamespace {
			t.Fatalf("owner RBAC checks = %+v, want one check as alice", asked)
		}
		if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
			t.Fatalf("default approval without owner RBAC wrote to the member: %+v", recorder.calls)
		}
		if len(*events) != 0 {
			t.Fatalf("default approval without owner RBAC emitted an event: %+v", *events)
		}
		if items := listModifications(t, testUser); len(items) != 0 {
			t.Fatalf("default approval without owner RBAC stored a request: %+v", items)
		}
		details, ok := captured.chain.Details.(map[string]interface{})
		if !ok || details["stage"] != "default-approval" || details["outcome"] != "refused" ||
			!strings.Contains(fmt.Sprint(details["reason"]), "RBAC") {
			t.Fatalf("missing owner RBAC chain details = %#v", captured.chain.Details)
		}
	})
}

func TestModificationDefaultApprovalExecutionOutcomes(t *testing.T) {
	t.Run("definite member refusal finishes Failed", func(t *testing.T) {
		recorder, session, events, captured, router := modTestDefaultApprovalRouter(t, nil)
		recorder.patchErr = apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "web", errors.New("admission denied"))

		submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-failed", 3))
		if submitted.Code != http.StatusAccepted {
			t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
		}
		receipt := decodeReceipt(t, submitted)
		if receipt.Phase != string(appv1.ModificationRequestPhaseFailed) {
			t.Fatalf("receipt phase = %s, want Failed", receipt.Phase)
		}
		request := getModification(t, session.Namespace, receipt.RequestID)
		if request.Status.Phase != appv1.ModificationRequestPhaseFailed || request.Status.DefaultApproval == nil ||
			request.Status.Execution == nil || request.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeFailed ||
			request.Status.Execution.FinishedAt == nil ||
			!strings.Contains(request.Status.Message, "definitely failed") {
			t.Fatalf("failed request = %+v", request.Status)
		}
		if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 {
			t.Fatalf("failed write calls = %+v impersonations = %+v, want one attempted write", recorder.calls, recorder.impersonations)
		}
		if len(*events) != 2 {
			t.Fatalf("failed execution emitted %d events, want 2", len(*events))
		}
		event := (*events)[1]
		if event.EventName != auditutils.DefaultApproveModificationRequest.EventName || event.Result != string(appv1.ModificationRequestPhaseFailed) {
			t.Fatalf("failed execution event = %+v", event)
		}
		record := decodeModificationAuditRecord(t, event.RequestParameters)
		if record.Outcome != "failed" || record.DefaultApproval == nil || record.Execution == nil ||
			record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeFailed) ||
			record.Action == nil || !record.Action.Recorded || record.Action.RemainingApprovals != 0 {
			t.Fatalf("failed execution record = %+v", record)
		}
		if captured.chain.Result != string(appv1.ModificationRequestPhaseFailed) {
			t.Fatalf("failed chain = %+v", captured.chain)
		}
	})

	t.Run("indeterminate member error finishes Unknown", func(t *testing.T) {
		recorder, session, events, captured, router := modTestDefaultApprovalRouter(t, nil)
		recorder.patchErr = fmt.Errorf("connection reset by peer")

		submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-unknown", 3))
		if submitted.Code != http.StatusAccepted {
			t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
		}
		receipt := decodeReceipt(t, submitted)
		if receipt.Phase != string(appv1.ModificationRequestPhaseUnknown) {
			t.Fatalf("receipt phase = %s, want Unknown", receipt.Phase)
		}
		request := getModification(t, session.Namespace, receipt.RequestID)
		if request.Status.Phase != appv1.ModificationRequestPhaseUnknown || request.Status.DefaultApproval == nil ||
			request.Status.Execution == nil || request.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeUnknown ||
			!strings.Contains(request.Status.Message, "outcome is unknown") {
			t.Fatalf("unknown request = %+v", request.Status)
		}
		if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 {
			t.Fatalf("unknown write calls = %+v impersonations = %+v, want one attempted write", recorder.calls, recorder.impersonations)
		}
		if len(*events) != 2 {
			t.Fatalf("unknown execution emitted %d events, want 2", len(*events))
		}
		event := (*events)[1]
		if event.EventName != auditutils.DefaultApproveModificationRequest.EventName || event.Result != string(appv1.ModificationRequestPhaseUnknown) {
			t.Fatalf("unknown execution event = %+v", event)
		}
		record := decodeModificationAuditRecord(t, event.RequestParameters)
		if record.Outcome != "unknown" || record.DefaultApproval == nil || record.Execution == nil ||
			record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeUnknown) ||
			record.Action == nil || !record.Action.Recorded || record.Action.RemainingApprovals != 0 {
			t.Fatalf("unknown execution record = %+v", record)
		}
		if captured.chain.Result != string(appv1.ModificationRequestPhaseUnknown) {
			t.Fatalf("unknown chain = %+v", captured.chain)
		}
	})

	t.Run("owner loses live RBAC before execution", func(t *testing.T) {
		checks := 0
		recorder, session, events, _, router := modTestDefaultApprovalRouter(t, func(user, verb, resource, namespace string) bool {
			checks++
			if checks > 1 {
				return false
			}
			return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
		})

		submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-rbac-revoked", 3))
		if submitted.Code != http.StatusAccepted {
			t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
		}
		receipt := decodeReceipt(t, submitted)
		if receipt.Phase != string(appv1.ModificationRequestPhaseFailed) {
			t.Fatalf("receipt phase = %s, want Failed", receipt.Phase)
		}
		request := getModification(t, session.Namespace, receipt.RequestID)
		if request.Status.Phase != appv1.ModificationRequestPhaseFailed || request.Status.DefaultApproval == nil ||
			request.Status.Execution == nil || request.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeFailed ||
			!strings.Contains(request.Status.Message, "no longer holds live modification RBAC") {
			t.Fatalf("execution-time RBAC refusal request = %+v", request.Status)
		}
		if checks != 2 {
			t.Fatalf("live RBAC checks = %d, want the pre-check and the executor re-check", checks)
		}
		if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
			t.Fatalf("execution-time RBAC refusal wrote to the member: calls=%+v", recorder.calls)
		}
		if len(*events) != 2 {
			t.Fatalf("execution-time RBAC refusal emitted %d events, want 2", len(*events))
		}
		record := decodeModificationAuditRecord(t, (*events)[1].RequestParameters)
		if record.Outcome != "failed" || record.DefaultApproval == nil || record.Execution == nil ||
			record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeFailed) {
			t.Fatalf("execution-time RBAC refusal record = %+v", record)
		}
	})

	t.Run("target resourceVersion drifts before execution", func(t *testing.T) {
		rbacCalls := 0
		recorder, session, events, _, router := modTestDefaultApprovalRouter(t, func(user, verb, resource, namespace string) bool {
			rbacCalls++
			if rbacCalls == 1 {
				direct := clients.Interface().Kubernetes(testCluster).Direct()
				current := &appsv1.Deployment{}
				if err := direct.Get(context.Background(), types.NamespacedName{Namespace: modTestNamespace, Name: "web"}, current); err != nil {
					t.Errorf("reading the member deployment for drift: %v", err)
					return false
				}
				// Keeping the group label while moving the resourceVersion makes
				// the pinned UID/RV observation stale before the executor re-reads.
				current.Annotations = map[string]string{"drift": "before-execution"}
				if err := direct.Update(context.Background(), current); err != nil {
					t.Errorf("drifting the member deployment: %v", err)
					return false
				}
			}
			return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
		})

		submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("default-drift", 3))
		if submitted.Code != http.StatusAccepted {
			t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
		}
		receipt := decodeReceipt(t, submitted)
		if receipt.Phase != string(appv1.ModificationRequestPhaseFailed) {
			t.Fatalf("drifted execution phase = %s, want Failed", receipt.Phase)
		}
		request := getModification(t, session.Namespace, receipt.RequestID)
		if request.Status.Phase != appv1.ModificationRequestPhaseFailed || request.Status.DefaultApproval == nil ||
			request.Status.Execution == nil || request.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeFailed ||
			!strings.Contains(request.Status.Message, "TARGET_CHANGED") {
			t.Fatalf("drifted request = %+v", request.Status)
		}
		if rbacCalls != 1 {
			t.Fatalf("drifted execution made %d RBAC checks, want only the pre-check", rbacCalls)
		}
		if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
			t.Fatalf("drifted execution wrote to the member: calls=%+v", recorder.calls)
		}
		if len(*events) != 2 {
			t.Fatalf("drifted execution emitted %d events, want 2", len(*events))
		}
		record := decodeModificationAuditRecord(t, (*events)[1].RequestParameters)
		if record.Outcome != "failed" || record.DefaultApproval == nil || record.Execution == nil ||
			record.Execution.Outcome != string(appv1.ModificationExecutionOutcomeFailed) {
			t.Fatalf("drifted execution record = %+v", record)
		}
	})
}

func TestExecuteModificationRequestRechecksDefaultApprovalMembership(t *testing.T) {
	recorder, session := modTestPlatformWithTarget(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})

	// Remove the anchor's group label after the submission would have resolved
	// it; the member workload is still owned by the anchor but no longer in the
	// group. The update also moves the deployment's resourceVersion.
	direct := clients.Interface().Kubernetes(testCluster).Direct()
	anchor := &appv1.AgentEnvironment{}
	if err := direct.Get(context.Background(), types.NamespacedName{Namespace: modTestNamespace, Name: modTestAnchorName}, anchor); err != nil {
		t.Fatalf("reading environment anchor: %v", err)
	}
	anchor.Labels = nil
	if err := direct.Update(context.Background(), anchor); err != nil {
		t.Fatalf("removing the anchor's group label: %v", err)
	}
	deployment := &appsv1.Deployment{}
	if err := direct.Get(context.Background(), types.NamespacedName{Namespace: modTestNamespace, Name: "web"}, deployment); err != nil {
		t.Fatalf("reading member deployment: %v", err)
	}
	deployment.Labels = map[string]string{"touch": "rv"}
	if err := direct.Update(context.Background(), deployment); err != nil {
		t.Fatalf("touching member deployment: %v", err)
	}
	current := &appsv1.Deployment{}
	if err := direct.Get(context.Background(), types.NamespacedName{Namespace: modTestNamespace, Name: "web"}, current); err != nil {
		t.Fatalf("reading the updated member deployment: %v", err)
	}

	started := metav1.Now()
	replicas := int32(3)
	request := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-default-member-check", Namespace: session.Namespace},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
			GroupRef:   session.Spec.GroupRef,
			Target: appv1.ModificationTarget{
				Cluster: testCluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: modTestNamespace, Name: "web",
				UID: modTestTargetUID, ResourceVersion: current.ResourceVersion,
			},
			Operation: appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: modification.ToolVersion, Replicas: &replicas},
		},
		Status: appv1.ModificationRequestStatus{
			Phase: appv1.ModificationRequestPhaseExecuting,
			Owner: testUser,
			DefaultApproval: &appv1.DefaultApprovalRecord{
				Policy:  appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
				Tool:    appv1.ToolRequestScaleWorkload,
				Owner:   testUser,
				At:      started,
				Digest:  "sha256:req",
				Message: "default-approved",
			},
			Execution: &appv1.ModificationExecution{AttemptUID: "attempt-1", Executor: testUser, StartedAt: &started},
		},
	}

	result := executeModificationRequest(request)
	if result.Phase != appv1.ModificationRequestPhaseFailed || result.Outcome != appv1.ModificationExecutionOutcomeFailed ||
		!strings.Contains(result.Message, "no longer a declared member") {
		t.Fatalf("default-approved execution after label drift = %+v, want TARGET_CHANGED failure", result)
	}
	if len(recorder.calls) != 0 || len(recorder.impersonations) != 0 {
		t.Fatalf("default-approved execution wrote after label drift: %+v", recorder.calls)
	}

	// The same request without a default approval is a human-approved flow, and
	// the declaration re-check belongs only to the standing grant.
	control := request.DeepCopy()
	control.Status.DefaultApproval = nil
	controlResult := executeModificationRequest(control)
	if controlResult.Phase != appv1.ModificationRequestPhaseApplied || controlResult.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("non-default execution after label drift = %+v, want Applied", controlResult)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 || recorder.impersonations[0].UserName != testUser {
		t.Fatalf("non-default execution writes = %+v impersonations = %+v", recorder.calls, recorder.impersonations)
	}
}
