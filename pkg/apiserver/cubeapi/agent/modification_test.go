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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	clientSetFake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	modTestNamespace = "demo-space1"
	modTestTenant    = "t1"
	modTestProject   = "p1"
	modTestTargetUID = "target-uid-1"
	modTestTargetRV  = "42"
)

// writeCall is one member write the executor attempted.
type writeCall struct {
	method        string
	namespace     string
	name          string
	resource      string
	patchType     types.PatchType
	body          []byte
	deleteOptions metav1.DeleteOptions
}

type writeRecorder struct {
	calls          []writeCall
	impersonations []rest.ImpersonationConfig
	patchErr       error
	deleteErr      error
}

func (r *writeRecorder) dynamic() dynamic.Interface {
	return &recorderDynamic{rec: r}
}

type recorderDynamic struct {
	dynamic.Interface
	rec *writeRecorder
}

func (d *recorderDynamic) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &recorderResource{dyn: d, gvr: gvr}
}

type recorderResource struct {
	dynamic.NamespaceableResourceInterface
	dyn       *recorderDynamic
	gvr       schema.GroupVersionResource
	namespace string
}

func (r *recorderResource) Namespace(namespace string) dynamic.ResourceInterface {
	return &recorderResource{dyn: r.dyn, gvr: r.gvr, namespace: namespace}
}

func (r *recorderResource) Patch(_ context.Context, name string, patchType types.PatchType, data []byte, _ metav1.PatchOptions, _ ...string) (*unstructured.Unstructured, error) {
	r.dyn.rec.calls = append(r.dyn.rec.calls, writeCall{
		method: "patch", namespace: r.namespace, name: name, resource: r.gvr.Resource, patchType: patchType, body: data,
	})
	if r.dyn.rec.patchErr != nil {
		return nil, r.dyn.rec.patchErr
	}
	return nil, nil
}

func (r *recorderResource) Delete(_ context.Context, name string, options metav1.DeleteOptions, _ ...string) error {
	r.dyn.rec.calls = append(r.dyn.rec.calls, writeCall{
		method: "delete", namespace: r.namespace, name: name, resource: r.gvr.Resource, deleteOptions: options,
	})
	return r.dyn.rec.deleteErr
}

func modTestSession() *appv1.AgentSession {
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-1", Namespace: modTestNamespace, UID: types.UID("session-uid-1")},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: testUser},
			GroupRef: appv1.GroupRef{
				Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: modTestNamespace,
			},
			Mode: appv1.SessionModeSandbox,
			Tools: []appv1.ToolName{
				appv1.ToolRequestScaleWorkload, appv1.ToolRequestSetContainerImage,
				appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload,
			},
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expires, TokenJTI: "jti-1"},
	}
}

func modTestUser(name string, platformAdmin bool, bindings ...userv1.ScopeBinding) *userv1.User {
	return &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       userv1.UserSpec{ScopeBindings: bindings},
		Status:     userv1.UserStatus{PlatformAdmin: platformAdmin},
	}
}

func modTestTenantAdmin(name string) *userv1.User {
	return modTestUser(name, false, userv1.ScopeBinding{ScopeType: userv1.TenantScope, ScopeName: modTestTenant, Role: constants.TenantAdmin})
}

func modTestPlatformAdmin(name string) *userv1.User {
	return modTestUser(name, true)
}

func modTestNamespaceObject(name string, tenant, project string, environment appv1.Environment) *corev1.Namespace {
	labels := ownership.SpaceLabels(tenant, project)
	labels[constants.EnvironmentLabel] = string(environment)
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

func modTestDeploymentIn(namespace, name string, replicas int32) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: namespace, UID: types.UID(modTestTargetUID), ResourceVersion: modTestTargetRV,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "example/web:1"}}},
			},
		},
	}
}

func modTestPlatform(t *testing.T, environment appv1.Environment, extraPivot, extraMember []client.Object) (*writeRecorder, *appv1.AgentSession) {
	t.Helper()
	return modTestPlatformWithTarget(t, environment, modTestDeploymentIn(modTestNamespace, "web", 2), extraPivot, extraMember)
}

// modTestPlatformWithTarget is modTestPlatform with a caller-chosen base
// workload, for tests that need the member object to carry declared group
// labels, replacement UIDs or other live facts.
func modTestPlatformWithTarget(t *testing.T, environment appv1.Environment, target *appsv1.Deployment, extraPivot, extraMember []client.Object) (*writeRecorder, *appv1.AgentSession) {
	t.Helper()
	session := modTestSession()
	pivot := []client.Object{
		groupObject(),
		session,
		// The fake controller-runtime client only enables a status subresource
		// for types it has seen in its initial object set. A hidden placeholder
		// registers ModificationRequest's status writer for these tests.
		&appv1.ModificationRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "mr-status-registration", Namespace: "kubecube-system"},
			Status:     appv1.ModificationRequestStatus{Phase: appv1.ModificationRequestPhaseApplied},
		},
		modTestUser("alice", false),
		modTestTenantAdmin("bob"),
		modTestTenantAdmin("dave"),
		modTestPlatformAdmin("carol"),
		modTestUser("erin", false),
	}
	pivot = append(pivot, extraPivot...)
	member := []client.Object{
		modTestNamespaceObject(modTestNamespace, modTestTenant, modTestProject, environment),
		target,
	}
	member = append(member, extraMember...)
	startPlatform(t, pivot, member)
	withMemberMapper(t, memberMapper())

	recorder := &writeRecorder{}
	installModificationWrites(t, recorder)
	return recorder, session
}

func installModificationWrites(t *testing.T, recorder *writeRecorder) {
	t.Helper()
	prevDynamic, prevClientset := newMemberDynamic, newMemberClientset
	newMemberDynamic = func(config *rest.Config) (dynamic.Interface, error) {
		recorder.impersonations = append(recorder.impersonations, config.Impersonate)
		return recorder.dynamic(), nil
	}
	newMemberClientset = func(*rest.Config) (kubernetes.Interface, error) {
		return clientSetFake.NewSimpleClientset(), nil
	}
	t.Cleanup(func() {
		newMemberDynamic, newMemberClientset = prevDynamic, prevClientset
	})
}

func withModificationRBAC(t *testing.T, allow func(user, verb, resource, namespace string) bool) {
	t.Helper()
	previous := authorizeModificationRBAC
	authorizeModificationRBAC = func(_ context.Context, _ string, user, verb, _, _, resource, _, namespace string) (bool, error) {
		return allow(user, verb, resource, namespace), nil
	}
	t.Cleanup(func() { authorizeModificationRBAC = previous })
}

func newModificationAgentRouter(session *appv1.AgentSession) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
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

func submitModification(t *testing.T, router *gin.Engine, action, body string) *httptest.ResponseRecorder {
	t.Helper()
	path, err := agentapi.ModificationRequestAction(action)
	if err != nil {
		t.Fatalf("building action path: %v", err)
	}
	return perform(router, http.MethodPost, path, "", []byte(body))
}

func scaleBody(key string, replicas int) string {
	return fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","replicas":%d,"reason":"capacity for a release","idempotencyKey":%q}`,
		modTestNamespace, replicas, key)
}

func decodeReceipt(t *testing.T, recorder *httptest.ResponseRecorder) agentapi.Receipt {
	t.Helper()
	var receipt agentapi.Receipt
	if err := json.Unmarshal(recorder.Body.Bytes(), &receipt); err != nil {
		t.Fatalf("decoding receipt %q: %v", recorder.Body.String(), err)
	}
	return receipt
}

func decodeModificationView(t *testing.T, recorder *httptest.ResponseRecorder) modificationView {
	t.Helper()
	var view modificationView
	if err := json.Unmarshal(recorder.Body.Bytes(), &view); err != nil {
		t.Fatalf("decoding view %q (status %d): %v", recorder.Body.String(), recorder.Code, err)
	}
	return view
}

func getModification(t *testing.T, namespace, name string) *appv1.ModificationRequest {
	t.Helper()
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	request := &appv1.ModificationRequest{}
	if err := cli.Direct().Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: name}, request); err != nil {
		t.Fatalf("reading modification request %s/%s: %v", namespace, name, err)
	}
	return request
}

func modificationPath(name, action string) string {
	return "/api/v1/cube/modificationrequests/" + modTestNamespace + "/" + name + "/" + action
}

func listModifications(t *testing.T, user string) []modificationView {
	t.Helper()
	recorder := perform(newManualRouter(), http.MethodGet, "/api/v1/cube/modificationrequests", user, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("list as %s = %d: %s", user, recorder.Code, recorder.Body.String())
	}
	var result struct {
		Total int                `json:"total"`
		Items []modificationView `json:"items"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatalf("decoding list: %v", err)
	}
	if result.Total != len(result.Items) {
		t.Fatalf("list total %d != items %d", result.Total, len(result.Items))
	}
	return result.Items
}

func TestModificationSubmissionOwnerConsentExecutesOnce(t *testing.T) {
	recorder, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	var patchUser, patchVerb, patchResource, patchNamespace string
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		patchUser, patchVerb, patchResource, patchNamespace = user, verb, resource, namespace
		return user == "alice" && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})

	agentRouter := newModificationAgentRouter(session)
	submitted := submitModification(t, agentRouter, agentapi.ModificationActionScale, scaleBody("k1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Kind != agentapi.RequestKindModification || receipt.Phase != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("receipt = %+v", receipt)
	}
	if receipt.WaitingOn == nil || len(receipt.WaitingOn) == 0 {
		t.Fatalf("receipt carries no waitingOn: %+v", receipt)
	}

	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Spec.Target.UID != modTestTargetUID || request.Spec.Target.ResourceVersion != modTestTargetRV {
		t.Fatalf("pinned target = %+v, want UID/RV from the live object", request.Spec.Target)
	}
	if request.Spec.RequestDigest == "" || request.Spec.ArgsDigest == "" {
		t.Fatalf("request carries no digests: %+v", request.Spec)
	}
	if len(request.Spec.Preview.Changes) != 1 || request.Spec.Preview.Changes[0].To != "3" {
		t.Fatalf("preview changes = %+v", request.Spec.Preview.Changes)
	}
	if request.Status.Environment != appv1.EnvironmentDev || request.Status.RequiredAuthorityApprovers != 1 {
		t.Fatalf("status = %+v, want dev with one authority approver", request.Status)
	}

	// The owner sees their own pending request as decidable, with server-derived
	// quorum and execution intent.
	items := listModifications(t, "alice")
	if len(items) != 1 {
		t.Fatalf("owner sees %d requests, want 1", len(items))
	}
	if items[0].Access != "decide" || !items[0].Decidable || !items[0].WillExecute || items[0].RemainingApprovals != 1 {
		t.Fatalf("owner view = %+v, want decidable, willExecute, one remaining approval", items[0])
	}
	if len(listModifications(t, "erin")) != 0 {
		t.Fatal("an unrelated user listed a modification request")
	}

	human := newManualRouter()
	consented := perform(human, http.MethodPost, modificationPath(receipt.RequestID, "consent"), "alice", []byte(`{"decision":"approve"}`))
	if consented.Code != http.StatusOK {
		t.Fatalf("owner consent = %d, want 200: %s", consented.Code, consented.Body.String())
	}
	view := decodeModificationView(t, consented)
	if view.Request == nil || view.Request.Status.Phase != appv1.ModificationRequestPhaseApplied {
		t.Fatalf("after consent phase = %+v, want Applied: %s", view.Request, consented.Body.String())
	}
	if patchUser != "alice" || patchVerb != "patch" || patchResource != "deployments" || patchNamespace != modTestNamespace {
		t.Fatalf("owner live RBAC was checked as user=%q verb=%q resource=%q namespace=%q", patchUser, patchVerb, patchResource, patchNamespace)
	}

	if len(recorder.calls) != 1 {
		t.Fatalf("member writes = %d, want exactly one: %+v", len(recorder.calls), recorder.calls)
	}
	call := recorder.calls[0]
	if call.method != "patch" || call.namespace != modTestNamespace || call.name != "web" || call.resource != "deployments" || call.patchType != types.JSONPatchType {
		t.Fatalf("member write = %+v", call)
	}
	if len(recorder.impersonations) != 1 || recorder.impersonations[0].UserName != "alice" || len(recorder.impersonations[0].Groups) != 0 {
		t.Fatalf("executor impersonation = %+v, want alice with no agent session group", recorder.impersonations)
	}
	var patch []map[string]interface{}
	if err := json.Unmarshal(call.body, &patch); err != nil {
		t.Fatalf("decoding member patch: %v", err)
	}
	foundReplicas := false
	for _, op := range patch {
		if op["op"] == "add" && op["path"] == "/spec/replicas" && op["value"] == float64(3) {
			foundReplicas = true
		}
	}
	if !foundReplicas {
		t.Fatalf("member patch = %s, want replicas=3", call.body)
	}

	final := getModification(t, session.Namespace, receipt.RequestID)
	if final.Status.Phase != appv1.ModificationRequestPhaseApplied ||
		final.Status.Execution == nil || final.Status.Execution.Executor != "alice" ||
		final.Status.Execution.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("final request = %+v", final.Status)
	}
	if final.Status.Execution.AttemptUID == "" || final.Status.Execution.FinishedAt == nil || final.Status.Execution.MemberRequestUID == "" {
		t.Fatalf("final execution lacks attempt identity: %+v", final.Status.Execution)
	}
	if len(final.Status.Approvals) != 1 || final.Status.Approvals[0].User != "alice" || final.Status.Approvals[0].Digest != final.Spec.RequestDigest {
		t.Fatalf("approvals = %+v, want owner's counted approval with digest", final.Status.Approvals)
	}
}

func TestModificationProdEscalatesAndPlatformAdminIsReadOnly(t *testing.T) {
	recorder, session := modTestPlatform(t, appv1.EnvironmentProd, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return (user == "bob" || user == "dave" || user == "carol") && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	agentRouter := newModificationAgentRouter(session)
	submitted := submitModification(t, agentRouter, agentapi.ModificationActionScale, scaleBody("prod-1", 4))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	name := receipt.RequestID

	human := newManualRouter()
	consented := perform(human, http.MethodPost, modificationPath(name, "consent"), "alice", []byte(`{"decision":"approve"}`))
	if consented.Code != http.StatusOK {
		t.Fatalf("owner consent = %d: %s", consented.Code, consented.Body.String())
	}
	view := decodeModificationView(t, consented)
	if view.Request.Status.Phase != appv1.ModificationRequestPhasePendingAuthority {
		t.Fatalf("phase after owner consent = %s, want PendingAuthority", view.Request.Status.Phase)
	}
	if view.Access != "readonly" || view.Decidable || hasModificationAction(&view, "approve") || hasModificationAction(&view, "consent") {
		t.Fatalf("owner view after escalation = %+v, want read-only", view)
	}
	if len(recorder.calls) != 0 {
		t.Fatal("owner consent executed without quorum")
	}
	escalated := getModification(t, session.Namespace, name)
	if escalated.Status.Escalation == nil || escalated.Status.Escalation.Reason != "InsufficientAuthority" {
		t.Fatalf("escalation = %+v, want InsufficientAuthority", escalated.Status.Escalation)
	}
	if len(escalated.Status.Approvals) != 0 {
		t.Fatalf("owner approval was counted without live RBAC: %+v", escalated.Status.Approvals)
	}

	// The platform administrator can see a tenant-targeted request but cannot
	// decide it.
	carolItems := listModifications(t, "carol")
	if len(carolItems) != 1 || carolItems[0].Access != "readonly" || carolItems[0].Decidable || len(carolItems[0].Actions) != 0 {
		t.Fatalf("platform admin view = %+v, want read-only", carolItems)
	}
	if len(recorder.calls) != 0 {
		t.Fatal("platform admin view changed the target")
	}
	carolApprove := perform(human, http.MethodPost, modificationPath(name, "approve"), "carol", nil)
	if carolApprove.Code != http.StatusForbidden {
		t.Fatalf("platform admin approve = %d, want 403: %s", carolApprove.Code, carolApprove.Body.String())
	}

	// One authority approval is recorded but does not execute.
	bobApprove := perform(human, http.MethodPost, modificationPath(name, "approve"), "bob", nil)
	if bobApprove.Code != http.StatusOK {
		t.Fatalf("bob approve = %d: %s", bobApprove.Code, bobApprove.Body.String())
	}
	afterBob := decodeModificationView(t, bobApprove)
	if afterBob.Request.Status.Phase != appv1.ModificationRequestPhasePendingAuthority || len(recorder.calls) != 0 {
		t.Fatalf("after first authority approval: phase=%s calls=%d", afterBob.Request.Status.Phase, len(recorder.calls))
	}
	if afterBob.Decidable || afterBob.Access != "readonly" {
		t.Fatalf("bob's view after approving = %+v, want read-only", afterBob)
	}

	// The second distinct authority approval reaches quorum and executes as that
	// approver.
	daveApprove := perform(human, http.MethodPost, modificationPath(name, "approve"), "dave", nil)
	if daveApprove.Code != http.StatusOK {
		t.Fatalf("dave approve = %d: %s", daveApprove.Code, daveApprove.Body.String())
	}
	finalView := decodeModificationView(t, daveApprove)
	if finalView.Request.Status.Phase != appv1.ModificationRequestPhaseApplied {
		t.Fatalf("phase after second approval = %s, want Applied", finalView.Request.Status.Phase)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 || recorder.impersonations[0].UserName != "dave" {
		t.Fatalf("member writes = %+v, impersonations = %+v, want one write as dave", recorder.calls, recorder.impersonations)
	}
	if len(recorder.impersonations[0].Groups) != 0 {
		t.Fatalf("executor impersonation carried groups: %+v", recorder.impersonations[0].Groups)
	}
	final := getModification(t, session.Namespace, name)
	if final.Status.Execution == nil || final.Status.Execution.Executor != "dave" || len(final.Status.Approvals) != 2 {
		t.Fatalf("final execution/approvals = %+v / %+v", final.Status.Execution, final.Status.Approvals)
	}

	retry := perform(human, http.MethodPost, modificationPath(name, "approve"), "bob", nil)
	if retry.Code != http.StatusConflict {
		t.Fatalf("late approval retry = %d, want 409: %s", retry.Code, retry.Body.String())
	}
	if len(recorder.calls) != 1 {
		t.Fatalf("late approval retry produced another member write: %+v", recorder.calls)
	}
}

func TestModificationIdempotencyAndConflict(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool { return user == "alice" && verb == "patch" })
	router := newModificationAgentRouter(session)
	body := scaleBody("same-key", 3)

	first := submitModification(t, router, agentapi.ModificationActionScale, body)
	second := submitModification(t, router, agentapi.ModificationActionScale, body)
	if first.Code != http.StatusAccepted || second.Code != http.StatusAccepted {
		t.Fatalf("same submission statuses = %d, %d; want both 202", first.Code, second.Code)
	}
	one, two := decodeReceipt(t, first), decodeReceipt(t, second)
	if one.RequestID != two.RequestID {
		t.Fatalf("idempotent retry names = %q, %q; want the same record", one.RequestID, two.RequestID)
	}
	if items := listModifications(t, "alice"); len(items) != 1 {
		t.Fatalf("after idempotent retry the owner sees %d requests, want 1", len(items))
	}

	conflict := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("same-key", 5))
	if conflict.Code != http.StatusConflict {
		t.Fatalf("same key, different arguments = %d, want 409: %s", conflict.Code, conflict.Body.String())
	}

	// A request file gives other keys other records.
	other := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("other-key", 3))
	if other.Code != http.StatusAccepted {
		t.Fatalf("other key status = %d", other.Code)
	}
	if decodeReceipt(t, other).RequestID == one.RequestID {
		t.Fatal("a different key reused the same request name")
	}
}

func TestModificationPolicyRejectsAndCanRestrictTools(t *testing.T) {
	policy := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-reject", Namespace: "kubecube-system", UID: types.UID("policy-uid-1")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:         appv1.ModificationPolicyScopePlatform,
			DefaultAction: appv1.ModificationPolicyDefaultActionReject,
		},
	}
	recorder, session := modTestPlatform(t, appv1.EnvironmentDev, []client.Object{policy}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	router := newModificationAgentRouter(session)

	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("policy-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("policy rejection should record the request with 202, got %d: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseRejected) {
		t.Fatalf("receipt phase = %s, want Rejected", receipt.Phase)
	}
	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Status.RejectedByPolicy == nil || request.Status.RejectedByPolicy.Name != policy.Name {
		t.Fatalf("rejectedByPolicy = %+v, want %s", request.Status.RejectedByPolicy, policy.Name)
	}
	if request.Status.Consent != nil || len(request.Status.Approvals) != 0 {
		t.Fatalf("policy rejection recorded a human decision: %+v", request.Status)
	}

	human := newManualRouter()
	consent := perform(human, http.MethodPost, modificationPath(receipt.RequestID, "consent"), "alice", []byte(`{"decision":"approve"}`))
	if consent.Code != http.StatusConflict {
		t.Fatalf("consent after policy rejection = %d, want 409: %s", consent.Code, consent.Body.String())
	}
	if len(recorder.calls) != 0 {
		t.Fatal("a policy-rejected request reached the member write")
	}

	// A policy that omits a tool refuses the submission outright.
	restrictive := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-restrict", Namespace: "kubecube-system", UID: types.UID("policy-uid-2")},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:        appv1.ModificationPolicyScopePlatform,
			AllowedTools: []appv1.ToolName{appv1.ToolRequestRestartWorkload},
		},
	}
	_, session2 := modTestPlatform(t, appv1.EnvironmentDev, []client.Object{restrictive}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	router2 := newModificationAgentRouter(session2)
	refused := submitModification(t, router2, agentapi.ModificationActionScale, scaleBody("restricted-1", 3))
	if refused.Code != http.StatusForbidden {
		t.Fatalf("tool outside allowedTools = %d, want 403: %s", refused.Code, refused.Body.String())
	}
}

func TestModificationSubmissionGuards(t *testing.T) {
	otherNamespace := "other-space"
	otherDeployment := modTestDeploymentIn(otherNamespace, "api", 1)
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, []client.Object{
		modTestNamespaceObject(otherNamespace, "t2", "p-other", appv1.EnvironmentDev),
		otherDeployment,
	})
	withModificationRBAC(t, func(string, string, string, string) bool { return true })

	// Cross-tenant target is refused, not escalated.
	body := fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"api","replicas":2,"reason":"cross tenant","idempotencyKey":"cross-1"}`, otherNamespace)
	router := newModificationAgentRouter(session)
	recorder := submitModification(t, router, agentapi.ModificationActionScale, body)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant submission = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}

	// Unknown JSON fields are refused.
	badBody := `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"web","replicas":2,"reason":"x","idempotencyKey":"k","manifest":"apiVersion: v1"}`
	recorder = submitModification(t, router, agentapi.ModificationActionScale, badBody)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("submission with a manifest field = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}

	// A readonly session cannot submit even if a tool name was granted.
	readonly := modTestSession()
	readonly.Spec.Mode = appv1.SessionModeReadOnly
	recorder = submitModification(t, newModificationAgentRouter(readonly), agentapi.ModificationActionScale, scaleBody("readonly-1", 2))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("readonly session submit = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}

	// A session without the request tool is refused.
	withoutTool := modTestSession()
	withoutTool.Spec.Tools = []appv1.ToolName{appv1.ToolGetResource}
	recorder = submitModification(t, newModificationAgentRouter(withoutTool), agentapi.ModificationActionScale, scaleBody("notool-1", 2))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("session without the request tool = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}

	// A not-Ready or non-sandbox session is refused.
	pending := modTestSession()
	pending.Status.Phase = appv1.SessionPhasePending
	recorder = submitModification(t, newModificationAgentRouter(pending), agentapi.ModificationActionScale, scaleBody("pending-1", 2))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("pending session submit = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
}

func TestModificationPolicyCRUD(t *testing.T) {
	_, _ = modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	human := newManualRouter()
	policyPath := "/api/v1/cube/modificationapprovalpolicies"
	sessionRefJSON := `{"namespace":"demo-space1","name":"sess-1","uid":"session-uid-1"}`

	createBody := []byte(`{"spec":{"scope":"session","owner":"alice","sessionRef":` + sessionRefJSON + `,"defaultAction":"Reject","decisionTimeout":"10m","allowedTools":["request_scale_workload"]}}`)
	created := perform(human, http.MethodPost, policyPath, "alice", createBody)
	if created.Code != http.StatusOK {
		t.Fatalf("alice create session policy = %d: %s", created.Code, created.Body.String())
	}
	var sessionPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(created.Body.Bytes(), &sessionPolicy); err != nil {
		t.Fatalf("decoding created policy: %v", err)
	}
	wantName := modification.PolicyName(appv1.ModificationPolicyScopeSession, "session-uid-1")
	if sessionPolicy.Name != wantName || sessionPolicy.Namespace != "kubecube-system" ||
		sessionPolicy.Spec.Scope != appv1.ModificationPolicyScopeSession || sessionPolicy.Spec.Owner != "alice" {
		t.Fatalf("created policy = %+v, want session policy %s owned by alice", sessionPolicy, wantName)
	}
	if sessionPolicy.Spec.SessionRef == nil || sessionPolicy.Spec.SessionRef.Namespace != "demo-space1" ||
		sessionPolicy.Spec.SessionRef.Name != "sess-1" || sessionPolicy.Spec.SessionRef.UID != "session-uid-1" {
		t.Fatalf("created policy sessionRef = %+v", sessionPolicy.Spec.SessionRef)
	}

	// An ordinary user cannot create a policy for a scope they do not manage.
	forbidden := perform(human, http.MethodPost, policyPath, "alice", []byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Reject"}}`))
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("alice creating a tenant policy = %d, want 403: %s", forbidden.Code, forbidden.Body.String())
	}
	// A user who is not the session owner cannot create its policy even when
	// naming the real session and owner.
	notOwner := perform(human, http.MethodPost, policyPath, "bob", createBody)
	if notOwner.Code != http.StatusForbidden {
		t.Fatalf("bob creating alice's session policy = %d, want 403: %s", notOwner.Code, notOwner.Body.String())
	}

	// The session owner lists her policy and nothing she does not manage.
	listed := perform(human, http.MethodGet, policyPath, "alice", nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("alice list policies = %d: %s", listed.Code, listed.Body.String())
	}
	var sessionList struct {
		Total int                                `json:"total"`
		Items []appv1.ModificationApprovalPolicy `json:"items"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &sessionList); err != nil {
		t.Fatalf("decoding session policy list: %v", err)
	}
	if sessionList.Total != 1 || sessionList.Items[0].Name != wantName {
		t.Fatalf("alice's policy list = %+v, want only her session policy", sessionList)
	}

	// A tenant administrator manages their tenant's policy, and cannot see the
	// session owner's policy.
	tenantCreated := perform(human, http.MethodPost, policyPath, "bob", []byte(`{"spec":{"scope":"tenant","tenant":"t1","mapper":"x"}}`))
	if tenantCreated.Code != http.StatusBadRequest {
		t.Fatalf("unknown policy field = %d, want 400: %s", tenantCreated.Code, tenantCreated.Body.String())
	}
	tenantCreated = perform(human, http.MethodPost, policyPath, "bob", []byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual"}}`))
	if tenantCreated.Code != http.StatusOK {
		t.Fatalf("bob create tenant policy = %d: %s", tenantCreated.Code, tenantCreated.Body.String())
	}
	listed = perform(human, http.MethodGet, policyPath, "bob", nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("bob list policies = %d: %s", listed.Code, listed.Body.String())
	}
	var list struct {
		Total int                                `json:"total"`
		Items []appv1.ModificationApprovalPolicy `json:"items"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &list); err != nil {
		t.Fatalf("decoding policy list: %v", err)
	}
	if list.Total != 1 || list.Items[0].Spec.Tenant != "t1" {
		t.Fatalf("bob's policy list = %+v, want only the tenant policy", list)
	}

	// Changing a policy's scope is refused.
	changed := perform(human, http.MethodPut, policyPath+"/"+sessionPolicy.Name, "alice", []byte(`{"spec":{"scope":"tenant","tenant":"t1"}}`))
	if changed.Code != http.StatusBadRequest {
		t.Fatalf("changed policy scope = %d, want 400: %s", changed.Code, changed.Body.String())
	}
	// A session policy's session reference is immutable even when the scope
	// stays session.
	changedRef := perform(human, http.MethodPut, policyPath+"/"+sessionPolicy.Name, "alice",
		[]byte(`{"spec":{"scope":"session","owner":"alice","sessionRef":{"namespace":"demo-space1","name":"sess-1","uid":"other-session-uid"},"defaultAction":"Reject"}}`))
	if changedRef.Code != http.StatusBadRequest {
		t.Fatalf("changed sessionRef = %d, want 400: %s", changedRef.Code, changedRef.Body.String())
	}
	// A valid update changes the restrictions in place.
	updated := perform(human, http.MethodPut, policyPath+"/"+sessionPolicy.Name, "alice",
		[]byte(`{"spec":{"scope":"session","owner":"alice","sessionRef":`+sessionRefJSON+`,"defaultAction":"Manual","decisionTimeout":"5m","allowedTools":["request_scale_workload","request_delete_workload"]}}`))
	if updated.Code != http.StatusOK {
		t.Fatalf("alice update session policy = %d: %s", updated.Code, updated.Body.String())
	}
	var updatedPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(updated.Body.Bytes(), &updatedPolicy); err != nil {
		t.Fatalf("decoding updated policy: %v", err)
	}
	if updatedPolicy.Spec.DefaultAction != appv1.ModificationPolicyDefaultActionManual ||
		updatedPolicy.Spec.DecisionTimeout == nil || updatedPolicy.Spec.DecisionTimeout.Duration != 5*time.Minute ||
		len(updatedPolicy.Spec.AllowedTools) != 2 {
		t.Fatalf("updated policy = %+v, want Manual with 5m and two allowed tools", updatedPolicy.Spec)
	}
	// An unrelated user cannot update or delete the policy.
	if got := perform(human, http.MethodPut, policyPath+"/"+sessionPolicy.Name, "bob",
		[]byte(`{"spec":{"scope":"session","owner":"alice","sessionRef":`+sessionRefJSON+`,"defaultAction":"Reject"}}`)); got.Code != http.StatusForbidden {
		t.Fatalf("bob updating alice's policy = %d, want 403: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+sessionPolicy.Name, "bob", nil); got.Code != http.StatusForbidden {
		t.Fatalf("bob deleting alice's policy = %d, want 403: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+sessionPolicy.Name, "alice", nil); got.Code != http.StatusOK {
		t.Fatalf("alice deleting her policy = %d: %s", got.Code, got.Body.String())
	}
}

func TestClassifyModificationExecution(t *testing.T) {
	base := modificationExecutionResult{AttemptUID: "a1"}
	applied := classifyModificationExecution(base, "alice", nil)
	if applied.Phase != appv1.ModificationRequestPhaseApplied || applied.Outcome != appv1.ModificationExecutionOutcomeApplied {
		t.Fatalf("nil error = %+v", applied)
	}
	refused := classifyModificationExecution(base, "alice", fmt.Errorf("forbidden"))
	if refused.Outcome != appv1.ModificationExecutionOutcomeUnknown {
		t.Fatalf("plain error should be unknown, got %+v", refused)
	}
}
