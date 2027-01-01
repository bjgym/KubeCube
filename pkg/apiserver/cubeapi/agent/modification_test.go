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
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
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
			Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindResourceGroup, Ref: appv1.ScopeRef{Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: modTestNamespace}},
			Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityKubernetes},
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
	return modTestTenantAdminFor(name, modTestTenant)
}

func modTestTenantAdminFor(name, tenant string) *userv1.User {
	return modTestUser(name, false, userv1.ScopeBinding{ScopeType: userv1.TenantScope, ScopeName: tenant, Role: constants.TenantAdmin})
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

func modTestApprovalSessionRef() appv1.ObjectRef {
	return appv1.ObjectRef{Namespace: modTestNamespace, Name: "sess-1", UID: modTestSessionUID}
}

func modTestResourceRule(action appv1.ApprovalAction, name, uid string, operations ...appv1.ApprovalOperation) appv1.ResourceApprovalRule {
	return appv1.ResourceApprovalRule{
		Cluster: testCluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: modTestNamespace,
		Name: name, UID: uid, Operations: operations, Action: action,
	}
}

func modTestResourceApproval(action appv1.ApprovalAction, name, uid string, operations ...appv1.ApprovalOperation) *appv1.SessionApproval {
	return &appv1.SessionApproval{ResourceRules: []appv1.ResourceApprovalRule{
		modTestResourceRule(action, name, uid, operations...),
	}}
}

// modTestSetSessionApproval updates the stored session and the in-memory
// object the agent middleware carries, mirroring an owner's edit of a live
// session's spec.approval.
func modTestSetSessionApproval(t *testing.T, session *appv1.AgentSession, approval *appv1.SessionApproval) {
	t.Helper()
	session.Spec.Approval = approval
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	stored := &appv1.AgentSession{}
	if err := cli.Direct().Get(context.Background(), clientKey(session.Namespace, session.Name), stored); err != nil {
		t.Fatalf("reading seeded session: %v", err)
	}
	stored.Spec.Approval = approval
	if err := cli.Direct().Update(context.Background(), stored); err != nil {
		t.Fatalf("updating seeded session approval: %v", err)
	}
}

func modTestPlatform(t *testing.T, environment appv1.Environment, extraPivot, extraMember []client.Object) (*writeRecorder, *appv1.AgentSession) {
	t.Helper()
	return modTestPlatformWithTarget(t, environment, modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), extraPivot, extraMember)
}

// modTestPlatformWithTarget is modTestPlatform with a caller-chosen base
// workload, for tests that need the member object to carry declared group
// labels, replacement UIDs or other live facts.
func modTestPlatformWithTarget(t *testing.T, environment appv1.Environment, target *appsv1.Deployment, extraPivot, extraMember []client.Object) (*writeRecorder, *appv1.AgentSession) {
	t.Helper()
	return modTestPlatformWithSession(t, environment, target, modTestSession(), extraPivot, extraMember)
}

// modTestPlatformWithApproval seeds a ready resource-group session carrying the given
// spec.approval rules. There is no standalone session policy object: the rules
// travel with the session.
func modTestPlatformWithApproval(t *testing.T, environment appv1.Environment, target *appsv1.Deployment, approval *appv1.SessionApproval, extraPivot, extraMember []client.Object) (*writeRecorder, *appv1.AgentSession) {
	t.Helper()
	session := modTestSession()
	session.Spec.Approval = approval
	return modTestPlatformWithSession(t, environment, target, session, extraPivot, extraMember)
}

// modTestPlatformWithSession is modTestPlatformWithTarget with a caller-chosen
// session object, for tests that seed terminal sessions, other owners or
// already-configured sessions.
func modTestPlatformWithSession(t *testing.T, environment appv1.Environment, target *appsv1.Deployment, session *appv1.AgentSession, extraPivot, extraMember []client.Object) (*writeRecorder, *appv1.AgentSession) {
	t.Helper()
	return modTestPlatformWithScope(t, environment, target, session, appv1.Scope{}, extraPivot, extraMember)
}

// modTestPlatformWithScope is modTestPlatformWithSession with a group scope, for
// tests of the kind policy a modification must obey.
func modTestPlatformWithScope(t *testing.T, environment appv1.Environment, target *appsv1.Deployment, session *appv1.AgentSession, scope appv1.Scope, extraPivot, extraMember []client.Object) (*writeRecorder, *appv1.AgentSession) {
	t.Helper()
	group := groupObject()
	group.Spec.Scope = scope
	pivot := []client.Object{
		group,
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
		modTestGroupAnchor(map[string]string{"kubecube.io/resource-group": testGroupUID}),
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
	withModificationRBACDecision(t, func(user, verb, resource, namespace string) (bool, error) {
		return allow(user, verb, resource, namespace), nil
	})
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
		c.Set(agentmw.ContextAgentMode, string(sessionTokenMode(session)))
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
	if view.Why != "the Kubernetes write was accepted; this does not claim rollout completion" {
		t.Fatalf("normal change why = %q", view.Why)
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

func TestModificationProdEscalationNeedsExplicitOwnerConsent(t *testing.T) {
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
	owner := listModifications(t, "alice")
	if len(owner) != 1 || !hasModificationAction(&owner[0], "escalate") ||
		hasModificationAction(&owner[0], "consent") || owner[0].WillExecute {
		t.Fatalf("missing explicit escalation option: %+v", owner)
	}
	for _, viewer := range []string{"bob", "carol", "erin"} {
		if len(listModifications(t, viewer)) != 0 {
			t.Fatalf("private request visible to %s", viewer)
		}
		for _, suffix := range []string{"", "/technical"} {
			got := perform(human, http.MethodGet, strings.TrimSuffix(modificationPath(name, ""), "/")+suffix, viewer, nil)
			if got.Code != http.StatusForbidden {
				t.Fatalf("private request as %s, detail %s: %d", viewer, suffix, got.Code)
			}
		}
	}
	if got := perform(human, http.MethodPost, modificationPath(name, "consent"), "alice", []byte(`{"decision":"approve"}`)); got.Code != http.StatusConflict {
		t.Fatalf("implicit escalation got %d", got.Code)
	}
	if got := getModification(t, session.Namespace, name); got.Status.Consent != nil || got.Status.Escalation != nil {
		t.Fatalf("silent escalation: %+v", got.Status)
	}
	consented := perform(human, http.MethodPost, modificationPath(name, "consent"), "alice", []byte(`{"decision":"approve","escalate":true}`))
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
	if escalated.Status.Escalation == nil || escalated.Status.Escalation.Reason != "OwnerRequested" {
		t.Fatalf("escalation = %+v, want OwnerRequested", escalated.Status.Escalation)
	}
	if len(escalated.Status.Approvals) != 0 {
		t.Fatalf("owner approval was counted without live RBAC: %+v", escalated.Status.Approvals)
	}

	// An unrelated platform administrator still cannot inspect a tenant request.
	if len(listModifications(t, "carol")) != 0 {
		t.Fatal("platform administrator saw another tenant's request")
	}
	if items := listModifications(t, "bob"); len(items) != 1 || !items[0].WillExecute || !hasModificationAction(&items[0], "approve") {
		t.Fatalf("target administrator view = %+v", items)
	}
	if len(recorder.calls) != 0 {
		t.Fatal("platform admin view changed the target")
	}
	carolApprove := perform(human, http.MethodPost, modificationPath(name, "approve"), "carol", nil)
	if carolApprove.Code != http.StatusForbidden {
		t.Fatalf("platform admin approve = %d, want 403: %s", carolApprove.Code, carolApprove.Body.String())
	}

	// One qualified administrator can execute the explicitly forwarded operation.
	daveApprove := perform(human, http.MethodPost, modificationPath(name, "approve"), "dave", nil)
	if daveApprove.Code != http.StatusOK {
		t.Fatalf("dave approve = %d: %s", daveApprove.Code, daveApprove.Body.String())
	}
	finalView := decodeModificationView(t, daveApprove)
	if finalView.Request.Status.Phase != appv1.ModificationRequestPhaseApplied {
		t.Fatalf("phase after administrator approval = %s, want Applied", finalView.Request.Status.Phase)
	}
	if len(recorder.calls) != 1 || len(recorder.impersonations) != 1 || recorder.impersonations[0].UserName != "dave" {
		t.Fatalf("member writes = %+v, impersonations = %+v, want one write as dave", recorder.calls, recorder.impersonations)
	}
	if len(recorder.impersonations[0].Groups) != 0 {
		t.Fatalf("executor impersonation carried groups: %+v", recorder.impersonations[0].Groups)
	}
	final := getModification(t, session.Namespace, name)
	if final.Status.Execution == nil || final.Status.Execution.Executor != "dave" || len(final.Status.Approvals) != 1 {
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

func TestOwnerApprovalRequiresCurrentRBACAndExplicitIntent(t *testing.T) {
	recorder, session := modTestPlatform(t, appv1.EnvironmentProd, nil, nil)
	allowed := false
	var unavailable bool
	previous := reviewModificationAction
	reviewModificationAction = func(_ context.Context, cluster, user string, attrs authorizationv1.ResourceAttributes) (bool, error) {
		if cluster != testCluster || attrs.Verb != "patch" || attrs.Name != "web" ||
			attrs.Namespace != modTestNamespace || attrs.Resource != "deployments" {
			t.Fatalf("unexpected check on %s: %+v", cluster, attrs)
		}
		if unavailable {
			return false, fmt.Errorf("member authorizer is unavailable")
		}
		return allowed, nil
	}
	t.Cleanup(func() { reviewModificationAction = previous })

	got := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("owner-intent", 3))
	if got.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", got.Code, got.Body)
	}
	id := decodeReceipt(t, got).RequestID
	human := newManualRouter()
	decide := func(escalate bool, code int) {
		t.Helper()
		body := fmt.Sprintf(`{"decision":"approve","escalate":%t}`, escalate)
		reply := perform(human, http.MethodPost, modificationPath(id, "consent"), "alice", []byte(body))
		if reply.Code != code {
			t.Fatalf("consent (escalate=%v) = %d: %s", escalate, reply.Code, reply.Body)
		}
		if code != http.StatusOK {
			r := getModification(t, session.Namespace, id)
			if r.Status.Phase != appv1.ModificationRequestPhasePendingUser || r.Status.Consent != nil ||
				r.Status.Escalation != nil || len(recorder.calls) > 0 || len(listModifications(t, "bob")) > 0 {
				t.Fatalf("an unconfirmed action must remain private and pending: %+v", r.Status)
			}
		}
	}
	unavailable = true
	views := listModifications(t, testUser)
	if len(views) != 1 || hasModificationAction(&views[0], "escalate") || hasModificationAction(&views[0], "consent") {
		t.Fatalf("an unavailable authorizer must offer no grant path: %+v", views)
	}
	decide(true, http.StatusServiceUnavailable)
	decide(false, http.StatusServiceUnavailable)
	unavailable = false
	decide(false, http.StatusConflict)
	allowed = true
	decide(true, http.StatusConflict)
	decide(false, http.StatusOK)
	if len(recorder.calls) != 1 || len(listModifications(t, "bob")) > 0 || len(listModifications(t, "carol")) > 0 {
		t.Fatalf("production request must execute once privately as the owner: %+v", recorder.calls)
	}
}

func TestLegacyAutoEscalationCannotExposeOrExecute(t *testing.T) {
	recorder, session := modTestPlatform(t, appv1.EnvironmentProd, nil, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	got := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("legacy-escalation", 3))
	if got.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", got.Code, got.Body)
	}
	id := decodeReceipt(t, got).RequestID
	req := getModification(t, session.Namespace, id)
	req.Status.Phase = appv1.ModificationRequestPhasePendingAuthority
	req.Status.Consent = &appv1.ConsentRecord{User: testUser, Decision: appv1.ConsentDecisionApprove, At: metav1.Now(), Digest: req.Spec.RequestDigest}
	req.Status.Escalation = &appv1.EscalationRecord{Reason: "InsufficientAuthority", At: metav1.Now()}
	cli, err := pivot()
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Direct().Status().Update(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if len(listModifications(t, "bob")) != 0 {
		t.Fatal("a legacy automatic escalation was treated as explicit consent")
	}
	human := newManualRouter()
	if r := perform(human, http.MethodPost, modificationPath(id, "approve"), "bob", nil); r.Code != 403 || len(recorder.calls) != 0 {
		t.Fatalf("legacy request was executable: %d", r.Code)
	}
	if r := perform(human, http.MethodPost, modificationPath(id, "cancel"), testUser, nil); r.Code != 200 {
		t.Fatalf("owner could not withdraw a legacy request: %d", r.Code)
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
	readonly.Spec.Capabilities = nil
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

	// The same grant cannot be exercised from a sandbox.
	isolated := modTestSession()
	on := true
	isolated.Spec.Sandbox.Enabled = &on
	recorder = submitModification(t, newModificationAgentRouter(isolated), agentapi.ModificationActionScale, scaleBody("sandbox-deny", 3))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("sandbox external modification = %d", recorder.Code)
	}

	// A not-Ready session is refused.
	pending := modTestSession()
	pending.Status.Phase = appv1.SessionPhasePending
	recorder = submitModification(t, newModificationAgentRouter(pending), agentapi.ModificationActionScale, scaleBody("pending-1", 2))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("pending session submit = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
}

// The group's kind policy bounds a modification like any other write: a denied
// kind is refused at submission and again if the policy narrows before execution.
func TestModificationSubmissionRefusesKindTheGroupDenies(t *testing.T) {
	recorder, session := modTestPlatformWithScope(t, appv1.EnvironmentDev,
		modTestDeploymentIn(modTestNamespace, "web", 2), modTestSession(),
		appv1.Scope{DeniedKinds: []string{"apps/Deployment"}}, nil, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })

	router := newModificationAgentRouter(session)
	submitted := submitModification(t, router, agentapi.ModificationActionScale, scaleBody("kind-denied", 3))
	if submitted.Code != http.StatusForbidden {
		t.Fatalf("submit = %d, want 403: %s", submitted.Code, submitted.Body.String())
	}
	if !strings.Contains(submitted.Body.String(), "kind policy") {
		t.Errorf("refusal = %s, want the group kind policy named", submitted.Body.String())
	}
	if len(recorder.calls) != 0 {
		t.Errorf("a refused submission wrote to the member: %+v", recorder.calls)
	}
	requests := &appv1.ModificationRequestList{}
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	if err := cli.Direct().List(context.Background(), requests); err != nil {
		t.Fatalf("listing modification requests: %v", err)
	}
	for _, request := range requests.Items {
		// The fixture carries a status-registration placeholder; the submission's
		// own request is the one that would have a session reference.
		if request.Spec.SessionRef.Name != "" {
			t.Errorf("the refused submission created the modification request %s", request.Name)
		}
	}
}

// A session that turned the sandbox off but states its own resource-group scope
// and holds the Kubernetes capability may still submit a typed modification. The
// scope alone does not authorize the object: the target must really be a declared
// member of that group, which is what refuses an outside object.
func TestExplicitGroupSessionWithoutSandboxSubmitsOnlyGroupMembers(t *testing.T) {
	session := modTestSession()
	session.Spec.Sandbox.Enabled = nil
	session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
	session.Spec.Scope = &appv1.SessionScope{
		Kind: appv1.SessionScopeKindResourceGroup,
		Ref:  appv1.ScopeRef{Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: modTestNamespace},
	}
	_, session = modTestPlatformWithSession(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, nil,
		[]client.Object{modTestDeploymentIn(modTestNamespace, "stranger", 1)})
	withModificationRBAC(t, func(string, string, string, string) bool { return true })

	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("explicit-group-ok", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("explicit group submission = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}

	// The same session scope pointed at an object the group does not declare is
	// refused before any rule resolves.
	outside := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale,
		fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"stranger","replicas":2,"reason":"outside the group","idempotencyKey":"explicit-group-outside"}`, modTestNamespace))
	if outside.Code != http.StatusForbidden {
		t.Fatalf("outside-group submission = %d, want 403: %s", outside.Code, outside.Body.String())
	}
}

// The decision window belongs to the session's approval configuration. An
// explicit session decisionTimeout governs the deadline, an administrator
// guardrail window is inherited as written (not clipped to the platform
// default), and the submission's own requestedTimeout no longer moves it.
func TestModificationDeadlineFollowsSessionDecisionTimeout(t *testing.T) {
	platform := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-platform-window", Namespace: "kubecube-system"},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:           appv1.ModificationPolicyScopePlatform,
			DecisionTimeout: &metav1.Duration{Duration: 30 * time.Minute},
		},
	}
	cases := []struct {
		name     string
		approval *appv1.SessionApproval
		policy   []client.Object
		want     time.Duration
	}{
		{"inherits the administrator window", nil, []client.Object{platform}, 30 * time.Minute},
		{"explicit session window", &appv1.SessionApproval{DecisionTimeout: &metav1.Duration{Duration: 20 * time.Minute}}, nil, 20 * time.Minute},
		{"platform default", nil, nil, 15 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := modTestSession()
			session.Spec.Approval = tc.approval
			_, session = modTestPlatformWithSession(t, appv1.EnvironmentDev,
				modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, tc.policy, nil)
			withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
				return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
			})
			started := time.Now()
			body := fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","replicas":3,
				"reason":"capacity for a release","requestedTimeout":"2m","idempotencyKey":"deadline-window"}`,
				modTestNamespace)
			submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, body)
			if submitted.Code != http.StatusAccepted {
				t.Fatalf("submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
			}
			request := getModification(t, session.Namespace, decodeReceipt(t, submitted).RequestID)
			if request.Status.DecisionDeadline == nil {
				t.Fatal("the request carries no decision deadline")
			}
			window := request.Status.DecisionDeadline.Time.Sub(started)
			if window < tc.want-time.Minute || window > tc.want+time.Minute {
				t.Fatalf("decision window = %s, want %s", window, tc.want)
			}
		})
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

// The approval handler can claim the call but only its original goroutine can
// run it. A duplicate consent must never reach the workload executor.
func TestDirectCallUsesExistingConsent(t *testing.T) {
	rec, s := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == "alice" && verb == "create" && resource == "pods"
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/", nil).WithContext(ctx)
	impact := ModificationImpact{Cluster: testCluster, APIVersion: "v1", Kind: "Pod", Name: "web", Namespace: s.Namespace, UID: "pod-uid", Tool: appv1.ToolPodExec, Operation: appv1.ApprovalOperationExec, Exists: true}
	done := make(chan error, 1)
	go func() {
		r, err := waitForCall(c, s, impact, "42", []string{"private-argument"}, &SessionModificationDecision{})
		if err == nil {
			c.String(200, "ok")
			finishCall(c, r)
		}
		done <- err
	}()
	var req *appv1.ModificationRequest
	for req == nil {
		select {
		case err := <-done:
			t.Fatalf("returned before approval: %v", err)
		case <-ctx.Done():
			t.Fatal("missing approval")
		case <-time.After(10 * time.Millisecond):
		}
		for _, v := range listModifications(t, "alice") {
			if v.Request.Status.Phase == appv1.ModificationRequestPhasePendingUser {
				req = v.Request
			}
		}
	}
	raw, _ := json.Marshal(req)
	if strings.Contains(string(raw), "private-argument") {
		t.Fatal("raw argument persisted")
	}
	for _, want := range []int{200, 409} {
		r := perform(newManualRouter(), http.MethodPost, modificationPath(req.Name, "consent"), "alice", []byte(`{"decision":"approve"}`))
		if r.Code != want {
			t.Fatalf("consent: %d %s", r.Code, r.Body)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	final := getModification(t, s.Namespace, req.Name)
	if len(rec.calls) != 0 || final.Status.Phase != appv1.ModificationRequestPhaseApplied {
		t.Fatal("the original handler did not exclusively finish the call")
	}
	finalView, visible := modificationViewOf(context.Background(), "alice", final)
	if !visible || finalView.Why != "the approved call completed" {
		t.Fatalf("direct call view = %+v (visible %v)", finalView, visible)
	}
}
