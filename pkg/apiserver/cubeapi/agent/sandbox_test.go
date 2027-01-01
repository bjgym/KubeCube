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
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	testSandboxNamespace = "kubecube-agent-sess-1"
	testSandboxUID       = "sandbox-uid-1"
	testSessionUID       = "session-uid-1"
)

// memberScheme knows the types a member cluster serves the sandbox path.
func memberScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the core types: %v", err)
	}
	if err := batchv1.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the batch types: %v", err)
	}
	return scheme
}

// sandboxNamespaceObject is the namespace the sandbox path validates before any
// write.
func sandboxNamespaceObject() *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: testSandboxNamespace,
		UID:  types.UID(testSandboxUID),
		Labels: map[string]string{
			resourcegroup.SandboxLabel: testSessionUID,
		},
	}}
}

// sandboxSession is a Ready session in sandbox mode with the writes granted.
func sandboxSession(tools ...appv1.ToolName) *appv1.AgentSession {
	if len(tools) == 0 {
		tools = []appv1.ToolName{
			appv1.ToolValidateChange, appv1.ToolSandboxApply, appv1.ToolSandboxRollback,
			appv1.ToolRunSmokeTest, appv1.ToolDestroySandbox, appv1.ToolProposeChange,
		}
	}
	expiresAt := metav1.NewTime(metav1.Now().Add(3600 * 1e9))
	enabled := true
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sess-1",
			Namespace: testNamespace,
			UID:       types.UID(testSessionUID),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: testUser},
			GroupRef: appv1.GroupRef{
				Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace,
			},
			Tools: tools,
			Sandbox: appv1.SandboxSpec{
				Enabled:  &enabled,
				QuotaCap: corev1.ResourceList{corev1.ResourceRequestsCPU: resource.MustParse("1")},
			},
		},
		Status: appv1.AgentSessionStatus{
			Phase:               appv1.SessionPhaseReady,
			ExpiresAt:           &expiresAt,
			SandboxNamespace:    testSandboxNamespace,
			SandboxNamespaceUID: testSandboxUID,
		},
	}
}

// withSandboxClients replaces the member and platform clients for one test.
func withSandboxClients(t *testing.T, member, platform client.Client) {
	t.Helper()
	previousClient, previousPlatform := sandboxClientOf, sandboxPlatformClientOf
	sandboxClientOf = func(string, string, string) (client.Client, error) { return member, nil }
	sandboxPlatformClientOf = func(string) (client.Client, error) { return platform, nil }
	t.Cleanup(func() {
		sandboxClientOf = previousClient
		sandboxPlatformClientOf = previousPlatform
	})
}

// fakeSandboxWriter records what it was asked to apply, and can fail on one
// object.
type fakeSandboxWriter struct {
	failOnKind string
	applied    []string
}

func (w *fakeSandboxWriter) DryRun(_ context.Context, _ []unstructured.Unstructured) error {
	return nil
}

func (w *fakeSandboxWriter) Apply(_ context.Context, objects []unstructured.Unstructured) error {
	return nil
}

// newSandboxRouter builds the agent surface behind a stand-in for the session
// middleware, which the real one needs a signed token and a cluster for.
func newSandboxRouter(session *appv1.AgentSession) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()

	authenticate := func(c *gin.Context) {
		c.Set(agentmw.ContextAgentSession, *session)
		c.Set(agentmw.ContextAgentSessionUID, string(session.UID))
		c.Set(agentmw.ContextAgentGroupUID, session.Spec.GroupRef.UID)
		c.Set(agentmw.ContextAgentSessionNS, session.Namespace)
		c.Set(agentmw.ContextAgentSessionName, session.Name)
		c.Set(agentmw.ContextAgentOwner, session.Spec.Owner.User)
		c.Set(agentmw.ContextAgentSessionCluster, session.Spec.GroupRef.Cluster)
		mode := appv1.SessionModeReadOnly
		if session.WantsSandbox() {
			mode = appv1.SessionModeSandbox
		}
		c.Set(agentmw.ContextAgentMode, string(mode))
		c.Set(agentmw.ContextAgentSandboxNS, session.Status.SandboxNamespace)
		c.Set(agentmw.ContextAgentSandboxNSUID, session.Status.SandboxNamespaceUID)
		c.Set(agentmw.ContextAgentSessionTools, session.Spec.Tools)
		c.Set(constants.UserName, session.Spec.Owner.User)
		c.Request = c.Request.WithContext(permission.WithResolver(c.Request.Context(), stubResolver{decision: permission.Decision{Allowed: true}}))
		c.Next()
	}

	group := router.Group(agentapi.Prefix, authenticate)
	AddAgentApisTo(group)
	return router
}

func sandboxMemberClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(memberScheme(t)).WithObjects(objects...).Build()
}

func bodyOf(t *testing.T, value interface{}) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("cannot encode the request: %v", err)
	}
	return encoded
}

// readonlySessions cannot write: sandbox.enabled is the boundary, not the tool
// list.
func TestSandboxWriteNeedsSandboxEnabled(t *testing.T) {
	session := sandboxSession()
	disabled := false
	session.Spec.Sandbox.Enabled = &disabled
	session.Status.SandboxNamespace = ""
	session.Status.SandboxNamespaceUID = ""

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{configManifest(testSandboxNamespace, "smoke", "v1")},
	}))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a readonly session applying = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), string(appv1.SessionModeReadOnly)) {
		t.Errorf("the refusal does not name the mode: %s", recorder.Body.String())
	}
}

// apply records the change set, applies it and leaves it in phase Applied.
func TestApplyRecordsAndAppliesAChangeSet(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject())
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{configManifest(testSandboxNamespace, "smoke", "v1")},
	}))
	if recorder.Code != http.StatusOK {
		t.Fatalf("apply = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Name    string `json:"name"`
		Digest  string `json:"digest"`
		Phase   string `json:"phase"`
		Results []struct {
			Kind   string `json:"kind"`
			Status string `json:"status"`
		} `json:"results"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Name != "change-0001" {
		t.Errorf("the change set is %q, want change-0001", answer.Name)
	}
	if answer.Digest == "" {
		t.Error("the change set has no digest")
	}
	if answer.Phase != changeSetPhaseApplied {
		t.Errorf("phase = %q, want %q", answer.Phase, changeSetPhaseApplied)
	}
	if len(answer.Results) != 1 || answer.Results[0].Status != "Applied" {
		t.Errorf("results = %+v, want one applied object", answer.Results)
	}

	// The record itself says the same, so a reviewer reading the sandbox sees it.
	record, err := loadChangeSet(context.Background(), member, testSandboxNamespace, "change-0001")
	if err != nil {
		t.Fatalf("cannot read the change set back: %v", err)
	}
	if record.data["phase"] != changeSetPhaseApplied {
		t.Errorf("the recorded phase = %q, want %q", record.data["phase"], changeSetPhaseApplied)
	}
	if record.data["results"] == "" {
		t.Error("the change set records no per-object results")
	}
	if record.data["sandboxUID"] != testSandboxUID || record.data["sessionUID"] != testSessionUID {
		t.Errorf("the change set is not bound to the session: %v", record.data)
	}

	// The lock the apply took is released.
	lock := &corev1.ConfigMap{}
	err = member.Get(context.Background(), types.NamespacedName{Namespace: testSandboxNamespace, Name: constants.SandboxLockName}, lock)
	if err == nil {
		t.Error("the sandbox lock was left behind after the apply")
	}
}

// An apply that fails leaves a change set in phase Failed with per-object
// results: the failure is inspectable rather than invisible (N8).
func TestFailedApplyLeavesAFailedChangeSet(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject())
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &failingWriter{failOn: "smoke-b"})

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{
			configManifest(testSandboxNamespace, "smoke-a", "v1"),
			configManifest(testSandboxNamespace, "smoke-b", "v1"),
		},
	}))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("a failed apply = %d, want 500: %s", recorder.Code, recorder.Body.String())
	}

	record, err := loadChangeSet(context.Background(), member, testSandboxNamespace, "change-0001")
	if err != nil {
		t.Fatalf("a failed apply left no change set: %v", err)
	}
	if record.data["phase"] != changeSetPhaseFailed {
		t.Errorf("the recorded phase = %q, want %q", record.data["phase"], changeSetPhaseFailed)
	}
	if !strings.Contains(record.data["results"], "Failed") {
		t.Errorf("the change set does not record the failed object: %s", record.data["results"])
	}
}

// The lock is what makes one session's writes serial (N17).
func TestApplyWhileLockedIsConflict(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name:      constants.SandboxLockName,
		Namespace: testSandboxNamespace,
	}})
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{configManifest(testSandboxNamespace, "smoke", "v1")},
	}))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("apply while the sandbox is locked = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}

	var refusal struct {
		Data struct {
			RetryAfterSeconds int `json:"retryAfterSeconds"`
		} `json:"data"`
	}
	decodeInto(t, recorder, &refusal)
	if refusal.Data.RetryAfterSeconds != lockRetryAfterSeconds {
		t.Errorf("retryAfterSeconds = %d, want %d", refusal.Data.RetryAfterSeconds, lockRetryAfterSeconds)
	}
}

// A manifest set that targets production is refused by the platform.
func TestApplyOutsideTheSandboxIsForbidden(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject())
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{configManifest(testNamespace, "outside", "v")},
	}))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("apply into a production namespace = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
}

// A replaced sandbox is refused before a write: the token's sandbox is not the
// one that exists.
func TestApplyIntoAReplacedSandboxIsConflict(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)

	namespace := sandboxNamespaceObject()
	namespace.UID = types.UID("another-uid")
	member := sandboxMemberClient(t, namespace)
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{configManifest(testSandboxNamespace, "smoke", "v1")},
	}))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("apply into a replaced sandbox = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
}

// validate stores the evidence on the change set it checked (D14).
func TestValidateStoresEvidenceOnTheChangeSet(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)

	manifests := configManifest(testSandboxNamespace, "smoke", "v1")
	objects, err := parseManifests([]string{manifests})
	if err != nil {
		t.Fatalf("cannot parse the manifest: %v", err)
	}
	encoded, digest, err := encodeChangeSet(objects)
	if err != nil {
		t.Fatalf("cannot encode the change set: %v", err)
	}
	changeSet := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "change-0001",
			Namespace: testSandboxNamespace,
			Labels:    map[string]string{sandbox.ChangeSetLabel: constants.TrueStr},
		},
		Data: map[string]string{
			changeSetDataKey: encoded,
			"digest":         digest,
			"sandboxUID":     testSandboxUID,
			"sessionUID":     testSessionUID,
		},
	}
	quota := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Name: "sandbox-quota", Namespace: testSandboxNamespace},
		Spec: corev1.ResourceQuotaSpec{Hard: corev1.ResourceList{
			corev1.ResourceRequestsCPU: resource.MustParse("2"),
		}},
		Status: corev1.ResourceQuotaStatus{Used: corev1.ResourceList{
			corev1.ResourceRequestsCPU: resource.MustParse("500m"),
		}},
	}
	member := sandboxMemberClient(t, sandboxNamespaceObject(), changeSet, quota)
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ValidateChange(), "", bodyOf(t, map[string]interface{}{
		"changeSet": "change-0001",
	}))
	if recorder.Code != http.StatusOK {
		t.Fatalf("validate = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	record, err := loadChangeSet(context.Background(), member, testSandboxNamespace, "change-0001")
	if err != nil {
		t.Fatalf("cannot read the change set back: %v", err)
	}
	if record.data[evidenceDataKey] == "" {
		t.Fatal("validate stored no evidence on the change set")
	}
	var evidence changeSetEvidence
	if err := json.Unmarshal([]byte(record.data[evidenceDataKey]), &evidence); err != nil {
		t.Fatalf("the stored evidence cannot be read: %v", err)
	}
	if evidence.Digest != digest {
		t.Errorf("the evidence names digest %q, want %q", evidence.Digest, digest)
	}
	if evidence.SandboxUID != testSandboxUID || evidence.SessionUID != testSessionUID {
		t.Errorf("the evidence is not bound to the sandbox and session: %+v", evidence)
	}
	if evidence.DryRun != appv1.EvidencePassed || evidence.Policy != appv1.EvidencePassed {
		t.Errorf("the evidence records checks that did not run: %+v", evidence)
	}
}

// A smoke test answers with a receipt whose id is deterministic, and the record
// is written on the session.
func TestSmokeTestAnswersWithAReceipt(t *testing.T) {
	t.Setenv("MCP_SANDBOX_ALLOWED_REGISTRIES", "docker.io")
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject())
	withSandboxClients(t, member, member)

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.SmokeTests(), "", bodyOf(t, map[string]interface{}{
		"image":          "docker.io/library/busybox:1.36",
		"command":        []string{"sh", "-c", "echo ok"},
		"idempotencyKey": "smoke-1",
	}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("smoke test = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	var answer agentapi.Receipt
	decodeInto(t, recorder, &answer)
	if answer.Kind != agentapi.RequestKindSmoke {
		t.Errorf("the receipt is of kind %q, want %q", answer.Kind, agentapi.RequestKindSmoke)
	}
	if !strings.HasPrefix(answer.RequestID, constants.RequestIDPrefixSmoke+"-") {
		t.Errorf("the receipt id %q does not carry the smoke prefix", answer.RequestID)
	}
	if answer.Phase != "Pending" || answer.NextAction != agentapi.ActionAwait {
		t.Errorf("the receipt = %+v, want a pending record to await", answer)
	}

	// The Job exists in the sandbox and the session records it.
	job := &batchv1.Job{}
	jobName := "smoke-" + strings.TrimPrefix(answer.RequestID, constants.RequestIDPrefixSmoke+"-")
	if err := member.Get(context.Background(), types.NamespacedName{Namespace: testSandboxNamespace, Name: jobName}, job); err != nil {
		t.Fatalf("the smoke test job %q was not created: %v", jobName, err)
	}
	sc := job.Spec.Template.Spec.SecurityContext
	if sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot || sc.RunAsUser == nil || *sc.RunAsUser <= 0 || sc.RunAsGroup == nil || *sc.RunAsGroup <= 0 {
		t.Fatal("smoke jobs must run as an explicit non-root user and group")
	}

	stored := &appv1.AgentSession{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: "sess-1"}, stored); err != nil {
		t.Fatalf("cannot read the session: %v", err)
	}
	if len(stored.Status.SmokeTests) != 1 || stored.Status.SmokeTests[0].JobName != jobName {
		t.Errorf("the session records %+v, want the job %q", stored.Status.SmokeTests, jobName)
	}
}

// A smoke test whose image is not allowed is refused, and an empty allowlist
// allows no image at all.
func TestSmokeTestRefusesDisallowedImages(t *testing.T) {
	for _, allowlist := range []string{"", "docker.io"} {
		t.Run("allowlist="+allowlist, func(t *testing.T) {
			t.Setenv("MCP_SANDBOX_ALLOWED_REGISTRIES", allowlist)
			session := sandboxSession()
			startPlatform(t, []client.Object{groupObject(), session}, nil)
			member := sandboxMemberClient(t, sandboxNamespaceObject())
			withSandboxClients(t, member, member)

			router := newSandboxRouter(session)
			recorder := perform(router, http.MethodPost, agentapi.SmokeTests(), "", bodyOf(t, map[string]interface{}{
				"image":          "quay.io/example/tool:1",
				"command":        []string{"true"},
				"idempotencyKey": "smoke-1",
			}))
			if recorder.Code != http.StatusForbidden {
				t.Fatalf("an image outside the allowlist = %d, want 403: %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

// destroy deletes the namespace and ends the session.
func TestDestroySandboxEndsTheSession(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	namespace := sandboxNamespaceObject()
	member := sandboxMemberClient(t, namespace)
	withSandboxClients(t, member, member)

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodDelete, agentapi.Sandbox(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("destroy sandbox = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	deleted := &corev1.Namespace{}
	err := member.Get(context.Background(), types.NamespacedName{Name: testSandboxNamespace}, deleted)
	if err == nil {
		t.Error("the sandbox namespace was not deleted")
	}

	stored := &appv1.AgentSession{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: "sess-1"}, stored); err != nil {
		t.Fatalf("cannot read the session: %v", err)
	}
	if stored.Status.Phase != appv1.SessionPhaseExpired {
		t.Errorf("phase = %q, want %q", stored.Status.Phase, appv1.SessionPhaseExpired)
	}
	if stored.Status.TokenJTI != "" {
		t.Errorf("tokenJTI = %q, want it cleared", stored.Status.TokenJTI)
	}
}

// withSandboxWriter replaces the sandbox writer for one test.
func withSandboxWriter(t *testing.T, writer sandboxWriter) {
	t.Helper()
	previous := sandboxWriterFor
	sandboxWriterFor = func(client.Client, sandbox.Policy) sandboxWriter { return writer }
	t.Cleanup(func() { sandboxWriterFor = previous })
}

// failingWriter succeeds until it is asked to apply one named object.
type failingWriter struct {
	failOn string
}

func (w *failingWriter) DryRun(context.Context, []unstructured.Unstructured) error { return nil }

func (w *failingWriter) Apply(_ context.Context, objects []unstructured.Unstructured) error {
	for i := range objects {
		if objects[i].GetName() == w.failOn {
			return fmt.Errorf("the API server refused %s", objects[i].GetName())
		}
	}
	return nil
}

// Validating the manifests a caller already applied binds the evidence to the
// set that apply recorded, so a proposal can find it by digest (D14).
func TestValidateBindsManifestsToTheRecordedChangeSet(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject())
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	manifests := configManifest(testSandboxNamespace, "smoke", "v1")
	router := newSandboxRouter(session)

	applied := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{manifests},
	}))
	if applied.Code != http.StatusOK {
		t.Fatalf("apply = %d: %s", applied.Code, applied.Body.String())
	}

	validated := perform(router, http.MethodPost, agentapi.ValidateChange(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{manifests},
	}))
	if validated.Code != http.StatusOK {
		t.Fatalf("validate = %d: %s", validated.Code, validated.Body.String())
	}

	var answer struct {
		ChangeSet string `json:"changeSet"`
	}
	decodeInto(t, validated, &answer)
	if answer.ChangeSet != "change-0001" {
		t.Fatalf("validate bound the evidence to %q, want the recorded change-0001", answer.ChangeSet)
	}

	record, err := loadChangeSet(context.Background(), member, testSandboxNamespace, "change-0001")
	if err != nil {
		t.Fatalf("cannot read the change set: %v", err)
	}
	if record.data[evidenceDataKey] == "" {
		t.Fatal("validate stored no evidence on the recorded change set")
	}
}

// A rollback replays a recorded set and records the replay as a new change set.
func TestRollbackReplaysARecordedChangeSet(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{groupObject(), session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject())
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	router := newSandboxRouter(session)
	for _, value := range []string{"v1", "v2"} {
		recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
			"manifests": []string{configManifest(testSandboxNamespace, "smoke", value)},
		}))
		if recorder.Code != http.StatusOK {
			t.Fatalf("apply %s = %d: %s", value, recorder.Code, recorder.Body.String())
		}
	}

	recorder := perform(router, http.MethodPost, agentapi.ChangeSets()+"/change-0001/rollback", "", []byte(`{}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("rollback = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Name         string `json:"name"`
		Phase        string `json:"phase"`
		RolledBackTo string `json:"rolledBackTo"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Name != "change-0003" {
		t.Errorf("the replay was recorded as %q, want change-0003", answer.Name)
	}
	if answer.RolledBackTo != "change-0001" {
		t.Errorf("the answer names %q as the set returned to, want change-0001", answer.RolledBackTo)
	}
	if answer.Phase != changeSetPhaseApplied {
		t.Errorf("phase = %q, want %q", answer.Phase, changeSetPhaseApplied)
	}
}

// The group's kind policy bounds sandbox writes too: a denylisted kind is
// refused before anything is recorded.
func TestSandboxWriteObeysGroupKindPolicy(t *testing.T) {
	session := sandboxSession()
	group := groupObject()
	group.Spec.Scope.AllowedKinds = []string{"apps/Deployment"}
	startPlatform(t, []client.Object{group, session}, nil)
	member := sandboxMemberClient(t, sandboxNamespaceObject())
	withSandboxClients(t, member, member)
	withSandboxWriter(t, &fakeSandboxWriter{})

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeSets(), "", bodyOf(t, map[string]interface{}{
		"manifests": []string{configManifest(testSandboxNamespace, "smoke", "v1")},
	}))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("apply = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "kind") {
		t.Errorf("refusal = %s, want the group kind policy named", recorder.Body.String())
	}
}

// configManifest is one ConfigMap a session might apply.
func configManifest(namespace, name, value string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: %s
  namespace: %s
data:
  k: %s
`, name, namespace, value)
}

// clientOfPivot is the platform's own client, which is where a session's status
// is written.
func clientOfPivot() client.Client {
	return clients.Interface().Kubernetes(constants.LocalCluster).Direct()
}
