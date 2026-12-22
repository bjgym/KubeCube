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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	"github.com/kubecube-io/kubecube/pkg/apis"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	auditdef "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

func TestToolOf(t *testing.T) {
	object, err := agentapi.Object("space", "pods", "web")
	if err != nil {
		t.Fatal(err)
	}
	events, err := agentapi.ObjectEvents("space", "pods", "web")
	if err != nil {
		t.Fatal(err)
	}
	logs, err := agentapi.PodLogs("space", "web")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := agentapi.ObjectExec("space", "pods", "web")
	if err != nil {
		t.Fatal(err)
	}
	requests, err := agentapi.Request("pr-1")
	if err != nil {
		t.Fatal(err)
	}
	await, err := agentapi.RequestAwait("pr-1")
	if err != nil {
		t.Fatal(err)
	}
	cancel, err := agentapi.RequestCancel("pr-1")
	if err != nil {
		t.Fatal(err)
	}
	versions, err := agentapi.ChartVersions("kubecube")
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := agentapi.ChangeSetRollback("cs-1")
	if err != nil {
		t.Fatal(err)
	}
	scale, err := agentapi.ModificationRequestAction(agentapi.ModificationActionScale)
	if err != nil {
		t.Fatal(err)
	}
	setImage, err := agentapi.ModificationRequestAction(agentapi.ModificationActionSetContainerImage)
	if err != nil {
		t.Fatal(err)
	}
	restart, err := agentapi.ModificationRequestAction(agentapi.ModificationActionRestart)
	if err != nil {
		t.Fatal(err)
	}
	remove, err := agentapi.ModificationRequestAction(agentapi.ModificationActionDelete)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		method string
		path   string
		want   appv1.ToolName
	}{
		{"GET", agentapi.Group(), appv1.ToolListGroupResources},
		{"GET", agentapi.GroupDescription(), appv1.ToolDescribeGroup},
		{"GET", agentapi.Permissions(), appv1.ToolListPermissions},
		{"GET", agentapi.AgentEnvironment(), appv1.ToolAgentEnvironment},
		{"GET", object, appv1.ToolGetResource},
		{"GET", agentapi.Resources(), appv1.ToolListResources},
		{"POST", object, appv1.ToolResourceApply},
		{"DELETE", object, appv1.ToolResourceDelete},
		{"POST", exec, appv1.ToolPodExec},
		{"GET", events, appv1.ToolGetEvents},
		{"GET", logs, appv1.ToolGetLogs},
		{"POST", agentapi.RenderMember(), appv1.ToolRenderMember},
		{"GET", versions, appv1.ToolListChartVersions},
		{"POST", agentapi.PermissionRequests(), appv1.ToolRequestPermission},
		{"GET", requests, appv1.ToolGetRequest},
		{"GET", agentapi.Requests(), appv1.ToolListRequests},
		{"POST", await, appv1.ToolAwaitRequest},
		{"POST", cancel, appv1.ToolCancelRequest},
		{"POST", agentapi.ChangeSets(), appv1.ToolSandboxApply},
		{"POST", rollback, appv1.ToolSandboxRollback},
		{"POST", agentapi.ValidateChange(), appv1.ToolValidateChange},
		{"POST", agentapi.SmokeTests(), appv1.ToolRunSmokeTest},
		{"DELETE", agentapi.Sandbox(), appv1.ToolDestroySandbox},
		{"POST", agentapi.ChangeRequests(), appv1.ToolProposeChange},
		{"POST", scale, appv1.ToolRequestScaleWorkload},
		{"POST", setImage, appv1.ToolRequestSetContainerImage},
		{"POST", restart, appv1.ToolRequestRestartWorkload},
		{"POST", remove, appv1.ToolRequestDeleteWorkload},
	}

	for _, tt := range cases {
		if got := ToolOf(tt.method, tt.path); got != tt.want {
			t.Errorf("ToolOf(%s %s) = %q, want %q", tt.method, tt.path, got, tt.want)
		}
	}

	if got := ToolOf("GET", "/api/v1/cube/login"); got != "" {
		t.Errorf("a console route named the tool %q", got)
	}

	// Only the four known actions name a tool. The bare collection and an
	// unknown action are not tool calls, so the audit record ignores them rather
	// than naming a tool nobody called.
	for _, path := range []string{
		agentapi.ModificationRequests(),
		agentapi.ModificationRequests() + "/unknown",
		agentapi.ModificationRequests() + "/scale/force",
	} {
		if got := ToolOf("POST", path); got != "" {
			t.Errorf("ToolOf(POST %s) = %q, want none", path, got)
		}
	}

	// A resource route served by a method it has no tool for is not a tool call.
	if got := ToolOf(http.MethodPut, object); got != "" {
		t.Errorf("ToolOf(PUT %s) = %q, want none", object, got)
	}
	// An object whose name looks like a subresource keeps the tool its route
	// serves: apply and get are about the object, not the name's spelling.
	if got := ToolOf(http.MethodGet, agentapi.Prefix+"/resources/space/pods/events"); got != appv1.ToolGetResource {
		t.Errorf("ToolOf(GET object named events) = %q, want get_resource", got)
	}
	if got := ToolOf(http.MethodPost, agentapi.Prefix+"/resources/space/pods/exec"); got != appv1.ToolResourceApply {
		t.Errorf("ToolOf(POST object named exec) = %q, want resource_apply", got)
	}
}

func TestDecisionOf(t *testing.T) {
	cases := map[int]string{
		http.StatusOK:                  "allow",
		http.StatusAccepted:            "allow",
		http.StatusUnauthorized:        "deny",
		http.StatusForbidden:           "deny",
		http.StatusConflict:            "error",
		http.StatusInternalServerError: "error",
		http.StatusNotImplemented:      "error",
	}
	for status, want := range cases {
		if got := decisionOf(status); got != want {
			t.Errorf("decisionOf(%d) = %q, want %q", status, got, want)
		}
	}
}

// The record says which session acted and which tool it used; without that an
// agent's calls would be a list of HTTP requests nobody can attribute.
func TestAuditRecordsTheSessionAndTheTool(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var recorded []*audit.Event
	engine := gin.New()
	engine.GET("/api/v1/cube/agent/group", auditWith(func(_ *gin.Context, event *audit.Event) {
		recorded = append(recorded, event)
	}), func(c *gin.Context) {
		c.Set(ContextAgentSessionUID, "sess-uid")
		c.Set(ContextAgentGroupUID, "group-uid")
		c.String(http.StatusOK, "{}")
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/cube/agent/group", nil)
	engine.ServeHTTP(recorder, request)

	if len(recorded) != 1 {
		t.Fatalf("recorded %d events, want one", len(recorded))
	}
	event := recorded[0]
	if event.EventName != auditdef.CallAgentTool.EventName {
		t.Errorf("EventName = %q, want the tool-call event", event.EventName)
	}
	if event.Tool != string(appv1.ToolListGroupResources) {
		t.Errorf("Tool = %q, want the tool the route serves", event.Tool)
	}
	if event.Decision != "allow" {
		t.Errorf("Decision = %q, want allow for a 2xx", event.Decision)
	}
	if event.SessionUID != "sess-uid" || event.GroupUID != "group-uid" {
		t.Errorf("the record names session %q group %q, want the acting session", event.SessionUID, event.GroupUID)
	}
	if event.DurationMs < 0 {
		t.Errorf("DurationMs = %d", event.DurationMs)
	}
}

// A refused call is a decision, not an error: the record has to let a reviewer
// tell "this was not allowed" from "this broke".
func TestAuditRecordsARefusalAsADecision(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var decision string
	engine := gin.New()
	engine.GET("/api/v1/cube/agent/group", auditWith(func(_ *gin.Context, event *audit.Event) {
		decision = event.Decision
	}), func(c *gin.Context) {
		c.Status(http.StatusForbidden)
	})

	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/cube/agent/group", nil))

	if decision != "deny" {
		t.Errorf("Decision = %q, want deny for a 403", decision)
	}
}

// A route the surface does not serve is not a tool call, and recording it would
// invent one.
func TestAuditIgnoresPathsTheSurfaceDoesNotServe(t *testing.T) {
	gin.SetMode(gin.TestMode)

	recorded := 0
	engine := gin.New()
	engine.GET("/api/v1/cube/login", auditWith(func(_ *gin.Context, _ *audit.Event) {
		recorded++
	}), func(c *gin.Context) {
		c.String(http.StatusOK, "{}")
	})

	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/cube/login", nil))

	if recorded != 0 {
		t.Errorf("recorded %d events for a console route, want none", recorded)
	}
}

// auditEvents collects the events one test router observes.
type auditEvents struct {
	recorded []*audit.Event
}

func (e *auditEvents) sink(_ *gin.Context, event *audit.Event) {
	e.recorded = append(e.recorded, event)
}

// auditHeader is one request header a test sends.
type auditHeader struct {
	key   string
	value string
}

// newAuditTestRouter builds a Gin engine whose chain ends in the agent audit
// middleware. Callers pass the middleware a production route runs after
// (AgentAuth or a stand-in), then register the route under test.
func newAuditTestRouter(events *auditEvents, middleware ...gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(middleware...)
	engine.Use(auditWith(events.sink))
	return engine
}

// performAuditRequest is the single request builder of these tests: it sets the
// method, path, raw body and headers the surface receives and returns the
// recorded response.
func performAuditRequest(t *testing.T, engine *gin.Engine, method, path string, body []byte, headers ...auditHeader) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request := httptest.NewRequest(method, path, reader)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for _, header := range headers {
		request.Header.Set(header.key, header.value)
	}
	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, request)
	return recorder
}

// auditTestSession is the session identity seeded into the chain, matching what
// AgentAuth establishes from a token and a recorded session.
func auditTestSession() *appv1.AgentSession {
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-1", Namespace: "demo-space1", UID: types.UID("session-uid-1")},
		Spec: appv1.AgentSessionSpec{
			Owner:    appv1.SessionOwner{User: "alice"},
			GroupRef: appv1.GroupRef{Name: "shop-web", UID: "group-uid-1", Cluster: "member-a", Namespace: "demo-space1"},
			Mode:     appv1.SessionModeReadOnly,
			Tools: []appv1.ToolName{
				appv1.ToolListGroupResources,
				appv1.ToolGetResource,
				appv1.ToolProposeChange,
				appv1.ToolPodExec,
			},
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expires, TokenJTI: "jti-1"},
	}
}

// seedAgentIdentity stands in for AgentAuth in tests that are about the audit
// middleware itself: it sets the context keys and seeds the same chain identity
// AgentAuth establishes from the resolved session.
func seedAgentIdentity(session *appv1.AgentSession) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(ContextAgentSession, *session)
		c.Set(ContextAgentSessionUID, string(session.UID))
		c.Set(ContextAgentGroupUID, session.Spec.GroupRef.UID)
		c.Set(ContextAgentSessionNS, session.Namespace)
		c.Set(ContextAgentSessionName, session.Name)
		c.Set(ContextAgentOwner, session.Spec.Owner.User)
		c.Set(ContextAgentSessionCluster, session.Spec.GroupRef.Cluster)
		c.Set(ContextAgentMode, string(session.Spec.Mode))
		auditdef.SetChain(c, auditdef.Chain{
			Owner:            session.Spec.Owner.User,
			SessionUID:       string(session.UID),
			GroupUID:         session.Spec.GroupRef.UID,
			SessionName:      session.Name,
			SessionNamespace: session.Namespace,
			GroupName:        session.Spec.GroupRef.Name,
			GroupNamespace:   session.Spec.GroupRef.Namespace,
			Cluster:          session.Spec.GroupRef.Cluster,
		})
		c.Next()
	}
}

// requestParametersOf decodes the structured chain of one recorded event.
func requestParametersOf(t *testing.T, event *audit.Event) map[string]interface{} {
	t.Helper()
	if event.RequestParameters == "" {
		t.Fatal("RequestParameters is empty, want the audit chain JSON")
	}
	var parameters map[string]interface{}
	if err := json.Unmarshal([]byte(event.RequestParameters), &parameters); err != nil {
		t.Fatalf("RequestParameters is not valid JSON: %v: %s", err, event.RequestParameters)
	}
	return parameters
}

func testSHA256(data string) string {
	sum := sha256.Sum256([]byte(data))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func assertAuditHash(t *testing.T, field, value string) {
	t.Helper()
	pattern := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	if !pattern.MatchString(value) {
		t.Errorf("%s = %q, want sha256:<64 hex>", field, value)
	}
}

// The event digests the actual arguments and the response without copying
// either body into the record. The same arguments produce the same ArgsHash
// even when the response differs, a different query changes it, and the
// response digest follows the bytes the handler wrote.
func TestAuditDigestsArgumentsAndResponseWithoutCopyingContent(t *testing.T) {
	const (
		requestSecret  = "EXEC-COMMAND-SECRET-5f2a"
		responseSecret = "EXEC-OUTPUT-SECRET-9c1d"
	)
	events := &auditEvents{}
	engine := newAuditTestRouter(events, seedAgentIdentity(auditTestSession()))
	engine.POST("/api/v1/cube/agent/resources/:namespace/:kind/:name/exec", func(c *gin.Context) {
		body, err := io.ReadAll(c.Request.Body)
		if err != nil {
			t.Errorf("reading the restored request body: %v", err)
		}
		if !strings.Contains(string(body), requestSecret) {
			t.Errorf("the handler did not receive the original request body: %q", body)
		}
		if _, ok := c.Writer.(http.Flusher); !ok {
			t.Error("the audit writer does not preserve http.Flusher")
		}
		if _, ok := c.Writer.(http.Hijacker); !ok {
			t.Error("the audit writer does not preserve http.Hijacker")
		}
		c.String(http.StatusAccepted, c.GetHeader("X-Test-Response")+responseSecret)
	})

	execPath := "/api/v1/cube/agent/resources/demo-space1/pods/web-0/exec?apiVersion=v1"
	body := []byte(`{"container":"app","command":["echo","` + requestSecret + `"]}`)
	firstBody := "first-" + responseSecret
	secondBody := "second-" + responseSecret
	first := performAuditRequest(t, engine, http.MethodPost, execPath+"&note=one", body,
		auditHeader{"X-Test-Response", "first-"})
	second := performAuditRequest(t, engine, http.MethodPost, execPath+"&note=one", body,
		auditHeader{"X-Test-Response", "second-"})
	third := performAuditRequest(t, engine, http.MethodPost, execPath+"&note=two", body,
		auditHeader{"X-Test-Response", "first-"})
	for i, recorder := range []*httptest.ResponseRecorder{first, second, third} {
		if recorder.Code != http.StatusAccepted {
			t.Fatalf("call %d = %d, want 202: %s", i, recorder.Code, recorder.Body.String())
		}
	}
	if len(events.recorded) != 3 {
		t.Fatalf("recorded %d events, want three", len(events.recorded))
	}

	firstEvent, secondEvent, thirdEvent := events.recorded[0], events.recorded[1], events.recorded[2]
	if firstEvent.Tool != string(appv1.ToolPodExec) {
		t.Errorf("Tool = %q, want the route's tool", firstEvent.Tool)
	}
	if firstEvent.SessionUID != "session-uid-1" || firstEvent.GroupUID != "group-uid-1" {
		t.Errorf("identity = session %q group %q, want the acting session", firstEvent.SessionUID, firstEvent.GroupUID)
	}
	if firstEvent.Tool != string(appv1.ToolPodExec) || firstEvent.Decision != "allow" {
		t.Errorf("call = tool %q decision %q, want the route tool and allow", firstEvent.Tool, firstEvent.Decision)
	}
	if firstEvent.Result != http.StatusText(http.StatusAccepted) {
		t.Errorf("Result = %q, want the status text for a successful call", firstEvent.Result)
	}

	assertAuditHash(t, "ArgsHash", firstEvent.ArgsHash)
	if secondEvent.ArgsHash != firstEvent.ArgsHash {
		t.Errorf("ArgsHash changed for identical arguments: %q vs %q", firstEvent.ArgsHash, secondEvent.ArgsHash)
	}
	if thirdEvent.ArgsHash == firstEvent.ArgsHash {
		t.Errorf("ArgsHash did not change when the query changed: %q", thirdEvent.ArgsHash)
	}

	firstParameters := requestParametersOf(t, firstEvent)
	secondParameters := requestParametersOf(t, secondEvent)
	assertAuditHash(t, "resultDigest", firstParameters["resultDigest"].(string))
	if firstParameters["resultDigest"] != testSHA256(firstBody) {
		t.Errorf("resultDigest = %v, want the digest of the response bytes", firstParameters["resultDigest"])
	}
	if secondParameters["resultDigest"] != testSHA256(secondBody) {
		t.Errorf("resultDigest = %v, want the digest of the second response", secondParameters["resultDigest"])
	}
	if firstParameters["resultDigest"] == secondParameters["resultDigest"] {
		t.Error("two different responses share a resultDigest")
	}

	if firstParameters["owner"] != "alice" ||
		firstParameters["sessionUID"] != "session-uid-1" ||
		firstParameters["groupUID"] != "group-uid-1" ||
		firstParameters["sessionName"] != "sess-1" ||
		firstParameters["sessionNamespace"] != "demo-space1" ||
		firstParameters["groupName"] != "shop-web" ||
		firstParameters["groupNamespace"] != "demo-space1" ||
		firstParameters["cluster"] != "member-a" {
		t.Errorf("RequestParameters identity = %v", firstParameters)
	}
	if firstParameters["tool"] != string(appv1.ToolPodExec) ||
		firstParameters["decision"] != "allow" ||
		firstParameters["argsHash"] != firstEvent.ArgsHash ||
		firstParameters["result"] != firstEvent.Result {
		t.Errorf("RequestParameters chain = %v, want tool/decision/argsHash/result matching the event", firstParameters)
	}

	encoded, err := json.Marshal(firstEvent)
	if err != nil {
		t.Fatalf("marshalling the event: %v", err)
	}
	for _, secret := range []string{requestSecret, responseSecret} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("the serialized event leaks raw body content %q: %s", secret, encoded)
		}
		if strings.Contains(firstEvent.RequestParameters, secret) {
			t.Errorf("RequestParameters leaks raw body content %q", secret)
		}
	}
}

// A refusal is recorded with the platform's short error message, while the
// handler-attached permission, target and details survive into the chain.
func TestAuditRefusalUsesTheErrorMessageAndPreservesChain(t *testing.T) {
	const refusal = "the authorization exec-only refuses this object"
	events := &auditEvents{}
	engine := newAuditTestRouter(events, seedAgentIdentity(auditTestSession()))
	engine.POST("/api/v1/cube/agent/resources/:namespace/:kind/:name/exec", func(c *gin.Context) {
		auditdef.SetChain(c, auditdef.Chain{
			Tool:            string(appv1.ToolPodExec),
			PermissionUID:   "perm-exec-uid",
			PermissionGrant: "exec-only",
			Target: &auditdef.Target{
				Cluster:         "member-a",
				APIVersion:      "v1",
				Kind:            "Pod",
				Namespace:       "demo-space1",
				Name:            "web-0",
				UID:             "pod-uid",
				ResourceVersion: "7",
			},
			Details: map[string]interface{}{"operation": "exec", "container": "app"},
		})
		payload := []byte(`{"code":403,"message":"` + refusal + `","data":{"hint":{"request_permission":true}}}`)
		c.Data(http.StatusForbidden, "application/json; charset=utf-8", payload)
	})

	recorder := performAuditRequest(t, engine, http.MethodPost,
		"/api/v1/cube/agent/resources/demo-space1/pods/web-0/exec?apiVersion=v1",
		[]byte(`{"container":"app","command":["echo","hello"]}`))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("exec = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	if len(events.recorded) != 1 {
		t.Fatalf("recorded %d events, want one", len(events.recorded))
	}
	event := events.recorded[0]
	if event.Tool != string(appv1.ToolPodExec) || event.Decision != "deny" {
		t.Errorf("event = tool %q decision %q, want pod_exec and deny", event.Tool, event.Decision)
	}
	if event.Result != refusal {
		t.Errorf("Result = %q, want the response's short error message", event.Result)
	}
	if event.PermissionUID != "perm-exec-uid" {
		t.Errorf("PermissionUID = %q, want the matched permission UID", event.PermissionUID)
	}
	assertAuditHash(t, "ArgsHash", event.ArgsHash)

	parameters := requestParametersOf(t, event)
	if parameters["permissionUID"] != "perm-exec-uid" ||
		parameters["permissionGrant"] != "exec-only" ||
		parameters["result"] != refusal ||
		parameters["decision"] != "deny" || parameters["tool"] != string(appv1.ToolPodExec) {
		t.Errorf("RequestParameters chain = %v, want the refusal's grant, target and result", parameters)
	}
	target, ok := parameters["target"].(map[string]interface{})
	if !ok {
		t.Fatalf("RequestParameters.target = %T, want the pinned target", parameters["target"])
	}
	if target["cluster"] != "member-a" || target["apiVersion"] != "v1" || target["kind"] != "Pod" ||
		target["namespace"] != "demo-space1" || target["name"] != "web-0" ||
		target["uid"] != "pod-uid" || target["resourceVersion"] != "7" {
		t.Errorf("RequestParameters.target = %v, want the pinned pod", target)
	}
	details, ok := parameters["details"].(map[string]interface{})
	if !ok {
		t.Fatalf("RequestParameters.details = %T, want the handler's details", parameters["details"])
	}
	if details["operation"] != "exec" || details["container"] != "app" {
		t.Errorf("RequestParameters.details = %v, want the handler's details preserved", details)
	}
	if strings.Contains(event.RequestParameters, "request_permission") {
		t.Errorf("RequestParameters copied the response's hint data: %s", event.RequestParameters)
	}
	if parameters["resultDigest"] != testSHA256(recorder.Body.String()) {
		t.Errorf("resultDigest = %v, want the digest of the response bytes", parameters["resultDigest"])
	}
}

// A handler that pins the chain fields of an asynchronous result keeps them:
// the middleware preserves its ArgsHash, ResultDigest, Result, RequestID and
// Details, and the route still names the tool.
func TestAuditPreservesHandlerSetChainAndRouteTool(t *testing.T) {
	events := &auditEvents{}
	engine := newAuditTestRouter(events, seedAgentIdentity(auditTestSession()))
	engine.POST("/api/v1/cube/agent/change-requests", func(c *gin.Context) {
		auditdef.SetChain(c, auditdef.Chain{
			Tool:            "stale_tool_from_the_body",
			RequestID:       "req-123",
			ArgsHash:        "sha256:handler-args-digest",
			Result:          "PendingUser",
			ResultDigest:    "sha256:handler-request-digest",
			PermissionUID:   "perm-uid-1",
			PermissionGrant: "grant-1",
			Target: &auditdef.Target{
				Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment",
				Namespace: "demo-space1", Name: "web", UID: "web-uid", ResourceVersion: "42",
			},
			Details: map[string]interface{}{"event": "create", "requestId": "req-123"},
		})
		c.Status(http.StatusAccepted)
	})

	recorder := performAuditRequest(t, engine, http.MethodPost, "/api/v1/cube/agent/change-requests",
		[]byte(`{"reason":"capacity for a release"}`))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("call = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}
	event := events.recorded[0]
	if event.Tool != string(appv1.ToolProposeChange) {
		t.Errorf("Tool = %q, want the route's tool rather than the stale chain value", event.Tool)
	}
	if event.RequestID != "req-123" {
		t.Errorf("RequestID = %q, want the handler's request id", event.RequestID)
	}
	if event.ArgsHash != "sha256:handler-args-digest" {
		t.Errorf("ArgsHash = %q, want the handler's normalized argument digest", event.ArgsHash)
	}
	if event.Result != "PendingUser" {
		t.Errorf("Result = %q, want the handler's result", event.Result)
	}
	if event.PermissionUID != "perm-uid-1" {
		t.Errorf("PermissionUID = %q, want the handler's permission UID", event.PermissionUID)
	}

	parameters := requestParametersOf(t, event)
	if parameters["tool"] != string(appv1.ToolProposeChange) {
		t.Errorf("RequestParameters.tool = %v, want the route's tool", parameters["tool"])
	}
	if parameters["argsHash"] != "sha256:handler-args-digest" ||
		parameters["resultDigest"] != "sha256:handler-request-digest" ||
		parameters["result"] != "PendingUser" ||
		parameters["requestID"] != "req-123" {
		t.Errorf("RequestParameters = %v, want the handler's digests, result and request id preserved", parameters)
	}
	details, ok := parameters["details"].(map[string]interface{})
	if !ok || details["event"] != "create" || details["requestId"] != "req-123" {
		t.Errorf("RequestParameters.details = %v, want the handler's details preserved", parameters["details"])
	}
	target, ok := parameters["target"].(map[string]interface{})
	if !ok || target["uid"] != "web-uid" || target["resourceVersion"] != "42" {
		t.Errorf("RequestParameters.target = %v, want the handler's pinned target", parameters["target"])
	}
}

// An error response that is not the platform's JSON shape still yields a short
// result, and its raw body never enters the record.
func TestAuditNonJSONErrorFallsBackToStatusText(t *testing.T) {
	const rawBody = "UPSTREAM-BODY-SECRET-7e4b"
	events := &auditEvents{}
	engine := newAuditTestRouter(events, seedAgentIdentity(auditTestSession()))
	engine.GET("/api/v1/cube/agent/group", func(c *gin.Context) {
		c.String(http.StatusInternalServerError, rawBody)
	})

	recorder := performAuditRequest(t, engine, http.MethodGet, "/api/v1/cube/agent/group", nil)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("call = %d, want 500", recorder.Code)
	}
	event := events.recorded[0]
	if event.Decision != "error" {
		t.Errorf("Decision = %q, want error for a 500", event.Decision)
	}
	if event.Result != http.StatusText(http.StatusInternalServerError) {
		t.Errorf("Result = %q, want the status text when the error body is not JSON", event.Result)
	}
	parameters := requestParametersOf(t, event)
	if parameters["resultDigest"] != testSHA256(rawBody) {
		t.Errorf("resultDigest = %v, want the digest of the response bytes", parameters["resultDigest"])
	}
	if strings.Contains(event.RequestParameters, rawBody) || strings.Contains(event.Result, rawBody) {
		t.Errorf("the event leaks the raw error body: %+v", event)
	}
	if event.ArgsHash == "" {
		t.Error("a refused call has no ArgsHash")
	}
}

// AgentAuth seeds the audit chain before any handler runs, so a call refused
// before an authorization decision still names the session, owner and group.
func TestAgentAuthSeedsTheAuditChain(t *testing.T) {
	const secret = "unit-test-agent-audit-secret"
	t.Setenv("MCP_TOKEN_SECRET", secret)

	session := auditTestSession()
	initAgentAuthFakes(t, session)
	claims, err := mcp.SessionClaimsOf(session, session.Status.TokenJTI, time.Now())
	if err != nil {
		t.Fatalf("building session claims: %v", err)
	}
	token, err := mcp.SignSession(secret, claims)
	if err != nil {
		t.Fatalf("signing the session token: %v", err)
	}
	authorization := auditHeader{"Authorization", "Bearer " + token}

	events := &auditEvents{}
	engine := newAuditTestRouter(events, AgentAuth(nil, nil))
	engine.GET("/api/v1/cube/agent/group", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})
	engine.GET("/api/v1/cube/agent/group/description", func(c *gin.Context) {
		c.JSON(http.StatusForbidden, gin.H{"code": http.StatusForbidden, "message": "the session is not granted the tool describe_group"})
	})

	allowed := performAuditRequest(t, engine, http.MethodGet, "/api/v1/cube/agent/group", nil, authorization)
	if allowed.Code != http.StatusOK {
		t.Fatalf("GET group = %d, want 200: %s", allowed.Code, allowed.Body.String())
	}
	if len(events.recorded) != 1 {
		t.Fatalf("recorded %d events for the allowed call, want one", len(events.recorded))
	}
	allowedEvent := events.recorded[0]
	if allowedEvent.SessionUID != "session-uid-1" || allowedEvent.GroupUID != "group-uid-1" {
		t.Errorf("event identity = session %q group %q, want the resolved session", allowedEvent.SessionUID, allowedEvent.GroupUID)
	}
	allowedParameters := requestParametersOf(t, allowedEvent)
	if allowedParameters["owner"] != "alice" ||
		allowedParameters["sessionName"] != "sess-1" ||
		allowedParameters["sessionNamespace"] != "demo-space1" ||
		allowedParameters["groupName"] != "shop-web" ||
		allowedParameters["groupNamespace"] != "demo-space1" ||
		allowedParameters["cluster"] != "member-a" ||
		allowedParameters["sessionUID"] != "session-uid-1" ||
		allowedParameters["groupUID"] != "group-uid-1" {
		t.Errorf("RequestParameters identity = %v, want the resolved session, owner and group", allowedParameters)
	}
	if allowedParameters["tool"] != string(appv1.ToolListGroupResources) {
		t.Errorf("RequestParameters.tool = %v, want the route's tool", allowedParameters["tool"])
	}

	denied := performAuditRequest(t, engine, http.MethodGet, "/api/v1/cube/agent/group/description", nil, authorization)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("GET group description = %d, want 403: %s", denied.Code, denied.Body.String())
	}
	if len(events.recorded) != 2 {
		t.Fatalf("recorded %d events after the denied call, want two", len(events.recorded))
	}
	deniedEvent := events.recorded[1]
	if deniedEvent.Decision != "deny" {
		t.Errorf("Decision = %q, want deny", deniedEvent.Decision)
	}
	if deniedEvent.Result != "the session is not granted the tool describe_group" {
		t.Errorf("Result = %q, want the short refusal message", deniedEvent.Result)
	}
	deniedParameters := requestParametersOf(t, deniedEvent)
	if deniedParameters["owner"] != "alice" || deniedParameters["sessionUID"] != "session-uid-1" {
		t.Errorf("the refused call lost the session identity: %v", deniedParameters)
	}
}

// initAgentAuthFakes gives AgentAuth a pivot holding one recorded session, so
// the middleware's real token and session verification path can run in a unit
// test without a live cluster.
func initAgentAuthFakes(t *testing.T, objects ...client.Object) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := apis.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the platform's types: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs:   objects,
		Lists:  []client.ObjectList{},
	})
	clients.InitCubeClientSetWithOpts(nil)
}
