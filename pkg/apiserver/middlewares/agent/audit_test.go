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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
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
