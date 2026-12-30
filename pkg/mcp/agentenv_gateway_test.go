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

package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func gatewayTestRecord(principal string, names ...string) *appv1.AgentSession {
	record := environmentTestSession()
	record.Spec.Scope.Kind = appv1.SessionScopeKindTenant
	record.Spec.Scope.Ref.Namespace = ""
	record.Spec.Tools = []appv1.ToolName{appv1.ToolListPermissions}
	record.Spec.Approval = &appv1.SessionApproval{DefaultAction: appv1.ApprovalActionAuto}
	record.Spec.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeAll}
	record.Spec.EnvironmentCapabilities = nil
	record.Spec.AgentEnvGateway = &appv1.AgentEnvGateway{Scope: principal, Tools: names}
	if principal == "env" {
		record.Spec.AgentEnvGateway.EnvironmentID = "env-1"
	}
	record.Status.TokenJTI = "current"
	return record
}

func gatewayTestToken(t *testing.T, record *appv1.AgentSession) Session {
	t.Helper()
	claims, err := SessionClaimsOf(record, record.Status.TokenJTI, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignSession("test", claims)
	if err != nil {
		t.Fatal(err)
	}
	session, err := (Verifier{Secret: "test"}).Verify(signed)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func TestGatewayNativeDiscoveryAndCalls(t *testing.T) {
	for _, principal := range []string{"user", "ci", "env"} {
		t.Run(principal, func(t *testing.T) {
			count := 57
			if principal == "env" {
				count = 38
			}
			if len(gatewayCatalogues[principal]) != count {
				t.Fatalf("native tool count = %d, want %d", len(gatewayCatalogues[principal]), count)
			}
			record := gatewayTestRecord(principal, "file_read", "pipeline_run_logs")
			if principal == "env" {
				record.Spec.Scope.Kind = appv1.SessionScopeKindProject
			}
			handler := &fakeHandler{result: toolResult("ok", false)}
			server := &Server{Session: gatewayTestToken(t, record), Handler: handler}
			tools := server.advertised(server.Session)
			got := map[string]bool{}
			for _, tool := range tools {
				name := tool["name"].(string)
				if got[name] {
					t.Fatalf("duplicate tool %s", name)
				}
				got[name] = true
				if name == "file_read" {
					schema := tool["inputSchema"].(map[string]any)
					_, arg := schema["properties"].(map[string]any)["env_id"]
					if arg != (principal != "env") {
						t.Fatalf("wrong native locator: %v", schema)
					}
				}
			}
			if !reflect.DeepEqual(got, map[string]bool{"list_permissions": true, "describe_session": true, "file_read": true, "pipeline_run_logs": true}) {
				t.Fatalf("advertised = %v", got)
			}
			for _, name := range []string{"pipeline_run_logs", "file_read", "env_create", "shell_exec", "middleware_mount"} {
				handler.called = false
				server.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`"}}`))
				if handler.called != got[name] {
					t.Fatalf("call %s reached platform = %v", name, handler.called)
				}
			}
		})
	}
}

func TestGatewayScopeAndTokenNarrowing(t *testing.T) {
	for _, record := range []*appv1.AgentSession{
		gatewayTestRecord("user"), gatewayTestRecord("env", "env_list"), gatewayTestRecord("ci", "middleware_mount"),
		gatewayTestRecord("user", "env_create", "env_create"), gatewayTestRecord("env", "project_get"),
		gatewayTestRecord("invalid", "file_read"),
	} {
		if _, err := SessionClaimsOf(record, "current", time.Now()); err == nil {
			t.Errorf("issued invalid grant %+v", record.Spec.AgentEnvGateway)
		}
	}
	record := gatewayTestRecord("env", "file_read", "file_write")
	if err := ValidateAgentEnvGateway(scope.KindResourceGroup, []scope.Capability{scope.CapabilityEnvironment}, record.Spec.AgentEnvGateway); err == nil {
		t.Fatal("group session accepted a gateway delegation")
	}
	issued := gatewayTestToken(t, record)
	if _, err := Resolve(record, issued); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*appv1.AgentSession){
		func(r *appv1.AgentSession) { r.Spec.AgentEnvGateway.EnvironmentID = "env-2" },
		func(r *appv1.AgentSession) {
			r.Spec.AgentEnvGateway.Scope = "ci"
			r.Spec.AgentEnvGateway.EnvironmentID = ""
		},
		func(r *appv1.AgentSession) {
			r.Spec.AgentEnvGateway.Tools = append(r.Spec.AgentEnvGateway.Tools, "shell_exec")
		},
		func(r *appv1.AgentSession) { r.Spec.Capabilities = nil },
	} {
		live := record.DeepCopy()
		change(live)
		if _, err := Resolve(live, issued); err == nil {
			t.Fatalf("accepted expansion or invalid gateway: %+v", live.Spec.AgentEnvGateway)
		}
	}
	noGateway := record.DeepCopy()
	noGateway.Spec.AgentEnvGateway = nil
	old := gatewayTestToken(t, noGateway)
	if _, err := Resolve(record, old); err == nil {
		t.Fatal("old token inherited a gateway")
	}
	if _, ok := old.platformTool("env_list"); ok {
		t.Fatal("old session discovered gateway-only tool")
	}
	for _, live := range []*appv1.AgentSession{noGateway, gatewayTestRecord("env", "file_read")} {
		narrowed, err := Resolve(live, issued)
		if err != nil {
			t.Fatal(err)
		}
		tool, ok := narrowed.platformTool("file_write")
		if ok && narrowed.Authorize(tool) == nil {
			t.Fatal("removed file_write remained callable")
		}
	}
}

func TestGatewayGrantRoundTrip(t *testing.T) {
	grant := EnvironmentGrantClaims{SessionUID: "session", Owner: "alice", GatewayScope: "ci", Tenant: "a", Project: "p", Cluster: "c", Namespaces: []string{"n"}, Capability: AgentEnvGatewayCapability, Tool: "app_list"}
	signed, err := SignEnvironmentGrant("internal", grant)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyEnvironmentGrant("internal", signed, time.Now())
	if err != nil || got.GatewayScope != "ci" || got.GroupUID != "" || got.Tenant != "a" || got.Project != "p" || got.Cluster != "c" || !reflect.DeepEqual(got.Namespaces, grant.Namespaces) {
		t.Fatalf("grant=%+v err=%v", got, err)
	}
	grant.GroupUID = "group"
	if _, err := SignEnvironmentGrant("internal", grant); err == nil {
		t.Fatal("issued a mixed gateway/group grant")
	}
	grant.Tool = "env_create"
	for _, principal := range []string{"user", "ci"} {
		grant.GatewayScope = principal
		signed, err = SignEnvironmentGrant("internal", grant)
		if err != nil {
			t.Fatal(err)
		}
		got, err = VerifyEnvironmentGrant("internal", signed, time.Now())
		if err != nil || got.GroupUID != grant.GroupUID {
			t.Fatalf("authorized %s group binding lost: %+v %v", principal, got, err)
		}
	}
	grant.GatewayScope = "env"
	grant.EnvironmentID = "env-1"
	if _, err := SignEnvironmentGrant("internal", grant); err == nil {
		t.Fatal("issued an env-scope group binding")
	}
	grant.GroupUID = ""
	grant.Tool = "file_read"
	grant.EnvironmentID = ""
	if _, err := SignEnvironmentGrant("internal", grant); err == nil {
		t.Fatal("issued a fixed environment grant without a target")
	}
}

func TestGroupNamesRemainDistinctFromNativeGateway(t *testing.T) {
	record := environmentTestSession()
	record.Spec.Tools = []appv1.ToolName{appv1.ToolFileRead}
	record.Status.TokenJTI = "current"
	record.Spec.EnvironmentCapabilities = nil
	tools := EnvironmentToolsForSession(record, environmentTestGroup())
	if len(tools) != 1 || tools[0].Name != "file_read" {
		t.Fatalf("group selection = %v", tools)
	}
	session, err := Resolve(record, gatewayTestToken(t, record))
	if err != nil {
		t.Fatal(err)
	}
	visible := (&Server{}).advertised(session)
	if len(visible) != 1 || visible[0]["name"] != "file_read" {
		t.Fatalf("group discovery = %v", visible)
	}
	if _, ok := session.platformTool("env_create"); ok {
		t.Fatal("group discovered gateway tool")
	}
}

type agentEnvTransport func(*http.Request) (*http.Response, error)

func (f agentEnvTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAgentEnvTransportPreservesResultsAndBounds(t *testing.T) {
	data := strings.Repeat("A", 4<<20)
	transport := agentEnvTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != agentapi.Prefix+"/environment/tools/browser_screenshot" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		deadline, ok := r.Context().Deadline()
		if !ok || time.Until(deadline) <= 300*time.Second {
			t.Errorf("deadline = %v", deadline)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"content":[{"type":"image","data":"` + data + `","mimeType":"image/png"},{"type":"text","text":"shot.png"}]}`))}, nil
	})
	server := &Server{Session: gatewayTestToken(t, gatewayTestRecord("env", "browser_screenshot")), Handler: Platform{BaseURL: "http://platform.invalid", Client: &http.Client{Transport: transport}, Routes: RoutesFor()}}
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(strings.Repeat(" ", 1<<20)+`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"browser_screenshot"}}`))
	res := httptest.NewRecorder()
	server.ServeHTTP(res, req.WithContext(WithToken(req.Context(), "test")))
	var out struct {
		Result struct {
			Content []struct{ Type, Data, MimeType, Text string }
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	blocks := out.Result.Content
	if len(blocks) != 2 || blocks[0].Type != "image" || blocks[0].Data != data || blocks[0].MimeType != "image/png" || blocks[1].Text != "shot.png" {
		t.Fatal("lost native MCP content")
	}
	res = httptest.NewRecorder()
	server.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(strings.Repeat(" ", (4<<20)+1))))
	if res.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize request returned %d", res.Code)
	}
}

func TestBusinessToolsRequireExplicitGrant(t *testing.T) {
	record := gatewayTestRecord("user")
	s := record.Spec
	s.AgentEnvGateway = nil
	s.Tools = []appv1.ToolName{appv1.ToolListPermissions, "project_list", "shell_exec"}
	s.Capabilities = nil
	if len(BusinessTools(&s)) != 0 {
		t.Fatal("no environment capability")
	}
	s.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityEnvironment}
	if got := BusinessTools(&s); len(got) != 2 {
		t.Fatalf("owner tools = %v", got)
	}
	record.Spec = s
	token, err := Resolve(record, gatewayTestToken(t, record))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, tool := range (&Server{}).advertised(token) {
		seen[tool["name"].(string)]++
	}
	if seen["project_list"] != 1 || seen["shell_exec"] != 1 || seen["project_delete"] != 0 {
		t.Fatalf("advertised tools = %v", seen)
	}
	s.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{{APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment", Namespace: "ns", Name: "env-1", UID: "uid"}}}
	if got := BusinessTools(&s); len(got) != 1 || got[0].Name != "shell_exec" {
		t.Fatalf("fixed tools = %v", got)
	}
	s.Selection.Resources[0].APIVersion = "other.example/v1"
	if _, fixed := FixedEnvironment(s.Selection); fixed || len(BusinessTools(&s)) != 2 {
		t.Fatal("a custom kind must not pin the session to an environment")
	}
	s.Selection.Resources[0].APIVersion = appv1.GroupVersion.String()
	s.Selection.Resources[0].UID = ""
	if len(BusinessTools(&s)) != 0 {
		t.Fatal("missing environment UID")
	}
	s.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{
		{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", UID: "dep-uid"},
		{APIVersion: "v1", Kind: "ConfigMap", Namespace: "ns", Name: "cfg", UID: "cfg-uid"},
	}}
	if got := BusinessTools(&s); len(got) != 2 || got[0].Name != "project_list" || got[1].Name != "shell_exec" {
		t.Fatalf("explicit Kubernetes tools = %v", got)
	}
	if err := ValidateGatewaySpec(&s); err != nil {
		t.Fatalf("explicit Kubernetes business tools were refused: %v", err)
	}
	s.Selection.Resources = append(s.Selection.Resources, appv1.TargetObject{APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment", Namespace: "ns", Name: "env-1", UID: "uid"})
	if got := BusinessTools(&s); len(got) != 1 || got[0].Name != "shell_exec" {
		t.Fatalf("mixed explicit selection degraded fixed environment: %v", got)
	}
	s.Selection.Resources = append(s.Selection.Resources, appv1.TargetObject{APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment", Namespace: "ns", Name: "env-2", UID: "uid-2"})
	if len(BusinessTools(&s)) != 0 {
		t.Fatal("ambiguous environment selection fell back to user tools")
	}
}

func TestEffectiveBusinessToolsNarrowing(t *testing.T) {
	s := &appv1.AgentSessionSpec{
		Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{Cluster: "pivot"}},
		Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
		Tools:        []appv1.ToolName{"project_list", "shell_exec", "pipeline_run_logs"},
	}
	if len(EffectiveBusinessTools(s)) != 3 {
		t.Fatal("missing unrestricted tools")
	}
	s.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{{Kind: "ConfigMap", UID: "cfg"}}}
	if got := EffectiveBusinessTools(s); len(got) != 2 || got[0].Name != "project_list" || got[1].Name != "pipeline_run_logs" {
		t.Fatal(got)
	}
	s.Permissions = &appv1.SessionPermissions{Operations: &[]appv1.SessionKindPermission{
		{Group: "agentenv.kubecube.io", Kind: "PipelineRun", Operations: []string{"logs"}},
	}}
	if got := EffectiveBusinessTools(s); len(got) != 1 || got[0].Name != "pipeline_run_logs" {
		t.Fatal(got)
	}
	*s.Permissions.Operations = nil
	if len(EffectiveBusinessTools(s)) != 0 || len(s.Tools) != 3 {
		t.Fatal("empty table must disable, not erase, selected tools")
	}
}

func TestPreviewToolsUsesLiveMatrix(t *testing.T) {
	r := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{Cluster: "pivot", Name: "proj", UID: "p1"}},
		Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityKubernetes, appv1.SessionCapabilityEnvironment},
		Tools:        []appv1.ToolName{"get_events", "pod_exec", "shell_exec"},
		Permissions:  &appv1.SessionPermissions{Operations: &[]appv1.SessionKindPermission{{Kind: "Pod", Operations: []string{"events"}}}},
	}}
	names := []string{"get_events", "pod_exec", "shell_exec"}
	if got := PreviewTools(r, nil, names); !reflect.DeepEqual(got, []string{"get_events"}) {
		t.Fatal(got)
	}
	*r.Spec.Permissions.Operations = []appv1.SessionKindPermission{{Group: "app.kubecube.io", Kind: "AgentEnvironment", Operations: []string{"shell_exec"}}}
	if got := PreviewTools(r, nil, names); !reflect.DeepEqual(got, []string{"shell_exec"}) {
		t.Fatal(got)
	}
}
