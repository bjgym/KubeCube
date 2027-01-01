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
	"strings"
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestDescribeSessionDiscovery(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject} {
		t.Run(string(kind), func(t *testing.T) {
			record := scopedMCPSession(nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes},
				appv1.ToolListPermissions, appv1.ToolListResources, appv1.ToolDescribeGroup)
			record.Spec.Scope.Kind = kind
			session, err := Resolve(record, establishedFrom(t, record))
			if err != nil {
				t.Fatal(err)
			}
			h := &fakeHandler{result: map[string]any{
				"active":   []any{"private-grant"},
				"absorbed": []any{},
				"session": map[string]any{
					"scope": map[string]any{"kind": kind, "name": "web", "cluster": "member-a", "uid": "private-id"},
					"mode":  "readonly", "selection": map[string]any{"mode": "All", "resources": []any{"private-object"}},
					"namespaces": []string{"web-app"}, "capabilities": []string{"kubernetes"},
					"baseline": map[string]any{"operations": []string{"list"}, "kinds": []string{"v1/Pod"}},
					"guidance": "Check live RBAC.", "token": "private-token",
				},
			}}
			srv := &Server{Session: session, Handler: h}
			rpc := func(method, params string) map[string]any {
				t.Helper()
				raw := srv.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
				reply := decode(t, raw)
				if reply["error"] != nil {
					t.Fatalf("%s %s: %s", method, params, raw)
				}
				return object(reply, "result")
			}
			tools := rpc("tools/list", `{"_meta":{"kubecube.io/diagnoseTool":"describe_session"}}`)
			names := make(map[string]bool)
			for _, tool := range array(tools, "tools") {
				names[value(tool.(map[string]any), "name")] = true
			}
			if !names["describe_session"] || !names["list_permissions"] || names["describe_group"] ||
				!strings.Contains(value(object(tools, "_meta"), "kubecube.io/diagnosis"), "Selected") {
				t.Fatalf("unexpected discovery: %v", tools)
			}
			call := `{"name":"describe_session","arguments":{}}`
			text := toolText(t, rpc("tools/call", call))
			view := decode(t, []byte(text))
			if h.gotTool.Name != "list_permissions" || strings.Contains(text, "private") ||
				value(object(view, "scope"), "kind") != string(kind) || value(object(view, "selection"), "mode") != "All" ||
				len(array(view, "namespaces")) != 1 || len(array(object(view, "baseline"), "operations")) != 1 {
				t.Fatalf("handler tool %q, describe_session returned %s", h.gotTool.Name, text)
			}
			full := decode(t, []byte(toolText(t, rpc("tools/call", `{"name":"list_permissions"}`))))
			if len(array(full, "active")) != 1 || array(full, "absorbed") == nil {
				t.Fatalf("list_permissions lost grant information: %v", full)
			}
			h.result = map[string]any{"items": []any{}, "total": 0}
			empty := rpc("tools/call", `{"name":"list_resources","arguments":{"namespace":"web-app","kind":"Pod","apiVersion":"v1"}}`)
			info := object(object(empty, "_meta"), "kubecube.io/guide")
			next := array(info, "next")
			if empty["isError"] != false || len(next) != 1 || value(next[0].(map[string]any), "name") != "describe_session" {
				t.Fatalf("empty list lost its scope guidance: %v", empty)
			}
			h.called = false
			if r := rpc("tools/call", `{"name":"describe_session","arguments":{"namespace":"other"}}`); r["isError"] != true || h.called {
				t.Fatalf("unexpected argument reached the platform: %v", r)
			}
			h.result = map[string]any{"active": []any{"private-grant"}}
			if r := rpc("tools/call", call); r["isError"] != true || strings.Contains(toolText(t, r), "private") {
				t.Fatalf("an older platform offered a session description: %v", r)
			}
			h.called = false
			srv.Session.Tools = []string{"list_resources"}
			if r := rpc("tools/call", call); r["isError"] != true || h.called {
				t.Fatalf("describe_session bypassed the list_permissions gate: %v", r)
			}
			for _, tool := range srv.advertised(srv.Session) {
				if tool["name"] == "describe_session" {
					t.Fatal("describe_session advertised without list_permissions")
				}
			}
		})
	}
}

func TestSessionViewIsLimitedToNamespaceScopes(t *testing.T) {
	group := scopedMCPSession(nil, nil, appv1.ToolListPermissions)
	for _, session := range []Session{establishedFrom(t, group), sessionWithTools("list_permissions")} {
		srv := &Server{Session: session}
		for _, tool := range srv.advertised(session) {
			if tool["name"] == "describe_session" {
				t.Fatal("describe_session advertised outside a tenant or project")
			}
		}
		if _, ok := session.platformTool("describe_session"); ok {
			t.Fatal("describe_session resolved outside a tenant or project")
		}
	}
}

func TestExplicitSandboxTermination(t *testing.T) {
	session := readySession()
	session.SessionName = "sandbox-trial"
	session.Tools = []string{"destroy_sandbox"}
	h := &fakeHandler{result: map[string]any{"ended": true}}
	srv := &Server{Session: session, Handler: h}
	notice := srv.advertised(session)[0]["description"].(string)
	for _, part := range []string{session.UID, session.SessionName, session.SandboxNamespaceUID, "unsaved work", "cancel"} {
		if !strings.Contains(notice, part) {
			t.Errorf("missing %s in %s", part, notice)
		}
	}
	for i, args := range []string{`{}`, `{"confirmSessionUID":"another"}`, `{"confirmSessionUID":"sess-7f3a","cancel":true}`, `{"confirmSessionUID":"sess-7f3a"}`} {
		h.called = false
		result := decode(t, srv.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"destroy_sandbox","arguments":`+args+`}}`)))["result"].(map[string]any)
		if h.called != (i == 3) || result["isError"] != (i != 3) {
			t.Fatalf("confirmation %d reached handler=%v result=%v", i, h.called, result)
		}
	}
}

func TestDiscoveryDiagnosticsNeverAddPermissions(t *testing.T) {
	session := readySession()
	session.Tools = []string{"describe_group", "helm_release_diff"}
	srv := &Server{Session: session}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"kubecube.io/diagnoseTool":"resource_apply"}}}`)
	result := decode(t, srv.Handle(context.Background(), body))["result"].(map[string]any)
	meta := object(result, "_meta")
	if !strings.Contains(value(meta, "kubecube.io/diagnosis"), "not granted") || len(array(result, "tools")) != 2 || len(array(meta, "kubecube.io/helmTools")) != 1 {
		t.Fatalf("unexpected discovery %v", result)
	}
	for _, code := range []int{401, 403, 429} {
		err := &PlatformRefusal{Status: code, Reason: "declined"}
		raw := errorResult(err)["content"].([]map[string]any)[0]["text"].(string)
		if !strings.Contains(raw, "nextStep") {
			t.Fatalf("code %d has no action: %s", code, raw)
		}
	}
}

func TestGuidedToolResults(t *testing.T) {
	session := readySession()
	session.SessionNamespace = "groups"
	session.Tools = []string{"get_request", "await_request", "get_resource", "get_logs", "get_events", "validate_change", "sandbox_rollback"}
	result := func(name, raw string) guidance {
		t.Helper()
		params := callParams{Name: name, Arguments: json.RawMessage(`{"namespace":"ns","name":"app","kind":"Deployment","revision":3}`)}
		response := guidedResult(session, params, []byte(raw))
		if response["content"].([]map[string]any)[0]["text"] != raw {
			t.Fatalf("raw %s contract changed", name)
		}
		info, ok := object(response, "_meta")["kubecube.io/guide"].(guidance)
		if !ok {
			t.Fatalf("missing guidance on %s: %v", name, response)
		}
		return info
	}
	for _, tt := range []struct{ reason, who string }{{"NoMembers", "owner"}, {"InventoryDegraded", "operator"}} {
		info := result("describe_group", `{"phase":"Pending","group":"demo","conditions":[{"type":"Ready","reason":"`+tt.reason+`"}]}`)
		if !strings.Contains(info.Summary, tt.who) || info.Details["groupPath"] != "/control/agent/resource-groups/groups/demo" {
			t.Fatal(info)
		}
	}
	for _, name := range []string{"request_permission", "run_smoke_test"} {
		info := result(name, `{"requestId":"r1","phase":"Pending","retryAfterSeconds":5}`)
		if len(info.Next) != 2 || object(info.Next[0], "arguments")["id"] != "r1" || info.Details["retryAfterSeconds"] != float64(5) {
			t.Fatal(info)
		}
	}
	for _, tt := range []struct{ tool, waiting, expected string }{
		{"request_permission", "owner", "session owner"},
		{"get_request", "reviewer", "owner requested help"},
		{"await_request", "platform", "temporary grant"},
	} {
		receipt := result(tt.tool, `{"kind":"PermissionRequest","requestId":"r1","phase":"Pending","waitingOn":["`+tt.waiting+`"]}`)
		if !strings.Contains(receipt.Summary, tt.expected) {
			t.Errorf("%s: unexpected guidance %q", tt.waiting, receipt.Summary)
		}
	}
	group := result("describe_group", `{"phase":"Ready","groupNamespace":"stored","group":"demo"}`)
	if group.Details["groupPath"] != "/control/agent/resource-groups/stored/demo" {
		t.Fatal(group)
	}
	accepted := result("get_request", `{"kind":"ChangeRequest","requestId":"r5","phase":"Accepted","nextAction":"await"}`)
	if len(accepted.Next) != 2 || !strings.Contains(accepted.Summary, "execution status") {
		t.Fatal(accepted)
	}
	inspect := result("validate_change", `{"resources":[],"changes":[]}`)
	verified := result("validate_change", `{"changeSet":"abc","evidence":{"digest":"abc"},"changes":[{"key":"ConfigMap/web"}]}`)
	if !strings.Contains(inspect.Summary, "run_smoke_test") || !strings.Contains(verified.Summary, "propose_change") {
		t.Fatal(inspect, verified)
	}
	auto := result("request_scale_workload", `{"kind":"ModificationRequest","requestId":"r6","phase":"Applied","approvalMode":"automatic","target":{"name":"selected"},"executor":"alice","nextAction":"done"}`)
	if len(auto.Next) != 0 || !strings.Contains(auto.Summary, "alice") || auto.Details["approvalMode"] != "automatic" || object(auto.Details, "target")["name"] != "selected" {
		t.Fatal(auto)
	}
	for _, tt := range []struct{ phase, expected string }{
		{"PendingUser", "session owner"},
		{"PendingAuthority", "reviewer"},
		{"Executing", "execution"},
	} {
		receipt := result("get_request", `{"kind":"ModificationRequest","requestId":"r7","phase":"`+tt.phase+`"}`)
		if !strings.Contains(receipt.Summary, tt.expected) || strings.Contains(receipt.Summary, "automatic") {
			t.Errorf("%s: unexpected guidance %q", tt.phase, receipt.Summary)
		}
	}
	info := result("get_request", `{"kind":"SmokeTest","requestId":"r1","phase":"Succeeded","nextAction":"done"}`)
	if len(info.Next) > 0 || !strings.Contains(info.Summary, "Succeeded") {
		t.Fatal(info)
	}
	info = result("sandbox_apply", `{"name":"c1","phase":"Applied"}`)
	if object(info.Next[0], "arguments")["changeSet"] != "c1" {
		t.Fatal(info)
	}
	for _, phase := range []string{"Applied", "Rejected", "Pending", "Unknown"} {
		info = result("request_scale_workload", `{"kind":"ModificationRequest","requestId":"r2","phase":"`+phase+`"}`)
		if object(info.Details, "target")["name"] != "app" || !strings.Contains(info.Summary, phase) {
			t.Fatal(info)
		}
	}
	info = result("get_resource", `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"api","namespace":"ns"},"spec":{"containers":[{"name":"one"},{"name":"two"}]}}`)
	if len(info.Next) != 3 || object(info.Next[2], "arguments")["container"] != "two" {
		t.Fatal(info)
	}
	info = result("list_resources", `{"items":[{"kind":"Pod","apiVersion":"v1","namespace":"ns","name":"api"}]}`)
	if len(info.Next) != 2 || object(info.Next[0], "arguments")["name"] != "api" {
		t.Fatal(info)
	}
	for text, n := range map[string]int{"": 0, "a\n": 1, "a\nb": 2} {
		body, _ := json.Marshal(map[string]any{"tailLines": 100, "logs": text})
		info = result("get_logs", string(body))
		if info.Details["returnedLines"] != n {
			t.Fatal(info)
		}
	}
	info = result("render_member", `{"manifests":["apiVersion: v1"]}`)
	if array(object(info.Next[0], "arguments"), "manifests")[0] != "apiVersion: v1" {
		t.Fatal(info)
	}
	info = result("validate_change", `{"answer":{"dryRun":"failed","policy":"passed"},"dryRunError":"Pod/api missing image"}`)
	if info.Details["dryRunError"] != "Pod/api missing image" {
		t.Fatal(info)
	}
	for _, name := range []string{"helm_render_release", "helm_release_diff"} {
		info = result(name, `{"baseRevision":4,"plan":{"digest":"v3","binding":{"namespace":"a","name":"site","revision":2},"changes":[{},{}]}}`)
		if info.Details["baseRevision"] != float64(4) || info.Details["boundRevision"] != float64(2) || info.Details["changedObjects"] != 2 || info.Details["planDigest"] != "v3" {
			t.Fatal(info)
		}
	}
	info = result("helm_rollback", `{"requestId":"r3","kind":"ChangeRequest","phase":"Pending"}`)
	if info.Details["targetRevision"] != float64(3) || !strings.Contains(info.Summary, "executor") {
		t.Fatal(info)
	}
	session.Tools = nil
	info = result("request_permission", `{"requestId":"r4","phase":"Pending"}`)
	if len(info.Next) != 0 || !strings.Contains(info.Summary, consoleSessions) {
		t.Fatal(info)
	}
	if len(proposalExamples()) != 1 {
		t.Fatal("missing source-specific example")
	}
}
