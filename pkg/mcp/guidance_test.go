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
)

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
	group := result("describe_group", `{"phase":"Ready","groupNamespace":"stored","group":"demo"}`)
	if group.Details["groupPath"] != "/control/agent/resource-groups/stored/demo" {
		t.Fatal(group)
	}
	accepted := result("get_request", `{"kind":"ChangeRequest","requestId":"r5","phase":"Accepted","nextAction":"await"}`)
	if len(accepted.Next) != 2 || !strings.Contains(accepted.Summary, "external execution") {
		t.Fatal(accepted)
	}
	auto := result("request_scale_workload", `{"kind":"ModificationRequest","requestId":"r6","phase":"Applied","approvalMode":"automatic","target":{"name":"selected"},"executor":"alice","nextAction":"done"}`)
	if len(auto.Next) != 0 || !strings.Contains(auto.Summary, "alice") || auto.Details["approvalMode"] != "automatic" || object(auto.Details, "target")["name"] != "selected" {
		t.Fatal(auto)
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
	if len(proposalExamples()) != 4 {
		t.Fatal("missing source-specific example")
	}
}
