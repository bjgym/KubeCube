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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func readySession() Session {
	return Session{
		UID:                 "sess-7f3a",
		GroupUID:            "8f2c-4d91",
		SandboxNamespaceUID: "3d91-77aa",
		Mode:                ModeSandbox,
		Tools:               []string{"describe_group", "sandbox_apply", "propose_change"},
		ExpiresAt:           time.Now().Add(time.Hour),
	}
}

type fakeHandler struct {
	called     bool
	gotSession Session
	gotTool    Tool
	result     any
	err        error
}

func (f *fakeHandler) Call(_ context.Context, session Session, tool Tool, _ json.RawMessage) (any, error) {
	f.called = true
	f.gotSession = session
	f.gotTool = tool
	return f.result, f.err
}

func decode(t *testing.T, reply []byte) map[string]interface{} {
	t.Helper()

	var out map[string]interface{}
	if err := json.Unmarshal(reply, &out); err != nil {
		t.Fatalf("the reply is not JSON (%v): %s", err, reply)
	}
	return out
}

// TestCatalogueIsWellFormed checks the table fixes every tool, each with a
// description, a class, a tier and a closed input schema. A tool whose
// class and tier disagree with the design would be gated by the wrong rule, so
// both are asserted rather than only the count.
func TestCatalogueIsWellFormed(t *testing.T) {
	want := []struct {
		name  string
		class Class
		tier  Tier
	}{
		{"list_group_resources", ClassSession, TierRead},
		{"list_permissions", ClassSession, TierRead},
		{"describe_group", ClassSession, TierRead},
		{"request_permission", ClassSession, TierSubmit},
		{"get_request", ClassSession, TierRead},
		{"list_requests", ClassSession, TierRead},
		{"await_request", ClassSession, TierRead},
		{"cancel_request", ClassSession, TierSubmit},
		{"get_resource", ClassResource, TierRead},
		{"list_resources", ClassResource, TierRead},
		{"get_events", ClassResource, TierRead},
		{"get_logs", ClassResource, TierRead},
		{"render_member", ClassResource, TierPropose},
		{"validate_change", ClassResource, TierPropose},
		{"list_chart_versions", ClassResource, TierPropose},
		{"resource_apply", ClassOperation, TierOperation},
		{"resource_delete", ClassOperation, TierOperation},
		{"pod_exec", ClassOperation, TierOperation},
		{"sandbox_apply", ClassSandbox, TierSandboxWrite},
		{"sandbox_rollback", ClassSandbox, TierSandboxWrite},
		{"run_smoke_test", ClassSandbox, TierSandboxWrite},
		{"destroy_sandbox", ClassSandbox, TierSandboxWrite},
		{"propose_change", ClassSubmit, TierSubmit},
		{"request_scale_workload", ClassSubmit, TierSubmit},
		{"request_set_container_image", ClassSubmit, TierSubmit},
		{"request_restart_workload", ClassSubmit, TierSubmit},
		{"request_delete_workload", ClassSubmit, TierSubmit},
		{"request_create_deployment", ClassSubmit, TierSubmit},
		{"agent_environment", ClassSession, TierRead},
		{"helm_list_releases", ClassResource, TierRead},
		{"helm_get_release", ClassResource, TierRead},
		{"helm_release_history", ClassResource, TierRead},
		{"helm_release_values", ClassResource, TierRead},
		{"helm_render_release", ClassResource, TierPropose},
		{"helm_release_diff", ClassResource, TierPropose},
		{"helm_install", ClassSubmit, TierSubmit},
		{"helm_upgrade", ClassSubmit, TierSubmit},
		{"helm_rollback", ClassSubmit, TierSubmit},
		{"helm_uninstall", ClassSubmit, TierSubmit},
		{"env_describe", ClassSession, TierRead},
		{"env_endpoints", ClassSession, TierRead},
		{"env_reset", ClassSession, TierEnvironmentWrite},
		{"env_delete", ClassSession, TierEnvironmentWrite},
		{"env_expose", ClassSession, TierEnvironmentWrite},
		{"shell_exec", ClassSession, TierEnvironmentWrite},
		{"process_start", ClassSession, TierEnvironmentWrite},
		{"process_list", ClassSession, TierRead},
		{"process_stop", ClassSession, TierEnvironmentWrite},
		{"service_logs", ClassSession, TierRead},
		{"file_list", ClassSession, TierRead},
		{"file_read", ClassSession, TierRead},
		{"file_write", ClassSession, TierEnvironmentWrite},
		{"browser_navigate", ClassSession, TierEnvironmentWrite},
		{"browser_click", ClassSession, TierEnvironmentWrite},
		{"browser_type", ClassSession, TierEnvironmentWrite},
		{"browser_snapshot", ClassSession, TierRead},
		{"browser_screenshot", ClassSession, TierRead},
		{"browser_console", ClassSession, TierRead},
		{"browser_network", ClassSession, TierRead},
		{"browser_eval", ClassSession, TierEnvironmentWrite},
		{"browser_targets", ClassSession, TierRead},
		{"browser_switch", ClassSession, TierEnvironmentWrite},
		{"browser_downloads", ClassSession, TierEnvironmentWrite},
		{"browser_cancel_download", ClassSession, TierEnvironmentWrite},
		{"browser_upload", ClassSession, TierEnvironmentWrite},
		{"middleware_status", ClassSession, TierRead},
		{"middleware_query", ClassSession, TierEnvironmentWrite},
		{"middleware_reset_seed", ClassSession, TierEnvironmentWrite},
		{"middleware_mount", ClassSession, TierEnvironmentWrite},
		{"verification_start", ClassSession, TierEnvironmentWrite},
		{"verification_status", ClassSession, TierRead},
		{"verification_cancel", ClassSession, TierEnvironmentWrite},
		{"env_verify_summary", ClassResource, TierRead},
		{"release_list", ClassResource, TierRead},
		{"release_get", ClassResource, TierRead},
		{"release_diff", ClassResource, TierRead},
		{"release_checks", ClassResource, TierRead},
		{"release_timeline", ClassResource, TierRead},
		{"release_evidence_get", ClassResource, TierRead},
	}

	tools := Catalogue()
	if len(tools) != len(want) {
		t.Fatalf("catalogue has %d tools, want %d", len(tools), len(want))
	}

	tiers := map[Tier]bool{TierRead: true, TierPropose: true, TierSandboxWrite: true, TierOperation: true, TierSubmit: true, TierEnvironmentWrite: true}
	classes := map[Class]bool{ClassSession: true, ClassResource: true, ClassSandbox: true, ClassOperation: true, ClassSubmit: true}

	for i, tool := range tools {
		expected := want[i]
		if tool.Name != expected.name {
			t.Errorf("tool %d = %s, want %s", i, tool.Name, expected.name)
			continue
		}
		if tool.Class != expected.class {
			t.Errorf("%s has class %q, want %q", tool.Name, tool.Class, expected.class)
		}
		if tool.Tier != expected.tier {
			t.Errorf("%s has tier %q, want %q", tool.Name, tool.Tier, expected.tier)
		}
		if tool.Description == "" {
			t.Errorf("%s has no description", tool.Name)
		}
		if !tiers[tool.Tier] {
			t.Errorf("%s has the unknown tier %q", tool.Name, tool.Tier)
		}
		if !classes[tool.Class] {
			t.Errorf("%s has the unknown class %q", tool.Name, tool.Class)
		}
		if tool.InputSchema["type"] != "object" {
			t.Errorf("%s does not take an object", tool.Name)
		}
		if tool.InputSchema["additionalProperties"] != false {
			t.Errorf("%s accepts arguments it would ignore", tool.Name)
		}
	}
}

// The class counts are the design's own arithmetic:
// S 42 + R 20 + O 3 + W 4 + T 10 = 79, the base catalogue plus the ten Helm
// tools, thirty-three environment tools and seven delivery reads. They are asserted separately
// because a wrong class can still leave the total right, and a class misfiled
// under the wrong rule is exactly the bug the table exists to prevent.
func TestCatalogueClassCounts(t *testing.T) {
	counts := map[Class]int{}
	for _, tool := range Catalogue() {
		counts[tool.Class]++
	}

	want := map[Class]int{ClassSession: 42, ClassResource: 20, ClassOperation: 3, ClassSandbox: 4, ClassSubmit: 10}
	for class, count := range want {
		if counts[class] != count {
			t.Errorf("class %s has %d tools, want %d", class, counts[class], count)
		}
	}

	total := 0
	for _, count := range counts {
		total += count
	}
	if total != 79 {
		t.Errorf("the catalogue has %d tools, want 79", total)
	}
}

// The schemas are part of the contract: an argument the platform reads but the
// schema does not carry is an argument a client is told it may not send, and a
// required argument left optional is a call the platform answers 400 to.
func TestCatalogueSchemasCarryTheContractsArguments(t *testing.T) {
	tests := []struct {
		tool     string
		required []string
		optional []string
	}{
		{tool: "list_group_resources"},
		{tool: "list_permissions"},
		{tool: "describe_group"},
		{tool: "request_permission", required: []string{"reason", "idempotencyKey"},
			optional: []string{"namespaces", "target", "tools", "ttl"}},
		{tool: "get_request", required: []string{"id"}},
		{tool: "list_requests", optional: []string{"phase", "kind"}},
		{tool: "await_request", required: []string{"id"}, optional: []string{"timeoutSeconds"}},
		{tool: "cancel_request", required: []string{"id"}},
		{tool: "get_resource", required: []string{"namespace", "apiVersion", "kind", "name"}},
		{tool: "list_resources", required: []string{"namespace", "apiVersion", "kind"}, optional: []string{"labelSelector"}},
		{tool: "get_events", required: []string{"namespace", "apiVersion", "kind", "name"}},
		{tool: "get_logs", required: []string{"namespace", "apiVersion", "pod"},
			optional: []string{"container", "tailLines"}},
		{tool: "render_member", required: []string{"member"}, optional: []string{"values"}},
		{tool: "validate_change", optional: []string{"manifests", "selection", "pod", "uid", "container"}},
		{tool: "list_chart_versions", required: []string{"chart"}},
		{tool: "resource_apply", required: []string{"namespace", "apiVersion", "kind", "name", "manifest"}},
		{tool: "resource_delete", required: []string{"namespace", "apiVersion", "kind", "name"}},
		{tool: "pod_exec", required: []string{"namespace", "apiVersion", "pod", "command"},
			optional: []string{"container", "timeoutSeconds", "interactive"}},
		{tool: "sandbox_apply", optional: []string{"manifests", "remove", "uid"}},
		{tool: "sandbox_rollback", required: []string{"changeSet"}},
		{tool: "run_smoke_test", required: []string{"command", "idempotencyKey"}, optional: []string{"image", "selection"}},
		{tool: "destroy_sandbox", required: []string{"confirmSessionUID"}, optional: []string{"cancel"}},
		{tool: "propose_change", required: []string{"summary", "changeSet", "idempotencyKey"}},
		{tool: "request_scale_workload",
			required: []string{"namespace", "apiVersion", "kind", "name", "reason", "idempotencyKey", "replicas"},
			optional: []string{"requestedTimeout"}},
		{tool: "request_set_container_image",
			required: []string{"namespace", "apiVersion", "kind", "name", "reason", "idempotencyKey", "container", "image"},
			optional: []string{"requestedTimeout"}},
		{tool: "request_restart_workload",
			required: []string{"namespace", "apiVersion", "kind", "name", "reason", "idempotencyKey"},
			optional: []string{"requestedTimeout"}},
		{tool: "request_delete_workload",
			required: []string{"namespace", "apiVersion", "kind", "name", "reason", "idempotencyKey"},
			optional: []string{"requestedTimeout"}},
		{tool: "request_create_deployment",
			required: []string{"namespace", "apiVersion", "kind", "name", "reason", "idempotencyKey", "replicas", "container", "image"},
			optional: []string{"requestedTimeout"}},
		{tool: "agent_environment"},
		{tool: "helm_list_releases"},
		{tool: "helm_get_release", required: []string{"name"}},
		{tool: "helm_release_history", required: []string{"name"}},
		{tool: "helm_release_values", required: []string{"name"}},
		{tool: "helm_render_release", required: []string{"name"}, optional: []string{"values"}},
		{tool: "helm_release_diff", required: []string{"name"}, optional: []string{"values", "revision"}},
		{tool: "helm_install", required: []string{"name", "reason", "idempotencyKey"}, optional: []string{"values"}},
		{tool: "helm_upgrade", required: []string{"name", "reason", "idempotencyKey"}, optional: []string{"values"}},
		{tool: "helm_rollback", required: []string{"name", "reason", "idempotencyKey"}, optional: []string{"revision"}},
		{tool: "helm_uninstall", required: []string{"name", "reason", "idempotencyKey"}},
		{tool: "env_describe", optional: []string{"env_id"}},
		{tool: "env_endpoints", optional: []string{"env_id"}},
		{tool: "env_reset", optional: []string{"preview", "env_id", "reset_git", "reset_middlewares", "reset_browser", "reset_hooks", "reset_script", "reapply_network_policy", "preview_revision"}},
		{tool: "env_delete", optional: []string{"preview", "env_id"}},
		{tool: "env_expose", required: []string{"target_type", "target"},
			optional: []string{"preview", "env_id", "gateway_type", "node_port", "ingress_host", "ingress_class", "ingress_tls_secret"}},
		{tool: "shell_exec", required: []string{"command"}, optional: []string{"env_id", "cwd", "timeout_seconds", "env"}},
		{tool: "process_start", required: []string{"name", "command"}, optional: []string{"env_id", "cwd", "env"}},
		{tool: "process_list", optional: []string{"env_id"}},
		{tool: "process_stop", required: []string{"process_id"}, optional: []string{"env_id", "signal", "grace_seconds"}},
		{tool: "service_logs", required: []string{"process_id"}, optional: []string{"env_id", "tail"}},
		{tool: "file_list", optional: []string{"env_id", "path", "depth", "ignore_git"}},
		{tool: "file_read", required: []string{"path"}, optional: []string{"env_id", "encoding"}},
		{tool: "file_write", required: []string{"path", "content"}, optional: []string{"env_id", "encoding", "mkdir_parents"}},
		{tool: "browser_navigate", required: []string{"url"}, optional: []string{"env_id", "target_id", "wait_until", "timeout_ms"}},
		{tool: "browser_click", optional: []string{"env_id", "target_id", "selector", "x", "y", "draft_only"}},
		{tool: "browser_type", required: []string{"selector", "text"}, optional: []string{"env_id", "target_id", "clear", "press_enter", "draft_only"}},
		{tool: "browser_snapshot", optional: []string{"env_id", "target_id", "max_chars"}},
		{tool: "browser_screenshot", optional: []string{"env_id", "target_id", "full_page", "save_as", "run_id"}},
		{tool: "browser_console", optional: []string{"env_id", "target_id", "limit", "clear"}},
		{tool: "browser_network", optional: []string{"env_id", "target_id", "limit", "only_errors"}},
		{tool: "browser_eval", required: []string{"expression"}, optional: []string{"env_id", "target_id"}},
		{tool: "browser_targets", optional: []string{"env_id"}},
		{tool: "browser_switch", required: []string{"target_id"}, optional: []string{"env_id"}},
		{tool: "browser_downloads", required: []string{"target_id"}, optional: []string{"env_id", "guid"}},
		{tool: "browser_cancel_download", required: []string{"target_id", "guid"}, optional: []string{"env_id"}},
		{tool: "browser_upload", required: []string{"target_id", "selector", "path"}, optional: []string{"env_id"}},
		{tool: "middleware_status", optional: []string{"env_id"}},
		{tool: "middleware_query", required: []string{"alias", "query"}, optional: []string{"env_id"}},
		{tool: "middleware_reset_seed", required: []string{"alias"}, optional: []string{"env_id"}},
		{tool: "env_verify_summary", required: []string{"env_id"}},
		{tool: "release_list", optional: []string{"app_id", "status", "sort", "limit", "cursor"}},
		{tool: "release_get", required: []string{"release_id"}},
		{tool: "release_diff", required: []string{"release_id"}},
		{tool: "release_checks", required: []string{"release_id"}},
		{tool: "release_timeline", required: []string{"release_id"}, optional: []string{"limit", "cursor"}},
		{tool: "release_evidence_get", required: []string{"release_id", "evidence_id"}},
		{tool: "verification_start", optional: []string{"env_id"}},
		{tool: "verification_status", required: []string{"run_id"}, optional: []string{"env_id"}},
		{tool: "verification_cancel", required: []string{"run_id"}, optional: []string{"env_id"}},
		{tool: "middleware_mount", required: []string{"action"}, optional: []string{"env_id", "template", "alias", "shared_instance_id", "spec_override", "wait_ready", "wait_timeout_sec", "reset_hook"}},
	}

	if len(tests) != len(Catalogue()) {
		t.Fatalf("the table covers %d tools, the catalogue has %d", len(tests), len(Catalogue()))
	}

	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			tool, ok := Lookup(tt.tool)
			if !ok {
				t.Fatalf("no such tool: %s", tt.tool)
			}

			properties, ok := tool.InputSchema["properties"].(map[string]interface{})
			if !ok {
				t.Fatalf("%s has no properties", tt.tool)
			}

			required := requiredOf(t, tool)
			for _, name := range tt.required {
				if !required[name] {
					t.Errorf("%s does not require %q", tt.tool, name)
				}
				if _, ok := properties[name]; !ok {
					t.Errorf("%s does not schematise %q", tt.tool, name)
				}
			}
			for _, name := range tt.optional {
				if required[name] {
					t.Errorf("%s requires %q, which the contract leaves optional", tt.tool, name)
				}
				if _, ok := properties[name]; !ok {
					t.Errorf("%s does not schematise %q", tt.tool, name)
				}
			}
			if len(properties) != len(tt.required)+len(tt.optional) {
				t.Errorf("%s schematises %d arguments, the contract names %d",
					tt.tool, len(properties), len(tt.required)+len(tt.optional))
			}
		})
	}
}

func TestEnvironmentResetActionsAreOptIn(t *testing.T) {
	reset, _ := Lookup(EnvToolReset)
	properties, _ := reset.InputSchema["properties"].(map[string]interface{})
	for _, name := range []string{"reset_git", "reset_middlewares", "reset_browser", "reset_script", "reapply_network_policy"} {
		prop, _ := properties[name].(map[string]interface{})
		if prop["type"] != "boolean" || prop["default"] != false {
			t.Errorf("%s must default to false, got %v", name, prop)
		}
	}
	hooks, _ := properties["reset_hooks"].(map[string]interface{})
	item, _ := hooks["items"].(map[string]interface{})
	if hooks["type"] != "array" || item["type"] != "string" {
		t.Errorf("reset_hooks must select binding aliases, got %v", hooks)
	}
	revision, _ := properties["preview_revision"].(map[string]interface{})
	if revision["type"] != "string" {
		t.Errorf("preview_revision must accept a revision string, got %v", revision)
	}
	if !strings.Contains(reset.Description, "at least one") {
		t.Errorf("env_reset must explain that an empty selection is invalid: %s", reset.Description)
	}

	seed, _ := Lookup(EnvToolMiddlewareReset)
	seedProperties, _ := seed.InputSchema["properties"].(map[string]interface{})
	alias, _ := seedProperties["alias"].(map[string]interface{})
	if alias["type"] != "string" || alias["pattern"] != `\S` {
		t.Errorf("middleware_reset_seed must reject a blank alias, got %v", alias)
	}
}

func requiredOf(t *testing.T, tool Tool) map[string]bool {
	t.Helper()

	required := map[string]bool{}
	raw, ok := tool.InputSchema["required"]
	if !ok {
		return required
	}
	list, ok := raw.([]string)
	if !ok {
		t.Fatalf("%s has a required list of type %T", tool.Name, raw)
	}
	for _, name := range list {
		required[name] = true
	}
	return required
}

// The modification request tools share one typed submission contract: each
// creates a single atomic request for a human and never executes it or grants
// permission, and each closes its schema around the arguments it reads. A
// description that promised a direct write, or a replicas argument that
// accepted a string, would misstate what the tool does.
func TestModificationRequestToolsAreTypedSubmissions(t *testing.T) {
	common := []string{"namespace", "apiVersion", "kind", "name", "reason", "idempotencyKey"}
	tests := []struct {
		tool     appv1.ToolName
		required []string
		typed    map[string]string
	}{
		{
			tool:     appv1.ToolRequestScaleWorkload,
			required: []string{"replicas"},
			typed:    map[string]string{"replicas": "integer"},
		},
		{
			tool:     appv1.ToolRequestSetContainerImage,
			required: []string{"container", "image"},
			typed:    map[string]string{"container": "string", "image": "string"},
		},
		{tool: appv1.ToolRequestRestartWorkload},
		{tool: appv1.ToolRequestDeleteWorkload},
		{
			tool:     appv1.ToolRequestCreateDeployment,
			required: []string{"replicas", "container", "image"},
			typed:    map[string]string{"replicas": "integer", "container": "string", "image": "string"},
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.tool), func(t *testing.T) {
			tool, ok := Lookup(string(tt.tool))
			if !ok {
				t.Fatalf("the catalogue does not advertise %s", tt.tool)
			}
			if tool.Class != ClassSubmit || tool.Tier != TierSubmit {
				t.Errorf("%s is class %q at tier %q, want a submission at the submit tier", tool.Name, tool.Class, tool.Tier)
			}
			approval := "automatic approval may execute it immediately"
			for _, phrase := range []string{"single atomic modification request", "human", approval, "does not grant permission"} {
				if !strings.Contains(tool.Description, phrase) {
					t.Errorf("%s description does not say %q: %s", tool.Name, phrase, tool.Description)
				}
			}

			properties, ok := tool.InputSchema["properties"].(map[string]interface{})
			if !ok {
				t.Fatalf("%s has no properties", tool.Name)
			}
			required := requiredOf(t, tool)
			for _, name := range append(append([]string{}, common...), tt.required...) {
				if !required[name] {
					t.Errorf("%s does not require %q", tool.Name, name)
				}
			}
			if required["requestedTimeout"] {
				t.Errorf("%s requires requestedTimeout, which is optional", tool.Name)
			}
			if _, ok := properties["requestedTimeout"]; !ok {
				t.Errorf("%s does not schematise requestedTimeout", tool.Name)
			}
			for name, wantType := range tt.typed {
				property, ok := properties[name].(map[string]interface{})
				if !ok {
					t.Errorf("%s has no %s property", tool.Name, name)
					continue
				}
				if property["type"] != wantType {
					t.Errorf("%s's %s is type %v, want %s", tool.Name, name, property["type"], wantType)
				}
			}
			if want := len(common) + len(tt.required) + 1; len(properties) != want {
				t.Errorf("%s schematises %d properties, want %d", tool.Name, len(properties), want)
			}
		})
	}
}

func TestLookup(t *testing.T) {
	if _, ok := Lookup("describe_group"); !ok {
		t.Error("describe_group was not found")
	}
	if _, ok := Lookup("kubectl_apply"); ok {
		t.Error("an unknown tool was found")
	}
}

func TestAuthorize(t *testing.T) {
	tests := []struct {
		name    string
		session Session
		tool    string
		refused bool
	}{
		{
			name:    "a sandbox session may call a granted write tool",
			session: readySession(),
			tool:    "sandbox_apply",
		},
		{
			name:    "a sandbox session may submit",
			session: readySession(),
			tool:    "propose_change",
		},
		{
			name: "a readonly session may read",
			session: Session{
				UID: "sess-1", Mode: ModeReadOnly,
				Tools: []string{"describe_group"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool: "describe_group",
		},
		{
			name: "a readonly session may render a member",
			session: Session{
				UID: "sess-1", Mode: ModeReadOnly,
				Tools: []string{"render_member"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool: "render_member",
		},
		{
			name: "a readonly session may not write in a sandbox",
			session: Session{
				UID: "sess-1", Mode: ModeReadOnly,
				Tools: []string{"sandbox_apply"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool:    "sandbox_apply",
			refused: true,
		},
		{
			name: "a readonly session cannot submit a change", refused: true,
			session: Session{
				UID: "sess-1", Mode: ModeReadOnly,
				Tools: []string{"propose_change"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool: "propose_change",
		},
		{
			name: "a readonly session may ask for scope",
			session: Session{
				UID: "sess-1", Mode: ModeReadOnly,
				Tools: []string{"request_permission"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool: "request_permission",
		},
		{
			name: "a readonly session may withdraw a request",
			session: Session{
				UID: "sess-1", Mode: ModeReadOnly,
				Tools: []string{"cancel_request"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool: "cancel_request",
		},
		{
			name:    "a session that was never established",
			session: Session{Mode: ModeSandbox, Tools: []string{"describe_group"}},
			tool:    "describe_group",
			refused: true,
		},
		{
			name: "a revoked session",
			session: Session{
				UID: "sess-1", Mode: ModeSandbox, Revoked: true,
				Tools: []string{"describe_group"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool:    "describe_group",
			refused: true,
		},
		{
			name:    "a session without an expiry",
			session: Session{UID: "sess-1", Mode: ModeSandbox, Tools: []string{"describe_group"}},
			tool:    "describe_group",
			refused: true,
		},
		{
			name: "an expired session",
			session: Session{
				UID: "sess-1", Mode: ModeSandbox,
				Tools: []string{"describe_group"}, ExpiresAt: time.Now().Add(-time.Minute),
			},
			tool:    "describe_group",
			refused: true,
		},
		{
			name:    "a tool the session was not granted",
			session: readySession(),
			tool:    "get_logs",
			refused: true,
		},
		{
			name: "a mode this server does not know",
			session: Session{
				UID: "sess-1", Mode: Mode("administrator"),
				Tools: []string{"describe_group"}, ExpiresAt: time.Now().Add(time.Hour),
			},
			tool:    "describe_group",
			refused: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tool, ok := Lookup(tt.tool)
			if !ok {
				t.Fatalf("no such tool: %s", tt.tool)
			}

			err := tt.session.Authorize(tool)
			if tt.refused && err == nil {
				t.Fatalf("Authorize = nil, want a refusal")
			}
			if !tt.refused && err != nil {
				t.Fatalf("Authorize = %v, want the call allowed", err)
			}
		})
	}
}

func TestValidationRequiresLiveSandbox(t *testing.T) {
	group := scopedMCPSession(nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes},
		appv1.ToolRenderMember, appv1.ToolValidateChange)
	readOnly, err := Resolve(group, establishedFrom(t, group))
	if err != nil {
		t.Fatal(err)
	}
	sandbox := readOnly
	sandbox.Mode, sandbox.SandboxNamespaceUID = ModeSandbox, "sandbox-uid"
	expired := sandbox
	expired.SandboxExpiresAt = time.Now().Add(-time.Minute)
	replaced := sandbox
	replaced.SandboxNamespaceUID = ""
	tenant, project := readOnly, readOnly
	tenant.Scope.Kind, project.Scope.Kind = "Tenant", "Project"
	legacy := readySession()
	legacy.Tools = []string{"render_member", "validate_change"}
	legacyRead := legacy
	legacyRead.Mode, legacyRead.SandboxNamespaceUID = ModeReadOnly, ""

	for _, tc := range []struct {
		name    string
		session Session
		allowed bool
	}{
		{"tenant", tenant, false},
		{"project", project, false},
		{"readonly group", readOnly, false},
		{"expired sandbox", expired, false},
		{"replaced sandbox", replaced, false},
		{"live sandbox", sandbox, true},
		{"legacy readonly", legacyRead, false},
		{"legacy sandbox", legacy, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &fakeHandler{result: map[string]any{"manifests": []string{"kind: Pod"}}}
			s := &Server{Session: tc.session, Handler: h}
			rpc := func(method, params string) map[string]any {
				t.Helper()
				raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
				return object(decode(t, raw), "result")
			}
			discovery := rpc("tools/list", `{"_meta":{"kubecube.io/diagnoseTool":"validate_change"}}`)
			names := make(map[string]bool)
			for _, tool := range array(discovery, "tools") {
				names[value(tool.(map[string]any), "name")] = true
			}
			diagnosis := value(object(discovery, "_meta"), "kubecube.io/diagnosis")
			if !names["render_member"] || names["validate_change"] != tc.allowed || strings.Contains(diagnosis, "Selected") != tc.allowed {
				t.Errorf("unexpected preview tools %v, diagnosis %q", names, diagnosis)
			}
			render := rpc("tools/call", `{"name":"render_member","arguments":{"member":"ns/Pod/web","values":{"apiVersion":"v1"}}}`)
			guide := object(object(render, "_meta"), "kubecube.io/guide")
			if !h.called || (len(array(guide, "next")) > 0) != tc.allowed || strings.Contains(value(guide, "summary"), "validate_change") != tc.allowed {
				t.Errorf("unexpected render guidance: %v", render)
			}
			h.called = false
			result := rpc("tools/call", `{"name":"validate_change","arguments":{"manifests":["kind: Pod"]}}`)
			if h.called != tc.allowed || result["isError"] != !tc.allowed {
				t.Errorf("validate_change dispatched = %t, result %v", h.called, result)
			}
		})
	}
}

func TestDeploymentRequestScope(t *testing.T) {
	record := scopedMCPSession(nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes},
		appv1.ToolRequestCreateDeployment, appv1.ToolRequestDeleteWorkload)
	group, err := Resolve(record, establishedFrom(t, record))
	if err != nil {
		t.Fatal(err)
	}
	tenant, project := group, group
	tenant.Scope.Kind, project.Scope.Kind = "Tenant", "Project"
	unselected, noCapability := tenant, tenant
	unselected.Tools = []string{"request_permission"}
	noCapability.Capabilities = nil
	sandbox := group
	sandbox.Mode, sandbox.SandboxNamespaceUID = ModeSandbox, "sandbox-uid"
	expired := sandbox
	expired.SandboxExpiresAt = time.Now().Add(-time.Minute)
	legacy := readySession()
	legacy.Tools = group.Tools
	legacyRead := legacy
	legacyRead.Mode, legacyRead.SandboxNamespaceUID = ModeReadOnly, ""

	for _, tc := range []struct {
		name    string
		session Session
		create  bool
		remove  bool
	}{
		{"tenant", tenant, true, true},
		{"tenant without selection", unselected, false, false},
		{"tenant without Kubernetes", noCapability, false, false},
		{"project", project, true, true},
		{"readonly group", group, true, true},
		{"group sandbox", sandbox, true, true},
		{"expired sandbox", expired, true, true},
		{"legacy readonly", legacyRead, false, false},
		{"legacy sandbox", legacy, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &fakeHandler{result: map[string]any{"requestId": "test", "phase": "Pending"}}
			s := &Server{Session: tc.session, Handler: h}
			seen := map[string]bool{}
			for _, tool := range s.advertised(tc.session) {
				seen[tool["name"].(string)] = true
			}
			for name, allowed := range map[string]bool{"request_create_deployment": tc.create, "request_delete_workload": tc.remove} {
				h.called = false
				raw := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":{}}}`))
				result := object(decode(t, raw), "result")
				if seen[name] != allowed || h.called != allowed || result["isError"] != !allowed {
					t.Errorf("%s listed %v, dispatched %v, want %v, result %v", name, seen[name], h.called, allowed, result)
				}
				if allowed && tc.create {
					guide := object(object(result, "_meta"), "kubecube.io/guide")
					if !strings.Contains(value(guide, "summary"), "follow session policy") {
						t.Errorf("%s does not explain session policy: %v", name, guide)
					}
				}
			}
		})
	}
}

func TestHandleInitialize(t *testing.T) {
	s := &Server{Name: "kubecube-mcp", Version: "dev"}

	reply := decode(t, s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)))

	result, ok := reply["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("reply = %v, want a result", reply)
	}
	if result["protocolVersion"] != ProtocolVersion {
		t.Errorf("protocolVersion = %v, want %s", result["protocolVersion"], ProtocolVersion)
	}
	if _, ok := result["capabilities"].(map[string]interface{})["tools"]; !ok {
		t.Errorf("capabilities = %v, want tools advertised", result["capabilities"])
	}
}

func TestHandleToolsList(t *testing.T) {
	s := &Server{Name: "kubecube-mcp", Version: "dev"}

	reply := decode(t, s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)))

	result, _ := reply["result"].(map[string]interface{})
	tools, _ := result["tools"].([]interface{})
	if len(tools) != len(Catalogue()) {
		t.Fatalf("tools = %d, want %d", len(tools), len(Catalogue()))
	}

	first, _ := tools[0].(map[string]interface{})
	if first["name"] != "list_group_resources" {
		t.Errorf("first tool = %v, want list_group_resources", first["name"])
	}
	if _, ok := first["inputSchema"]; !ok {
		t.Error("a tool was advertised without a schema")
	}
}

func TestHandleToolsCall(t *testing.T) {
	handler := &fakeHandler{result: map[string]interface{}{"members": 3}}
	s := &Server{Session: readySession(), Handler: handler}

	reply := decode(t, s.Handle(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"describe_group","arguments":{}}}`)))

	result, _ := reply["result"].(map[string]interface{})
	if result["isError"] != false {
		t.Fatalf("result = %v, want a successful call", result)
	}
	if text := toolText(t, result); !strings.Contains(text, "members") {
		t.Errorf("text = %q, want the handler's result", text)
	}
	if !handler.called || handler.gotTool.Name != "describe_group" {
		t.Errorf("handler called = %v with %v, want describe_group", handler.called, handler.gotTool.Name)
	}
	if handler.gotSession.UID != "sess-7f3a" {
		t.Errorf("handler got session %q, want the request's session", handler.gotSession.UID)
	}
}

// A refused call must not reach the platform: the surface narrows the scope
// before the platform is asked, so a refusal costs nothing and cannot be
// mistaken for a platform failure.
func TestHandleRefusedCallNeverReachesTheHandler(t *testing.T) {
	handler := &fakeHandler{}
	s := &Server{
		Session: Session{
			UID: "sess-1", Mode: ModeReadOnly,
			Tools: []string{"sandbox_apply"}, ExpiresAt: time.Now().Add(time.Hour),
		},
		Handler: handler,
	}

	reply := decode(t, s.Handle(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sandbox_apply"}}`)))

	result, _ := reply["result"].(map[string]interface{})
	if result["isError"] != true {
		t.Fatalf("result = %v, want the call refused", result)
	}
	if !strings.Contains(toolText(t, result), "readonly") {
		t.Errorf("text = %q, want the reason to name the mode", toolText(t, result))
	}
	if handler.called {
		t.Error("the handler was called for a refused tool")
	}
}

func TestHandleUnknownMethod(t *testing.T) {
	s := &Server{}

	reply := decode(t, s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`)))

	rpcErr, ok := reply["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("reply = %v, want a protocol error", reply)
	}
	if rpcErr["code"] != float64(codeMethodNotFound) {
		t.Errorf("code = %v, want %d", rpcErr["code"], codeMethodNotFound)
	}
}

func TestHandleUnknownTool(t *testing.T) {
	s := &Server{Session: readySession()}

	reply := decode(t, s.Handle(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"kubectl_apply"}}`)))

	if _, ok := reply["error"].(map[string]interface{}); !ok {
		t.Fatalf("reply = %v, want a protocol error", reply)
	}
}

func TestHandleMalformedMessage(t *testing.T) {
	s := &Server{}

	reply := decode(t, s.Handle(context.Background(), []byte(`{`)))

	rpcErr, ok := reply["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("reply = %v, want a parse error", reply)
	}
	if rpcErr["code"] != float64(codeParseError) {
		t.Errorf("code = %v, want %d", rpcErr["code"], codeParseError)
	}
}

func TestHandleNotificationHasNoReply(t *testing.T) {
	s := &Server{}

	if reply := s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); reply != nil {
		t.Fatalf("reply = %s, want none for a notification", reply)
	}
}

func TestHandleWithoutAPlatformSaysSo(t *testing.T) {
	s := &Server{Session: readySession()}

	reply := decode(t, s.Handle(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"describe_group"}}`)))

	result, _ := reply["result"].(map[string]interface{})
	if result["isError"] != true || !strings.Contains(toolText(t, result), "platform") {
		t.Fatalf("result = %v, want a readable failure about the missing platform", result)
	}
}

func TestServeHTTP(t *testing.T) {
	s := &Server{Session: readySession(), Name: "kubecube-mcp", Version: "dev"}
	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`)))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if ct := recorder.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type = %q, want application/json", ct)
	}
	decode(t, recorder.Body.Bytes())

	recorder = httptest.NewRecorder()
	s.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", recorder.Code)
	}
}

func TestServeHTTPResolvesTheSessionPerRequest(t *testing.T) {
	handler := &fakeHandler{result: "ok"}
	s := &Server{
		SessionFrom: func(token string) (Session, error) {
			if token != "good" {
				return Session{}, errors.New("no token")
			}
			return readySession(), nil
		},
		Handler: handler,
	}

	body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"describe_group"}}`

	unauthorized := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	s.ServeHTTP(unauthorized, request)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Errorf("status without a token = %d, want 401", unauthorized.Code)
	}
	if handler.called {
		t.Error("the handler was called without a session")
	}

	authorized := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer good")
	s.ServeHTTP(authorized, request)
	if authorized.Code != http.StatusOK {
		t.Fatalf("status with a token = %d, want 200", authorized.Code)
	}
	if !handler.called {
		t.Error("the handler was not called with a session")
	}
}

// sessionWithTools builds a session granted exactly the tools a test calls.
func sessionWithTools(tools ...string) Session {
	return Session{
		UID:       "sess-7f3a",
		Owner:     "alice",
		Mode:      ModeSandbox,
		Tools:     tools,
		ExpiresAt: time.Now().Add(time.Hour),
	}
}

// errorPayload decodes the JSON a failed call carries: §4.4 makes the text a
// document with a code, a message and optional data, so a test can assert the
// code the model would branch on rather than match a sentence.
func errorPayload(t *testing.T, result map[string]interface{}) map[string]interface{} {
	t.Helper()

	text := toolText(t, result)
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("the error text %q is not JSON: %v", text, err)
	}
	return payload
}

func serve(t *testing.T, s *Server, token, body string) *httptest.ResponseRecorder {
	t.Helper()

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	s.ServeHTTP(recorder, request)
	return recorder
}

// A platform refusal is a tool result, not a transport error: the call was
// understood and answered, and §4.4 makes the answer HTTP 200 with isError. A
// 403 on the outer status would tell an MCP client the protocol failed rather
// than that one object is out of scope.
func TestPlatformRefusalIsAnIsErrorNotATransportError(t *testing.T) {
	handler := &fakeHandler{err: &PlatformRefusal{
		Status: http.StatusForbidden,
		Reason: "the object is not a member of this group",
		Data: map[string]interface{}{
			"hint": map[string]interface{}{"request_permission": true},
		},
	}}
	s := &Server{Session: readySession(), Handler: handler}

	recorder := serve(t, s, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"describe_group"}}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}

	reply := decode(t, recorder.Body.Bytes())
	result, _ := reply["result"].(map[string]interface{})
	if result["isError"] != true {
		t.Fatalf("result = %v, want isError", result)
	}

	payload := errorPayload(t, result)
	if payload["code"] != float64(http.StatusForbidden) {
		t.Errorf("code = %v, want 403", payload["code"])
	}
	data, _ := payload["data"].(map[string]interface{})
	hint, _ := data["hint"].(map[string]interface{})
	if hint["request_permission"] != true {
		t.Errorf("data = %v, want the platform's hint passed through", payload["data"])
	}
}

// A missing argument is the caller's mistake and §4.4 answers it 400; it must
// not be reported as a refusal, which would suggest asking for permissions
// would help.
func TestMissingArgumentIsCode400(t *testing.T) {
	handler := Platform{BaseURL: "http://platform.invalid", Routes: RoutesFor()}
	s := &Server{Session: sessionWithTools("get_resource"), Handler: handler}

	recorder := serve(t, s, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_resource","arguments":{"namespace":"demo","kind":"Deployment","name":"web"}}}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}

	reply := decode(t, recorder.Body.Bytes())
	result, _ := reply["result"].(map[string]interface{})
	if result["isError"] != true {
		t.Fatalf("result = %v, want isError", result)
	}
	if code := errorPayload(t, result)["code"]; code != float64(http.StatusBadRequest) {
		t.Errorf("code = %v, want 400", code)
	}
}

// A platform 401 is the transport's 401 (D2): the token the client holds will
// not start working, so no tool result can help. initialize and tools/list only
// verify locally, so they must still answer 200 for the same token.
func TestPlatformAuthIsTransport401(t *testing.T) {
	s := &Server{
		SessionFrom: func(string) (Session, error) { return readySession(), nil },
		Handler:     &fakeHandler{err: &PlatformAuthError{Reason: "the token is no longer the session's current one"}},
	}

	call := serve(t, s, "revoked", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"describe_group"}}`)
	if call.Code != http.StatusUnauthorized {
		t.Errorf("tools/call status = %d, want 401", call.Code)
	}
	if ct := call.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("401 content type = %q, want application/json", ct)
	}
	decode(t, call.Body.Bytes())

	for _, method := range []string{"initialize", "tools/list"} {
		recorder := serve(t, s, "revoked", `{"jsonrpc":"2.0","id":2,"method":"`+method+`"}`)
		if recorder.Code != http.StatusOK {
			t.Errorf("%s status = %d, want 200: local verification does not touch the platform", method, recorder.Code)
		}
	}
}

// A session calling faster than its bucket allows is answered with isError code
// 429 rather than a transport error: the call is valid and will succeed later.
func TestRateLimitedCallIsCode429(t *testing.T) {
	handler := &fakeHandler{result: map[string]interface{}{"ok": true}}
	s := &Server{
		Session: sessionWithTools("describe_group"),
		Handler: handler,
		Limiter: NewRateLimiter(1, 1),
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"describe_group"}}`

	first := serve(t, s, "", body)
	if first.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", first.Code)
	}
	firstReply := decode(t, first.Body.Bytes())
	if result := firstReply["result"].(map[string]interface{}); result["isError"] != false {
		t.Fatalf("first result = %v, want a successful call", result)
	}

	second := serve(t, s, "", body)
	if second.Code != http.StatusOK {
		t.Fatalf("second status = %d, want 200", second.Code)
	}
	secondReply := decode(t, second.Body.Bytes())
	result := secondReply["result"].(map[string]interface{})
	if result["isError"] != true {
		t.Fatalf("second result = %v, want isError", result)
	}
	payload := errorPayload(t, result)
	if payload["code"] != float64(http.StatusTooManyRequests) {
		t.Errorf("code = %v, want 429", payload["code"])
	}
	data, _ := payload["data"].(map[string]interface{})
	if data["retryAfterSeconds"] == nil {
		t.Errorf("data = %v, want a retry delay", payload["data"])
	}
}

// blockingHandler holds one call open until the test releases it, which is what
// a bounded wait looks like from the server's side.
type blockingHandler struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *blockingHandler) Call(context.Context, Session, Tool, json.RawMessage) (any, error) {
	h.once.Do(func() { close(h.started) })
	<-h.release
	return map[string]interface{}{"phase": "Pending"}, nil
}

// A session may have one bounded wait in flight. A second is answered 429
// immediately rather than queued: waiting is what the caller does when it has
// nothing else to do, and queuing would hold a second connection to learn the
// same answer.
func TestSecondConcurrentAwaitIsCode429(t *testing.T) {
	handler := &blockingHandler{started: make(chan struct{}), release: make(chan struct{})}
	s := &Server{
		Session: sessionWithTools("await_request"),
		Handler: handler,
		Limiter: NewRateLimiter(100, 100),
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"await_request","arguments":{"id":"pr-1"}}}`

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstDone <- serve(t, s, "", body) }()

	<-handler.started

	second := serve(t, s, "", body)
	if second.Code != http.StatusOK {
		t.Fatalf("second status = %d, want 200", second.Code)
	}
	secondReply := decode(t, second.Body.Bytes())
	result := secondReply["result"].(map[string]interface{})
	if result["isError"] != true {
		t.Fatalf("second result = %v, want isError", result)
	}
	if code := errorPayload(t, result)["code"]; code != float64(http.StatusTooManyRequests) {
		t.Errorf("code = %v, want 429", code)
	}

	close(handler.release)

	first := <-firstDone
	if first.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", first.Code)
	}
	firstReply := decode(t, first.Body.Bytes())
	if result := firstReply["result"].(map[string]interface{}); result["isError"] != false {
		t.Fatalf("first result = %v, want the wait to finish", result)
	}

	// The slot is released, so the session can wait again.
	again := &Server{Session: sessionWithTools("await_request"), Handler: &fakeHandler{result: map[string]interface{}{"phase": "Approved"}}, Limiter: s.Limiter}
	recorder := serve(t, again, "", body)
	reply := decode(t, recorder.Body.Bytes())
	if result := reply["result"].(map[string]interface{}); result["isError"] != false {
		t.Fatalf("third wait = %v, want the slot released", result)
	}
}

func toolText(t *testing.T, result map[string]interface{}) string {
	t.Helper()

	content, ok := result["content"].([]interface{})
	if !ok || len(content) == 0 {
		t.Fatalf("result = %v, want content", result)
	}
	first, _ := content[0].(map[string]interface{})
	text, _ := first["text"].(string)
	return text
}
