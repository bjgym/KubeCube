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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func scopedMCPSession(selection *appv1.SessionSelection, capabilities []appv1.SessionCapability, tools ...appv1.ToolName) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sess-scoped",
			Namespace: "pivot",
			UID:       types.UID("sess-scoped-uid"),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "alice"},
			Scope: &appv1.SessionScope{
				Kind: appv1.SessionScopeKindResourceGroup,
				Ref: appv1.ScopeRef{
					Name: "web", UID: "group-uid", Cluster: "member-a", Namespace: "pivot",
				},
			},
			Selection:    selection,
			Capabilities: capabilities,
			Tools:        tools,
		},
		Status: appv1.AgentSessionStatus{
			Phase:     appv1.SessionPhaseReady,
			ExpiresAt: &metav1.Time{Time: time.Now().Add(time.Hour)},
			TokenJTI:  "jti-scoped",
		},
	}
}

func envSelection(name string) *appv1.SessionSelection {
	return &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeExplicit,
		Resources: []appv1.TargetObject{{
			Namespace: "demo-space1", APIVersion: "app.kubecube.io/v1",
			Kind: "AgentEnvironment", Name: name, UID: "uid-" + name,
		}},
	}
}

// Acceptance 05: one token carries the resource-group scope, the environment
// selection and the environment capability; it reaches the environment tool
// and not a Kubernetes, Helm or sandbox tool.
func TestAcceptance05OneEnvironmentToken(t *testing.T) {
	session := scopedMCPSession(envSelection("env-1"),
		[]appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
		appv1.ToolAgentEnvironment, appv1.ToolGetResource,
		appv1.ToolListChartVersions, appv1.ToolSandboxApply)
	established := establishedFrom(t, session)
	if !established.Scoped || established.Scope.Kind != scope.KindResourceGroup {
		t.Fatalf("established = %+v, want a scoped token", established)
	}

	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := resolved.Authorize(mustTool(t, "agent_environment")); err != nil {
		t.Errorf("agent_environment = %v, want it granted", err)
	}
	for _, tool := range []string{"get_resource", "list_chart_versions", "sandbox_apply"} {
		if err := resolved.Authorize(mustTool(t, tool)); err == nil {
			t.Errorf("%s = nil, want it refused by the capability or the scope", tool)
		}
	}

	// Discovery is the same gate: the environment tool is listed, the three
	// tools outside the capability are not.
	s := &Server{Session: resolved}
	reply := decode(t, s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	result, _ := reply["result"].(map[string]interface{})
	tools, _ := result["tools"].([]interface{})
	listed := map[string]bool{}
	for _, raw := range tools {
		tool, _ := raw.(map[string]interface{})
		name, _ := tool["name"].(string)
		listed[name] = true
	}
	if !listed["agent_environment"] {
		t.Error("the environment tool was not discovered")
	}
	for _, tool := range []string{"get_resource", "list_chart_versions", "sandbox_apply"} {
		if listed[tool] {
			t.Errorf("%s was discovered outside the session's capability", tool)
		}
	}
}

// A capability added after the token was issued is inherited by an ordinary
// scoped session's existing token. A removed capability narrows immediately.
func TestScopedTokenInheritsCapabilityExpansion(t *testing.T) {
	session := scopedMCPSession(nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes},
		appv1.ToolGetResource, appv1.ToolAgentEnvironment)
	established := establishedFrom(t, session)

	facts, err := scope.FactsOf(session)
	if err != nil {
		t.Fatalf("FactsOf: %v", err)
	}
	facts.Capabilities = append(facts.Capabilities, scope.CapabilityEnvironment)
	resolved, err := ResolveWith(session, established, facts)
	if err != nil {
		t.Fatalf("ResolveWith expansion: %v", err)
	}
	if !scope.HasCapability(resolved.Capabilities, scope.CapabilityEnvironment) {
		t.Fatalf("resolved capabilities = %v, want the live capability", resolved.Capabilities)
	}
	if err := resolved.Authorize(mustTool(t, "agent_environment")); err != nil {
		t.Errorf("agent_environment = %v, want it granted after the expansion", err)
	}

	// Narrowing uses the live list: the agent_environment tool is no longer
	// reachable after the capability was removed.
	facts.Capabilities = []scope.Capability{scope.CapabilityKubernetes}
	session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
	resolved, err = ResolveWith(session, established, facts)
	if err != nil {
		t.Fatalf("ResolveWith narrowing: %v", err)
	}
	if err := resolved.Authorize(mustTool(t, "agent_environment")); err == nil {
		t.Error("agent_environment = nil, want it refused after the capability was removed")
	}
}

// Acceptance 14: expiration and revocation take every capability family down
// together, not just the Kubernetes tools.
func TestAcceptance14ExpiredAndRevokedStopEveryFamily(t *testing.T) {
	tools := []appv1.ToolName{
		appv1.ToolGetResource, appv1.ToolListChartVersions,
		appv1.ToolAgentEnvironment, appv1.ToolSandboxApply,
	}
	session := scopedMCPSession(nil,
		[]appv1.SessionCapability{appv1.SessionCapabilityKubernetes, appv1.SessionCapabilityHelm,
			appv1.SessionCapabilityEnvironment, appv1.SessionCapabilitySandbox},
		tools...)
	established := establishedFrom(t, session)

	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	resolved.ExpiresAt = time.Now().Add(-time.Minute)
	for _, tool := range tools {
		if err := resolved.Authorize(mustTool(t, string(tool))); err == nil {
			t.Errorf("%s = nil, want it refused by the expired session", tool)
		}
	}

	revoked := session
	revoked.Status.Phase = appv1.SessionPhaseRevoked
	if _, err := Resolve(revoked, established); err == nil {
		t.Fatal("Resolve of a revoked session = nil, want a refusal")
	}
	live := resolved
	live.ExpiresAt = time.Now().Add(time.Hour)
	live.Revoked = true
	for _, tool := range tools {
		if err := live.Authorize(mustTool(t, string(tool))); err == nil {
			t.Errorf("%s = nil, want it refused by the revoked session", tool)
		}
	}
}

// A scoped session that loses its sandbox keeps its non-sandbox capabilities
// and can still receive a token for them. Its old token cannot use a sandbox
// recreated under another UID.
func TestScopedSessionSandboxDecoupling(t *testing.T) {
	sandboxExpiry := metav1.NewTime(time.Now().Add(time.Minute))
	session := scopedMCPSession(nil,
		[]appv1.SessionCapability{appv1.SessionCapabilityKubernetes, appv1.SessionCapabilitySandbox},
		appv1.ToolGetResource, appv1.ToolSandboxApply)
	enabled := true
	session.Spec.Sandbox.Enabled = &enabled
	session.Status.SandboxNamespaceUID = "sandbox-uid-1"
	session.Status.SandboxExpiresAt = &sandboxExpiry

	established := establishedFrom(t, session)
	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve with sandbox: %v", err)
	}
	if err := resolved.Authorize(mustTool(t, "sandbox_apply")); err != nil {
		t.Fatalf("sandbox_apply with a live sandbox = %v, want it allowed", err)
	}

	session.Status.SandboxNamespaceUID = ""
	if _, err := SessionClaimsOf(session, "jti-after-expiry", time.Now()); err != nil {
		t.Fatalf("a token for the non-sandbox capabilities after sandbox expiry: %v", err)
	}
	resolved, err = Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve after sandbox expiry: %v", err)
	}
	if err := resolved.Authorize(mustTool(t, "get_resource")); err != nil {
		t.Errorf("get_resource after sandbox expiry = %v, want the session capability to remain", err)
	}
	if err := resolved.Authorize(mustTool(t, "sandbox_apply")); err == nil {
		t.Error("sandbox_apply after sandbox expiry = nil, want a refusal")
	}

	session.Status.SandboxNamespaceUID = "sandbox-uid-2"
	resolved, err = Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve after sandbox replacement: %v", err)
	}
	if err := resolved.Authorize(mustTool(t, "sandbox_apply")); err == nil {
		t.Error("an old token's sandbox write on a recreated sandbox = nil, want a refusal")
	}
	if err := resolved.Authorize(mustTool(t, "get_resource")); err != nil {
		t.Errorf("get_resource after sandbox replacement = %v, want it allowed", err)
	}
}

// Environment tools are filtered by the session's live environment
// capability list as well as by the coarse environment capability. This test
// uses tool names the API enum does not carry yet; the MCP boundary still
// applies the same rule to them.
func TestEnvironmentToolsRespectSessionEnvironmentCapabilities(t *testing.T) {
	session := scopedMCPSession(nil,
		[]appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
		appv1.ToolName("env_describe"), appv1.ToolName("file_read"),
		appv1.ToolName("shell_exec"), appv1.ToolName("env_delete"))
	session.Spec.EnvironmentCapabilities = []appv1.EnvironmentCapability{
		appv1.EnvironmentCapabilityStatus, appv1.EnvironmentCapabilityFileRead,
	}
	established := establishedFrom(t, session)
	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	for _, tool := range []string{"env_describe", "file_read"} {
		if err := resolved.Authorize(mustTool(t, tool)); err != nil {
			t.Errorf("%s = %v, want it allowed by the environment capability list", tool, err)
		}
	}
	for _, tool := range []string{"shell_exec", "env_delete"} {
		if err := resolved.Authorize(mustTool(t, tool)); err == nil {
			t.Errorf("%s = nil, want it refused by the environment capability list", tool)
		}
	}

	s := &Server{Session: resolved}
	reply := decode(t, s.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	result, _ := reply["result"].(map[string]interface{})
	tools, _ := result["tools"].([]interface{})
	listed := map[string]bool{}
	for _, raw := range tools {
		tool, _ := raw.(map[string]interface{})
		name, _ := tool["name"].(string)
		listed[name] = true
	}
	if !listed["env_describe"] || !listed["file_read"] {
		t.Errorf("environment tools granted by the session = %v, want env_describe and file_read", listed)
	}
	if listed["shell_exec"] || listed["env_delete"] {
		t.Errorf("environment tools outside the session capability list = %v, want them absent", listed)
	}
}

// Every environment tool the catalogue can advertise has to be classified by
// the shared capability vocabulary, or discovery and the permission decision
// would disagree about which family it belongs to.
func TestEnvironmentToolsAreClassified(t *testing.T) {
	for _, name := range EnvironmentToolNames() {
		if !scope.IsEnvironmentTool(name) {
			t.Errorf("%s is advertised by the environment catalogue but not classified by the shared scope rules", name)
		}
		if capability, ok := scope.ToolCapability(appv1.ToolName(name)); !ok || capability != scope.CapabilityEnvironment {
			t.Errorf("%s capability = %q (ok=%v), want environment", name, capability, ok)
		}
		if !scope.ScopeAllowsTool(scope.KindResourceGroup, appv1.ToolName(name)) {
			t.Errorf("%s is refused in a resource-group scope", name)
		}
		if scope.ScopeAllowsTool(scope.KindProject, appv1.ToolName(name)) {
			t.Errorf("%s is allowed in a project scope, want the resource-group ceiling", name)
		}
	}
}

// propose_change carries the non-sandbox path the platform's changes handler
// reads: source, complete targets and validation evidence (including Helm
// desired/hooks), while changeSet stays optional for those sources.
func TestProposeChangeSchemaCoversNonSandboxPaths(t *testing.T) {
	tool := mustTool(t, "propose_change")
	properties, ok := tool.InputSchema["properties"].(map[string]interface{})
	if !ok {
		t.Fatal("propose_change has no properties")
	}
	for _, field := range []string{"source", "targets", "evidence"} {
		if _, ok := properties[field]; !ok {
			t.Errorf("propose_change is missing %q", field)
		}
	}
	required, _ := tool.InputSchema["required"].([]string)
	for _, field := range required {
		if field == "changeSet" {
			t.Error("changeSet is required even for a non-sandbox change")
		}
	}
	targets, _ := properties["targets"].(map[string]interface{})
	items, _ := targets["items"].(map[string]interface{})
	itemProps, _ := items["properties"].(map[string]interface{})
	for _, field := range []string{"cluster", "apiVersion", "kind", "namespace", "name", "uid", "operation"} {
		if _, ok := itemProps[field]; !ok {
			t.Errorf("change target is missing %q", field)
		}
	}
	evidence, _ := properties["evidence"].(map[string]interface{})
	evidenceProps, _ := evidence["properties"].(map[string]interface{})
	for _, field := range []string{"source", "digest", "changeRef", "checks", "helm"} {
		if _, ok := evidenceProps[field]; !ok {
			t.Errorf("change evidence is missing %q", field)
		}
	}
	helm, _ := evidenceProps["helm"].(map[string]interface{})
	helmProps, _ := helm["properties"].(map[string]interface{})
	for _, field := range []string{"release", "current", "desired", "added", "modified", "removed", "hooks"} {
		if _, ok := helmProps[field]; !ok {
			t.Errorf("Helm change evidence is missing %q", field)
		}
	}
}

// Acceptance 18: a namespace-grain readonly workspace keeps its existing
// restriction: the grain read tools are reachable and every sandbox, write and
// request tool remains refused.
func TestAcceptance18GrainReadonlySession(t *testing.T) {
	session := grainMCPSession()
	established := establishedFrom(t, session)
	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	for _, tool := range agentgrain.GrainSessionTools() {
		if err := resolved.Authorize(mustTool(t, string(tool))); err != nil {
			t.Errorf("%s = %v, want the grain read tool allowed", tool, err)
		}
	}
	for _, tool := range []appv1.ToolName{
		appv1.ToolSandboxApply, appv1.ToolProposeChange,
		appv1.ToolRequestPermission, appv1.ToolValidateChange,
		appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload, appv1.ToolRequestCreateDeployment,
	} {
		if err := resolved.Authorize(mustTool(t, string(tool))); err == nil {
			t.Errorf("%s = nil, want the grain readonly session to refuse it", tool)
		}
	}
}

func TestScopeProbeMCP(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject, appv1.SessionScopeKindResourceGroup} {
		t.Run(string(kind), func(t *testing.T) {
			session := scopedMCPSession(nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes},
				appv1.ToolDescribeGroup, appv1.ToolListGroupResources, appv1.ToolListPermissions, appv1.ToolRequestPermission, appv1.ToolGetResource)
			session.Spec.Scope.Kind = kind
			live, err := Resolve(session, establishedFrom(t, session))
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, tool := range (&Server{}).advertised(live) {
				seen[tool["name"].(string)] = true
			}
			for _, name := range session.Spec.Tools {
				groupOnly := name == appv1.ToolDescribeGroup || name == appv1.ToolListGroupResources
				want := !groupOnly || kind == appv1.SessionScopeKindResourceGroup
				allowed := live.Authorize(mustTool(t, string(name))) == nil
				if seen[string(name)] != want || allowed != want {
					t.Errorf("%s advertised=%v allowed=%v, want %v", name, seen[string(name)], allowed, want)
				}
			}
		})
	}
}
