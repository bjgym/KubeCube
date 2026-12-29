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
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// AgentEnvGatewayCapability distinguishes a delegated gateway operation from
// an operation on a resource-group member in a signed internal grant.
const AgentEnvGatewayCapability = "agentenv_gateway"

const classAgentEnvGateway Class = "G"

// The two catalogues preserve native argument schemas. A fixed environment
// forbids env_id, while user and CI tools take an explicit locator where needed.
//
//go:generate go run -C ../../../kubecube-agentenv/backend ../../KubeCube/pkg/mcp/generate_gateway.go
//go:embed agentenv_gateway.json
var gatewayDefinitions []byte

var gatewayCatalogues = loadGatewayCatalogues()

func loadGatewayCatalogues() map[string]map[string]Tool {
	var tables map[string]map[string]Tool
	if err := json.Unmarshal(gatewayDefinitions, &tables); err != nil {
		panic(err)
	}
	for _, table := range tables {
		for name, tool := range table {
			if name != tool.Name || tool.InputSchema == nil {
				panic("invalid embedded AgentEnv gateway catalogue")
			}
			tool.Class = classAgentEnvGateway
			tool.Tier = environmentToolTier(name)
			table[name] = tool
		}
	}
	tables["ci"] = tables["user"]
	return tables
}

// IsBusinessTool identifies names available only through explicit business grants.
func IsBusinessTool(name appv1.ToolName) bool {
	_, ok := gatewayCatalogues["user"][string(name)]
	return ok && !scope.IsEnvironmentTool(string(name))
}

// ValidateAgentEnvGateway validates an explicit delegation. Ordinary sessions
// and old tokens have no delegation and keep their original authorization.
func ValidateAgentEnvGateway(kind scope.Kind, capabilities []scope.Capability, gateway *appv1.AgentEnvGateway) error {
	if gateway == nil {
		return nil
	}
	if kind != scope.KindTenant && kind != scope.KindProject {
		return fmt.Errorf("agentEnvGateway requires a tenant or project session")
	}
	if !scope.HasCapability(capabilities, scope.CapabilityEnvironment) {
		return fmt.Errorf("agentEnvGateway requires the environment capability")
	}
	return validateGatewaySelection(gateway)
}

func validateGatewaySelection(gateway *appv1.AgentEnvGateway) error {
	tools, ok := gatewayCatalogues[gateway.Scope]
	if !ok {
		return fmt.Errorf("unknown agentEnvGateway scope %q", gateway.Scope)
	}
	if (gateway.Scope == "env") != (gateway.EnvironmentID != "") || strings.TrimSpace(gateway.EnvironmentID) != gateway.EnvironmentID {
		return fmt.Errorf("agentEnvGateway.environmentID must be set only for env scope")
	}
	if len(gateway.Tools) == 0 {
		return fmt.Errorf("agentEnvGateway.tools must explicitly select at least one tool")
	}
	seen := map[string]bool{}
	for _, name := range gateway.Tools {
		if _, found := tools[name]; !found {
			return fmt.Errorf("tool %q is unavailable for agentEnvGateway scope %q", name, gateway.Scope)
		}
		if seen[name] {
			return fmt.Errorf("duplicate agentEnvGateway tool %q", name)
		}
		seen[name] = true
	}
	return nil
}

// AgentEnvGatewayTools returns the native schemas for the selected tools.
// A malformed selection offers nothing.
func AgentEnvGatewayTools(gateway *appv1.AgentEnvGateway) []Tool {
	if gateway == nil || validateGatewaySelection(gateway) != nil {
		return nil
	}
	out := make([]Tool, 0, len(gateway.Tools))
	for _, name := range gateway.Tools {
		out = append(out, gatewayCatalogues[gateway.Scope][name])
	}
	return out
}

// AgentEnvGatewayAllows checks both the native scope and explicit selection.
func AgentEnvGatewayAllows(gateway *appv1.AgentEnvGateway, name string) bool {
	if gateway == nil || validateGatewaySelection(gateway) != nil {
		return false
	}
	for _, selected := range gateway.Tools {
		if selected == name {
			return true
		}
	}
	return false
}

// Only removal of tools (including the entire delegation) is narrowing.
// Changing the target or principal scope requires a newly issued token.
func resolveGateway(live, issued *appv1.AgentEnvGateway) error {
	if live == nil {
		return nil
	}
	if issued == nil || live.Scope != issued.Scope || live.EnvironmentID != issued.EnvironmentID {
		return fmt.Errorf("the session's AgentEnv gateway scope differs from the token")
	}
	for _, name := range live.Tools {
		if !AgentEnvGatewayAllows(issued, name) {
			return fmt.Errorf("the session now grants AgentEnv tool %q outside the token", name)
		}
	}
	return nil
}

// BusinessTools selects only explicit grants. Never infer a grant from a family.
// An explicit selection without an AgentEnvironment keeps the owner's user
// tools; an explicit unique environment stays fixed to its UID, and a malformed
// or ambiguous environment selection grants nothing rather than falling back to
// user tools.
func BusinessTools(spec *appv1.AgentSessionSpec) []Tool {
	if spec == nil || spec.AgentEnvGateway != nil || spec.Scope == nil || spec.Scope.Ref.Cluster == "" || (spec.Scope.Kind != appv1.SessionScopeKindTenant && spec.Scope.Kind != appv1.SessionScopeKindProject) {
		return nil
	}
	enabled := false
	for _, cap := range spec.Capabilities {
		if cap == appv1.SessionCapabilityEnvironment {
			enabled = true
		}
	}
	if !enabled {
		return nil
	}
	access := "user"
	if sel := spec.Selection; sel != nil && sel.Mode != "" && sel.Mode != appv1.SessionSelectionModeAll && sel.Mode != "Inherit" {
		if sel.Mode != appv1.SessionSelectionModeExplicit {
			return nil
		}
		for _, r := range sel.Resources {
			if r.Kind != "AgentEnvironment" {
				continue
			}
			if access == "env" || r.APIVersion != appv1.GroupVersion.String() || r.Name == "" || r.UID == "" || r.Namespace == "" {
				return nil
			}
			access = "env"
		}
	}
	var out []Tool
	for _, name := range spec.Tools {
		if t, ok := gatewayCatalogues[access][string(name)]; ok {
			out = append(out, t)
		}
	}
	return out
}

// EffectiveBusinessTools narrows the configured catalogue without changing the saved grants.
func EffectiveBusinessTools(spec *appv1.AgentSessionSpec) []Tool {
	tools := BusinessTools(spec)
	if len(tools) == 0 {
		return nil
	}
	anchor, fixed := FixedEnvironment(spec.Selection)
	explicit := spec.Selection != nil && spec.Selection.Mode == appv1.SessionSelectionModeExplicit
	out := tools[:0]
	for _, tool := range tools {
		group, kind, op := EnvironmentToolPermission(tool.Name)
		var ns, name, uid string
		if kind == "AgentEnvironment" {
			if explicit && !fixed && modification.IsDirectTool(appv1.ToolName(tool.Name)) {
				continue
			}
			ns, name, uid = anchor.Namespace, anchor.Name, anchor.UID
		}
		if ok, _ := scope.SessionOperationAllowed(spec.Permissions, spec.Scope.Ref.Cluster, group, kind, ns, name, uid, op); ok {
			out = append(out, tool)
		}
	}
	return out
}
