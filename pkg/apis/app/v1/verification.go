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

package v1

const (
	ToolVerificationStart  ToolName = "verification_start"
	ToolVerificationStatus ToolName = "verification_status"
	ToolVerificationCancel ToolName = "verification_cancel"
)

func IsVerificationTool(tool ToolName) bool {
	return tool == ToolVerificationStart || tool == ToolVerificationStatus || tool == ToolVerificationCancel
}

func HasVerificationTool(tools []ToolName) bool {
	for _, tool := range tools {
		if IsVerificationTool(tool) {
			return true
		}
	}
	return false
}

// IsVerificationSession confines the suite to a single environment anchor.
// A family grant or a developer session does not confer verification rights.
func (s *AgentSession) IsVerificationSession() bool {
	if s == nil || s.Spec.Mode != SessionModeReadOnly || s.WantsSandbox() || s.Spec.Scope == nil || s.Spec.Scope.Kind != SessionScopeKindResourceGroup ||
		len(s.Spec.Tools) != 3 || len(s.Spec.Capabilities) != 1 || s.Spec.Capabilities[0] != SessionCapabilityEnvironment ||
		len(s.Spec.EnvironmentCapabilities) != 1 || s.Spec.EnvironmentCapabilities[0] != EnvironmentCapabilityVerifyReadonlySource {
		return false
	}
	sel := s.Spec.Selection
	if sel == nil || sel.Mode != SessionSelectionModeExplicit || len(sel.Resources) != 1 {
		return false
	}
	target := sel.Resources[0]
	if target.Kind != "AgentEnvironment" || target.APIVersion != GroupVersion.String() || target.UID == "" || target.Name == "" || target.Namespace == "" {
		return false
	}
	seen := map[ToolName]bool{}
	for _, tool := range s.Spec.Tools {
		if !IsVerificationTool(tool) || seen[tool] {
			return false
		}
		seen[tool] = true
	}
	return true
}
