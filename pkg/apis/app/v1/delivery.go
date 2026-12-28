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
	ToolEnvVerifySummary   ToolName = "env_verify_summary"
	ToolReleaseList        ToolName = "release_list"
	ToolReleaseGet         ToolName = "release_get"
	ToolReleaseDiff        ToolName = "release_diff"
	ToolReleaseChecks      ToolName = "release_checks"
	ToolReleaseTimeline    ToolName = "release_timeline"
	ToolReleaseEvidenceGet ToolName = "release_evidence_get"
)

func IsDeliveryTool(name ToolName) bool {
	switch name {
	case ToolEnvVerifySummary, ToolReleaseList, ToolReleaseGet, ToolReleaseDiff, ToolReleaseChecks, ToolReleaseTimeline, ToolReleaseEvidenceGet:
		return true
	default:
		return false
	}
}

func HasDeliveryTool(tools []ToolName) bool {
	for _, tool := range tools {
		if IsDeliveryTool(tool) {
			return true
		}
	}
	return false
}

// IsDeliveryObserver separates the pipeline observer from interactive, sandbox
// and submission sessions, including when a client submits a mixed allowlist.
func (s *AgentSession) IsDeliveryObserver() bool {
	if s == nil || s.Spec.Mode != SessionModeReadOnly || len(s.Spec.Tools) == 0 || s.Spec.Scope == nil ||
		s.Spec.Scope.Kind != SessionScopeKindProject || s.Spec.GroupRef != (GroupRef{}) || s.WantsSandbox() ||
		len(s.Spec.Capabilities) != 1 || s.Spec.Capabilities[0] != SessionCapabilityPipeline || len(s.Spec.EnvironmentCapabilities) != 0 {
		return false
	}
	if sel := s.Spec.Selection; sel != nil && ((sel.Mode != "" && sel.Mode != SessionSelectionModeAll && sel.Mode != SessionSelectionModeInherit) ||
		len(sel.Resources)+len(sel.Kinds)+len(sel.MatchLabels) > 0) {
		return false
	}
	seen := map[ToolName]bool{}
	for _, tool := range s.Spec.Tools {
		if !IsDeliveryTool(tool) || seen[tool] {
			return false
		}
		seen[tool] = true
	}
	return true
}
