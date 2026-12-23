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
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// The tool names exist twice: in the API types, which the platform writes and
// reads, and on this surface, which advertises them. This test is what keeps
// them one vocabulary — a rename on either side fails here instead of silently
// never matching a session's allowlist, which is a mismatch nobody would see
// until a tool call was refused for no visible reason.
//
// The list it compares against is the API's own ToolNames, so adding a tool in
// one place and not the other is a red test rather than a session that can be
// granted a name no tool answers.
func TestCatalogueMatchesTheAPIToolNames(t *testing.T) {
	api := make(map[string]bool)
	for _, name := range appv1.ToolNames() {
		api[string(name)] = true
	}

	// Helm and environment tools are advertised before the API enum carries
	// their individual names: Helm's owner adds its list, and the environment
	// family is admitted through agent_environment. They still have to be
	// advertised exactly once and the API's own names all have to be present.
	provisional := make(map[string]bool)
	for _, tool := range HelmTools() {
		if !api[tool.Name] {
			provisional[tool.Name] = true
		}
	}
	for _, name := range EnvironmentToolNames() {
		if !api[name] {
			provisional[name] = true
		}
	}

	advertised := make(map[string]bool)
	for _, tool := range Catalogue() {
		if advertised[tool.Name] {
			t.Errorf("this surface advertises %q more than once", tool.Name)
		}
		advertised[tool.Name] = true

		if api[tool.Name] {
			delete(api, tool.Name)
			continue
		}
		if !provisional[tool.Name] {
			t.Errorf("this surface advertises %q, which neither the API nor a known tool family names", tool.Name)
			continue
		}
		delete(provisional, tool.Name)
	}

	for name := range api {
		t.Errorf("the API names %q, which this surface does not advertise", name)
	}
	for name := range provisional {
		t.Errorf("the tool family names %q, which this surface does not advertise", name)
	}
}

// Every tool is granted by a session through its API enum, so the catalogue has
// to advertise exactly the enum's order: a client that reads tools/list and a
// controller that writes the allowlist must agree on what "all the tools" is.
func TestCatalogueOrderFollowsTheAPIEnum(t *testing.T) {
	catalogue := Catalogue()
	names := appv1.ToolNames()
	if len(catalogue) < len(names) {
		t.Fatalf("catalogue has %d tools, want at least the API's %d", len(catalogue), len(names))
	}
	for i, name := range names {
		if catalogue[i].Name != string(name) {
			t.Errorf("tool %d = %s, want %s", i, catalogue[i].Name, name)
		}
	}
}
