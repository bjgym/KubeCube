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

	advertised := make(map[string]bool)
	for _, tool := range Catalogue() {
		advertised[tool.Name] = true
		if !api[tool.Name] {
			t.Errorf("this surface advertises %q, which the API does not name", tool.Name)
			continue
		}
		delete(api, tool.Name)
	}

	for name := range api {
		t.Errorf("the API names %q, which this surface does not advertise", name)
	}
	if len(advertised) != len(appv1.ToolNames()) {
		t.Errorf("the catalogue has %d tools, and the API names %d", len(advertised), len(appv1.ToolNames()))
	}
}

// Every tool is granted by a session through its API enum, so the catalogue has
// to advertise exactly the enum's order: a client that reads tools/list and a
// controller that writes the allowlist must agree on what "all the tools" is.
func TestCatalogueOrderFollowsTheAPIEnum(t *testing.T) {
	catalogue := Catalogue()
	names := appv1.ToolNames()
	if len(catalogue) != len(names) {
		t.Fatalf("catalogue has %d tools, want %d", len(catalogue), len(names))
	}
	for i, name := range names {
		if catalogue[i].Name != string(name) {
			t.Errorf("tool %d = %s, want %s", i, catalogue[i].Name, name)
		}
	}
}
