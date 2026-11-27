/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
