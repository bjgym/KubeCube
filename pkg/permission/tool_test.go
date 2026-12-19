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

package permission

import (
	"testing"

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
)

// Every tool the CRD enumerates must have a class. A tool without one is a tool
// no rule decides, which is the same as one nothing refuses.
func TestEveryToolHasAClass(t *testing.T) {
	for _, name := range appv1.ToolNames() {
		if ClassOf(name) == "" {
			t.Errorf("%s belongs to no class", name)
		}
	}
}

// The classes and the tiers are two vocabularies for the same tools, so they are
// checked against each other rather than kept in step by hand. A tool whose tier
// says "proto write" and whose class says "resource" would be refused by one
// list and allowed by the other.
func TestClassesAgreeWithTheTiers(t *testing.T) {
	for _, tool := range mcp.Catalogue() {
		class := ClassOf(appv1.ToolName(tool.Name))
		if class == "" {
			t.Errorf("%s has no class", tool.Name)
			continue
		}

		allowedTiers := map[Class][]mcp.Tier{
			ClassSession: {mcp.TierRead, mcp.TierSubmit},
			ClassResource: {
				mcp.TierRead,
				mcp.TierPropose,
			},
			ClassSandboxWrite: {mcp.TierSandboxWrite},
			ClassSubmit:       {mcp.TierSubmit},
			ClassOperation:    {mcp.TierOperation},
		}[class]

		matched := false
		for _, tier := range allowedTiers {
			if tool.Tier == tier {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("%s is class %q at tier %q, which the two vocabularies do not allow", tool.Name, class, tool.Tier)
		}
	}
}

// An authorization may only name a resource tool. The other classes are decided
// by the session, its mode and the sandbox's identity, none of which an
// authorization can state.
func TestOnlyResourceToolsAreAuthorizable(t *testing.T) {
	for _, name := range appv1.ToolNames() {
		want := ClassOf(name) == ClassResource
		if got := IsAuthorizable(name); got != want {
			t.Errorf("IsAuthorizable(%s) = %v, want %v for class %q", name, got, want, ClassOf(name))
		}
	}

	authorizable := AuthorizableTools()
	if len(authorizable) != 7 {
		t.Fatalf("len(AuthorizableTools()) = %d, want the seven group-reading tools", len(authorizable))
	}
	for _, name := range authorizable {
		if !IsAuthorizable(name) {
			t.Errorf("%s is listed as authorizable but its class says otherwise", name)
		}
	}
}

// Asking for more scope is the one call that must work before any authorization
// exists: if it needed one, a session could never ask for its first.
func TestRequestPermissionNeedsNoAuthorization(t *testing.T) {
	if class := ClassOf(appv1.ToolRequestPermission); class != ClassSession {
		t.Fatalf("ClassOf(request_permission) = %q, want it to be a session tool", class)
	}

	found := false
	for _, name := range SessionTools() {
		if name == appv1.ToolRequestPermission {
			found = true
			break
		}
	}
	if !found {
		t.Error("SessionTools does not list request_permission, so a fresh session could not ask for anything")
	}
}

// The modification request tools are submissions: they write nothing, so no
// authorization can name them, and a handler refuses one outside a sandbox
// session. They are not session tools either, so a readonly session is not
// offered them by default.
func TestModificationRequestToolsAreSubmitAndNotAuthorizable(t *testing.T) {
	want := []appv1.ToolName{
		appv1.ToolRequestScaleWorkload,
		appv1.ToolRequestSetContainerImage,
		appv1.ToolRequestRestartWorkload,
		appv1.ToolRequestDeleteWorkload,
	}
	got := SandboxOnlyRequestTools()
	if len(got) != len(want) {
		t.Fatalf("SandboxOnlyRequestTools() = %v, want the four modification request tools", got)
	}
	for i, name := range want {
		if got[i] != name {
			t.Errorf("SandboxOnlyRequestTools()[%d] = %s, want %s", i, got[i], name)
		}
		if class := ClassOf(name); class != ClassSubmit {
			t.Errorf("ClassOf(%s) = %q, want %q", name, class, ClassSubmit)
		}
		if IsAuthorizable(name) {
			t.Errorf("IsAuthorizable(%s) = true, want false: a modification request is decided by a human, not a grant", name)
		}
		if !IsSandboxOnlyRequestTool(name) {
			t.Errorf("IsSandboxOnlyRequestTool(%s) = false, want true", name)
		}
		for _, listed := range AuthorizableTools() {
			if listed == name {
				t.Errorf("AuthorizableTools lists %s", name)
			}
		}
		for _, listed := range SessionTools() {
			if listed == name {
				t.Errorf("SessionTools lists %s, but a readonly session may not submit a modification request", name)
			}
		}
	}

	// The returned list is a copy: a caller mutating it cannot change what the
	// package reports next.
	got[0] = appv1.ToolProposeChange
	if SandboxOnlyRequestTools()[0] != appv1.ToolRequestScaleWorkload {
		t.Error("SandboxOnlyRequestTools returned an aliased slice")
	}

	// Existing tools keep their classes: a readonly session may still propose a
	// change and ask for scope.
	if class := ClassOf(appv1.ToolProposeChange); class != ClassSubmit {
		t.Errorf("ClassOf(propose_change) = %q, want %q", class, ClassSubmit)
	}
	if IsSandboxOnlyRequestTool(appv1.ToolProposeChange) {
		t.Error("propose_change is classified as sandbox-only, and a readonly session may still propose a change")
	}
	if class := ClassOf(appv1.ToolRequestPermission); class != ClassSession {
		t.Errorf("ClassOf(request_permission) = %q, want %q", class, ClassSession)
	}
	if IsSandboxOnlyRequestTool(appv1.ToolRequestPermission) {
		t.Error("request_permission is classified as sandbox-only, and a fresh session must be able to ask for scope")
	}
}

func TestParseKind(t *testing.T) {
	tests := []struct {
		in   string
		want schema.GroupVersionKind
	}{
		{"apps/v1/Deployment", schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}},
		{"v1/ConfigMap", schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"}},
		{"serving.knative.dev/v1/Service", schema.GroupVersionKind{Group: "serving.knative.dev", Version: "v1", Kind: "Service"}},
	}

	for _, tt := range tests {
		got, err := ParseKind(tt.in)
		if err != nil {
			t.Fatalf("ParseKind(%q): %v", tt.in, err)
		}
		if got != tt.want {
			t.Errorf("ParseKind(%q) = %+v, want %+v", tt.in, got, tt.want)
		}
		if formatted := FormatKind(got); formatted != tt.in {
			t.Errorf("FormatKind(%+v) = %q, want the string it was read from", got, formatted)
		}
	}
}

// A kind without a version is ambiguous between API groups, and guessing which
// group was meant is how an authorization written for one type reaches another.
func TestParseKindRefusesWhatItCannotRead(t *testing.T) {
	for _, in := range []string{"", "Deployment", "apps//Deployment", "/v1/Deployment", "apps/v1/", "a/b/c/d"} {
		if gvk, err := ParseKind(in); err == nil {
			t.Errorf("ParseKind(%q) = %+v, want a refusal", in, gvk)
		}
	}
}

// The empty scope is what a missing field looks like, and matching it would turn
// an omission into an authorization for everything.
func TestTheEmptyScopeIsEmpty(t *testing.T) {
	if !(Scope{}).Empty() {
		t.Error("the zero Scope is not reported as empty")
	}
	if (Scope{Namespaces: []string{"demo-space1"}}).Empty() {
		t.Error("a scope naming a namespace is reported as empty")
	}
}
