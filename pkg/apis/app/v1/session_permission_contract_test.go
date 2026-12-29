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

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSessionPermissionsDistinguishOmittedFromEmptyOperations(t *testing.T) {
	var omitted AgentSession
	if err := json.Unmarshal([]byte(`{"spec":{}}`), &omitted); err != nil {
		t.Fatalf("Unmarshal omitted: %v", err)
	}
	if omitted.Spec.Permissions != nil {
		t.Fatalf("omitted permissions = %+v, want nil", omitted.Spec.Permissions)
	}

	var explicit AgentSession
	document := `{"spec":{"permissions":{"operations":[],"additions":[],"restrictions":[]}}}`
	if err := json.Unmarshal([]byte(document), &explicit); err != nil {
		t.Fatalf("Unmarshal explicit empty: %v", err)
	}
	permissions := explicit.Spec.Permissions
	if permissions == nil || permissions.Operations == nil || len(*permissions.Operations) != 0 {
		t.Fatalf("explicit empty operations = %+v, want a present empty table", permissions)
	}
	encoded, err := json.Marshal(permissions)
	if err != nil {
		t.Fatalf("Marshal explicit empty: %v", err)
	}
	if !strings.Contains(string(encoded), `"operations":[]`) {
		t.Fatalf("explicit empty operations serialized as %s, want an empty array", encoded)
	}

	withEntries := SessionPermissions{
		Operations: &[]SessionKindPermission{
			{Group: "", Kind: "Pod", Operations: []string{"get", "logs"}},
			{Group: "app.kubecube.io", Kind: "AgentEnvironment", Operations: []string{"file_read", "browser_click"}},
		},
		Additions: []SessionObjectPermission{{
			Cluster:    "member-a",
			Target:     TargetObject{APIVersion: "v1", Kind: "Pod", Namespace: "space", Name: "web", UID: "pod-uid"},
			Operations: []string{"get", "logs"},
		}},
		Restrictions: []SessionObjectPermission{{
			Cluster:    "member-a",
			Target:     TargetObject{APIVersion: "v1", Kind: "Pod", Namespace: "space", Name: "worker", UID: "worker-uid"},
			Operations: []string{"exec"},
		}},
	}
	encoded, err = json.Marshal(withEntries)
	if err != nil {
		t.Fatalf("Marshal entries: %v", err)
	}
	for _, field := range []string{`"operations"`, `"group":"app.kubecube.io"`, `"target"`, `"cluster":"member-a"`, `"additions"`, `"restrictions"`} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("encoded permissions %s is missing %s", encoded, field)
		}
	}
}
