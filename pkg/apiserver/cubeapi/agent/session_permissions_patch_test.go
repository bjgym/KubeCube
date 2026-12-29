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

package agent

import (
	"encoding/json"
	"strings"
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestSessionPermissionsPatchWriteAndClear(t *testing.T) {
	operations := []appv1.SessionKindPermission{{Kind: "Pod", Operations: []string{"get", "logs"}}}
	addition := appv1.SessionObjectPermission{}
	seed := &appv1.AgentSession{}
	seed.Spec.Permissions = &appv1.SessionPermissions{
		Operations: &operations,
		Additions:  []appv1.SessionObjectPermission{addition},
		Restrictions: []appv1.SessionObjectPermission{{
			Cluster:    "member-a",
			Target:     appv1.TargetObject{Kind: "Pod", Name: "worker", UID: "worker-uid"},
			Operations: []string{"exec"},
		}},
	}

	// A patch that does not mention permissions keeps the whole block, and a
	// patch that mentions only one list keeps its siblings. An old client
	// omitting the block therefore cannot remove a restriction.
	merged, err := applySessionMergePatch(seed, []byte(`{"spec":{"permissions":{"additions":[]}}}`))
	if err != nil {
		t.Fatalf("merge additions clear: %v", err)
	}
	normalizeSessionPermissions(merged.Spec.Permissions)
	if merged.Spec.Permissions == nil || merged.Spec.Permissions.Operations == nil ||
		len(*merged.Spec.Permissions.Operations) != 1 ||
		len(merged.Spec.Permissions.Additions) != 0 || len(merged.Spec.Permissions.Restrictions) != 1 {
		t.Fatalf("clearing additions lost the other rules: %+v", merged.Spec.Permissions)
	}

	// An explicitly empty operations table is a deny-all decision and must
	// survive both the patch and serialization instead of becoming an
	// omitted field.
	denyAll, err := applySessionMergePatch(seed, []byte(`{"spec":{"permissions":{"operations":[]}}}`))
	if err != nil {
		t.Fatalf("merge deny all: %v", err)
	}
	normalizeSessionPermissions(denyAll.Spec.Permissions)
	if denyAll.Spec.Permissions == nil || denyAll.Spec.Permissions.Operations == nil ||
		len(*denyAll.Spec.Permissions.Operations) != 0 {
		t.Fatalf("explicit empty operations was lost: %+v", denyAll.Spec.Permissions)
	}
	encoded, err := json.Marshal(denyAll.Spec.Permissions)
	if err != nil {
		t.Fatalf("marshal deny all: %v", err)
	}
	if !strings.Contains(string(encoded), `"operations":[]`) {
		t.Fatalf("explicit empty operations serialized as %s", encoded)
	}

	// An explicit null block restores the legacy behavior and clears every
	// operation and object rule.
	cleared, err := applySessionMergePatch(seed, []byte(`{"spec":{"permissions":null}}`))
	if err != nil {
		t.Fatalf("merge block clear: %v", err)
	}
	normalizeSessionPermissions(cleared.Spec.Permissions)
	if cleared.Spec.Permissions != nil {
		t.Fatalf("clearing permissions kept %+v", cleared.Spec.Permissions)
	}

	// A patch that does not mention permissions at all preserves it.
	untouched, err := applySessionMergePatch(seed, []byte(`{"spec":{"ttl":"1h"}}`))
	if err != nil {
		t.Fatalf("merge unrelated field: %v", err)
	}
	if untouched.Spec.Permissions == nil || len(untouched.Spec.Permissions.Restrictions) != 1 ||
		untouched.Spec.Permissions.Operations == nil || len(*untouched.Spec.Permissions.Operations) != 1 {
		t.Fatalf("unrelated patch changed permissions: %+v", untouched.Spec.Permissions)
	}
}

func TestSavedPreviewIncludesDisabledOperations(t *testing.T) {
	s := &appv1.AgentSession{}
	s.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityEnvironment}
	s.Spec.Tools = []appv1.ToolName{"shell_exec", "project_list"}
	ops := []appv1.SessionKindPermission{{Group: "agentenv.kubecube.io", Kind: "ProjectRepo", Operations: []string{"list"}}}
	s.Spec.Permissions = &appv1.SessionPermissions{Operations: &ops}
	var view effectivePermissionsView
	for _, request := range [][]appv1.SessionKindPermission{nil, ops} {
		seen := map[string]int{}
		for _, row := range view.permissionRows(s, nil, request) {
			for _, op := range row.Operations {
				seen[row.Kind+"/"+op]++
			}
		}
		for _, key := range []string{"ProjectRepo/list", "ProjectRepo/update", "AgentEnvironment/shell_exec", "AgentEnvironment/file_read"} {
			if seen[key] != 1 {
				t.Fatalf("%s: got %d rows", key, seen[key])
			}
		}
	}
}
