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
	"net/http"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

// A sandbox session gets the whole catalogue, while a readonly session gets
// neither the writes it cannot make nor the modification request tools, which
// only a sandbox session may submit. propose_change and request_permission stay
// on the readonly default because a readonly session may still use them.
func TestDefaultSessionToolsRespectMode(t *testing.T) {
	readonly := defaultSessionTools(appv1.SessionModeReadOnly)
	sandbox := defaultSessionTools(appv1.SessionModeSandbox)

	readonlySet := make(map[appv1.ToolName]bool, len(readonly))
	for _, name := range readonly {
		readonlySet[name] = true
	}
	sandboxSet := make(map[appv1.ToolName]bool, len(sandbox))
	for _, name := range sandbox {
		sandboxSet[name] = true
	}

	if want := len(appv1.ToolNames()) - 1; len(sandbox) != want || sandboxSet[appv1.ToolRequestCreateDeployment] || readonlySet[appv1.ToolRequestCreateDeployment] {
		t.Errorf("group defaults must omit tenant-only deployment creation, got %d sandbox tools, want %d", len(sandbox), want)
	}

	excluded := len(permission.SandboxOnlyRequestTools()) + 1
	for _, name := range appv1.ToolNames() {
		if class := permission.ClassOf(name); class == permission.ClassSandboxWrite || class == permission.ClassOperation {
			excluded++
		}
	}
	if want := len(appv1.ToolNames()) - excluded; len(readonly) != want {
		t.Errorf("the readonly default list has %d tools, want %d", len(readonly), want)
	}

	for _, name := range permission.SandboxOnlyRequestTools() {
		if readonlySet[name] {
			t.Errorf("the readonly default list carries %s, which only a sandbox session may submit", name)
		}
		if !sandboxSet[name] {
			t.Errorf("the sandbox default list omits %s", name)
		}
	}
	for _, name := range []appv1.ToolName{appv1.ToolProposeChange, appv1.ToolRequestPermission} {
		if !readonlySet[name] {
			t.Errorf("the readonly default list omits %s, which a readonly session may still use", name)
		}
	}
	for _, name := range []appv1.ToolName{appv1.ToolSandboxApply, appv1.ToolResourceApply} {
		if readonlySet[name] {
			t.Errorf("the readonly default list carries %s, which its mode refuses", name)
		}
	}
}

// Creating a session without an explicit allowlist resolves the default for
// its mode, so the stored session reflects the same split.
func TestCreateSessionDefaultToolsFollowTheMode(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()
	path := "/api/v1/cube/resourcegroups/" + testNamespace + "/" + testGroupName + "/sessions"

	tests := []struct {
		name string
		body string
		mode appv1.SessionMode
	}{
		{
			name: "readonly",
			body: `{"metadata":{"name":"sess-default-readonly"},"spec":{"mode":"readonly"}}`,
			mode: appv1.SessionModeReadOnly,
		},
		{
			name: "sandbox",
			body: `{"metadata":{"name":"sess-default-sandbox"},"spec":{"mode":"sandbox"}}`,
			mode: appv1.SessionModeSandbox,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := perform(router, http.MethodPost, path, testUser, []byte(tt.body))
			if recorder.Code != http.StatusAccepted {
				t.Fatalf("POST %s session = %d, want 202: %s", tt.name, recorder.Code, recorder.Body.String())
			}
			var answer struct {
				Session appv1.AgentSession `json:"session"`
			}
			decodeInto(t, recorder, &answer)
			if answer.Session.Spec.Mode != tt.mode {
				t.Errorf("mode = %q, want %q", answer.Session.Spec.Mode, tt.mode)
			}

			got := make(map[appv1.ToolName]bool, len(answer.Session.Spec.Tools))
			for _, name := range answer.Session.Spec.Tools {
				got[name] = true
			}
			for _, name := range permission.SandboxOnlyRequestTools() {
				listed := got[name]
				if tt.mode == appv1.SessionModeReadOnly && listed {
					t.Errorf("the readonly session was offered %s", name)
				}
				if tt.mode == appv1.SessionModeSandbox && !listed {
					t.Errorf("the sandbox session was not offered %s", name)
				}
			}
			for _, name := range []appv1.ToolName{appv1.ToolProposeChange, appv1.ToolRequestPermission} {
				if !got[name] {
					t.Errorf("the %s session default omits %s", tt.name, name)
				}
			}
			if want := len(defaultSessionTools(tt.mode)); len(answer.Session.Spec.Tools) != want {
				t.Errorf("the %s session has %d tools, want %d", tt.name, len(answer.Session.Spec.Tools), want)
			}
		})
	}
}
