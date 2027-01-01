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
	"net/http"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

func TestCreateSessionPermanentTTL(t *testing.T) {
	path := "/api/v1/cube/agentsessions"
	for _, tc := range []struct {
		ttl    string
		capped bool
		want   int
	}{
		{"0s", false, http.StatusAccepted},
		{"0s", true, http.StatusBadRequest},
		{"-1s", false, http.StatusBadRequest},
		{"25h", false, http.StatusBadRequest},
		{"2h", true, http.StatusAccepted},
	} {
		t.Run(tc.ttl, func(t *testing.T) {
			group := groupObject()
			if !tc.capped {
				group.Spec.Agent.MaxSessionTTL = nil
			}
			startPlatform(t, []client.Object{group}, nil)
			withAuthorize(t, allowAll)
			body := `{"metadata":{"name":"sess-ttl"},"spec":{"groupRef":{"name":"` + testGroupName +
				`","namespace":"` + testNamespace + `","cluster":"` + testCluster + `"},"ttl":"` + tc.ttl + `"}}`
			recorder := perform(newManualRouter(), http.MethodPost, path, testUser, []byte(body))
			if recorder.Code != tc.want {
				t.Fatalf("POST ttl %s with cap %t = %d, want %d: %s", tc.ttl, tc.capped, recorder.Code, tc.want, recorder.Body.String())
			}
			if tc.want == http.StatusAccepted {
				var answer struct {
					Session appv1.AgentSession `json:"session"`
				}
				decodeInto(t, recorder, &answer)
				ttl := answer.Session.Spec.TTL
				if ttl == nil || tc.ttl == "0s" && ttl.Duration != 0 {
					t.Fatalf("requested %s, got %v", tc.ttl, ttl)
				}
			}
		})
	}
}

func TestPermanentSessionTokenAndRevocation(t *testing.T) {
	const secret = "unit-test-secret"
	t.Setenv("MCP_TOKEN_SECRET", secret)
	group := groupObject()
	group.Spec.Agent.MaxSessionTTL = nil
	session := sessionObject("permanent", appv1.SessionPhaseReady, "")
	session.Spec.TTL = &metav1.Duration{}
	session.Status.ExpiresAt = &metav1.Time{Time: time.Now().Add(permission.PermanentSessionTTL)}
	startPlatform(t, []client.Object{group, session}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()
	path := "/api/v1/cube/agentsessions/" + testNamespace + "/sess-1"
	recorder := perform(router, http.MethodPost, path+"/token", testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("signing a permanent session token: %d", recorder.Code)
	}
	var answer struct {
		Token string `json:"token"`
	}
	decodeInto(t, recorder, &answer)
	if tokenOf(t, secret, answer.Token).ExpiresAt.Unix() != session.Status.ExpiresAt.Unix() {
		t.Fatal("token did not carry the permanent session deadline")
	}
	if got := perform(router, http.MethodDelete, path, testUser, nil); got.Code != http.StatusOK {
		t.Fatalf("revoking a permanent session: %d", got.Code)
	}
	if got := perform(router, http.MethodPost, path+"/token", testUser, nil); got.Code != http.StatusConflict {
		t.Fatalf("signing after revocation: got %d, want 409", got.Code)
	}
}

func TestRebuildPermanentSessionHonoursNewCapAndExplicitDefault(t *testing.T) {
	previous := sessionObject("previous", appv1.SessionPhaseRevoked, "")
	previous.Spec.TTL = &metav1.Duration{}
	startPlatform(t, []client.Object{groupObject(), previous}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()
	path := "/api/v1/cube/agentsessions"
	body := `{"metadata":{"name":"sess-1"},"recreate":true,"spec":{"groupRef":{"name":"` + testGroupName +
		`","namespace":"` + testNamespace + `","cluster":"` + testCluster + `"}`
	recorder := perform(router, http.MethodPost, path, testUser, []byte(body+`}}`))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("rebuild inherited permanent TTL under a cap: %d %s", recorder.Code, recorder.Body.String())
	}
	recorder = perform(router, http.MethodPost, path, testUser, []byte(body+`,"ttl":null}}`))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("rebuild with explicit default = %d: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Session.Spec.TTL != nil {
		t.Fatalf("explicit default inherited %v", answer.Session.Spec.TTL)
	}
}

// A sandbox alone grants no Kubernetes or environment tools.
func TestDefaultSessionToolsRespectCapabilities(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject, appv1.SessionScopeKindResourceGroup} {
		tools := defaultScopedSessionTools(kind, nil)
		if len(tools) == 0 || appv1.HasDeliveryTool(tools) || appv1.HasDeliveryTool(aiSandboxTools()) {
			t.Fatalf("unexpected defaults for %s: %v", kind, tools)
		}
		for _, tool := range tools {
			if appv1.IsVerificationTool(tool) || permission.ClassOf(tool) == permission.ClassOperation || permission.ClassOf(tool) == permission.ClassSandboxWrite || tool == appv1.ToolAgentEnvironment {
				t.Errorf("default grants %s without a capability", tool)
			}
		}
	}
}

// Creating a session without an explicit allowlist resolves the default for
// its sandbox setting, so the stored session reflects the same split.
func TestCreateSessionDefaultToolsFollowSandbox(t *testing.T) {
	t.Setenv("MCP_SANDBOX_ISOLATED_CLUSTERS", testCluster)
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()
	path := "/api/v1/cube/agentsessions"
	groupRef := `"groupRef":{"name":"` + testGroupName + `","namespace":"` + testNamespace + `","cluster":"` + testCluster + `"}`

	tests := []struct {
		name    string
		body    string
		sandbox bool
	}{
		{
			name:    "readonly",
			body:    `{"metadata":{"name":"sess-default-readonly"},"spec":{` + groupRef + `,"sandbox":{"enabled":false}}}`,
			sandbox: false,
		},
		{
			name:    "sandbox",
			body:    `{"metadata":{"name":"sess-default-sandbox"},"spec":{` + groupRef + `,"sandbox":{"enabled":true}}}`,
			sandbox: true,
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
			if answer.Session.WantsSandbox() != tt.sandbox {
				t.Errorf("sandbox.enabled = %v, want %v", answer.Session.WantsSandbox(), tt.sandbox)
			}

			if answer.Session.Spec.Scope == nil || answer.Session.Spec.Scope.Ref.UID != testGroupUID {
				t.Fatal("group reference did not bind the session scope")
			}
			want := defaultScopedSessionTools(appv1.SessionScopeKindResourceGroup, nil)
			if tt.sandbox {
				want = []appv1.ToolName{appv1.ToolDescribeGroup, appv1.ToolGetRequest, appv1.ToolListRequests, appv1.ToolAwaitRequest, appv1.ToolCancelRequest, appv1.ToolValidateChange, appv1.ToolSandboxApply, appv1.ToolSandboxRollback, appv1.ToolRunSmokeTest, appv1.ToolDestroySandbox, appv1.ToolProposeChange}
			}
			if len(answer.Session.Spec.Tools) != len(want) {
				t.Fatalf("unexpected default tools: %v", answer.Session.Spec.Tools)
			}
			for i, name := range want {
				if answer.Session.Spec.Tools[i] != name {
					t.Fatalf("unexpected tool %s", answer.Session.Spec.Tools[i])
				}
			}
		})
	}
}

func TestRebuildExplicitApprovalReset(t *testing.T) {
	for _, tc := range []struct {
		body  string
		reset bool
	}{
		{`{"recreate":true,"spec":{"ttl":"30m","approval":null}}`, true},
		{`{"recreate":true,"spec":{"ttl":null}}`, false},
		{`{"recreate":true,"spec":{"approval":{"decisionTimeout":"12m"}}}`, false},
	} {
		var req createSessionRequest
		if err := json.Unmarshal([]byte(tc.body), &req); err != nil || req.resetApproval != tc.reset {
			t.Fatalf("body=%s reset=%t err=%v", tc.body, req.resetApproval, err)
		}
	}
}
