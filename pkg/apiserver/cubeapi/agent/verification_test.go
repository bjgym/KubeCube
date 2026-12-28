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
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

func TestVerificationThroughMCP(t *testing.T) {
	const sessionKey = "test-qa-session"
	const grantKey = "test-qa-grant"
	s, g := readySession(), groupObject()
	s.Spec.Tools = []appv1.ToolName{appv1.ToolVerificationStart, appv1.ToolVerificationStatus, appv1.ToolVerificationCancel}
	s.Spec.Scope = &appv1.SessionScope{Kind: appv1.SessionScopeKindResourceGroup, Ref: appv1.ScopeRef{Name: g.Name, Namespace: g.Namespace, UID: testGroupUID, Cluster: testCluster}}
	s.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityEnvironment}
	s.Spec.EnvironmentCapabilities = []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityVerifyReadonlySource}
	g.Spec.EnvironmentPolicy.AllowedCapabilities = s.Spec.EnvironmentCapabilities
	s.Spec.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{{APIVersion: "app.kubecube.io/v1", Kind: "AgentEnvironment", Name: "anchor", Namespace: testNamespace, UID: "anchor-1"}}}
	anchor := anchorObject(testNamespace, "anchor", "verification", map[string]string{resourcegroup.Label: testGroupUID})
	anchor.SetUID("anchor-1")
	if err := unstructured.SetNestedField(anchor.Object, "env-1", "spec", "environmentId"); err != nil {
		t.Fatal(err)
	}
	startPlatform(t, []client.Object{s, g}, nil)
	withMemberReads(t, newFakeDynamic(anchor))
	withMemberMapper(t, memberMapper())
	objects := func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
		return []*unstructured.Unstructured{anchor}, nil
	}
	renewed := make(chan string, 2)
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grant, err := mcp.VerifyEnvironmentGrant(grantKey, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), time.Now())
		var body struct {
			Params struct {
				Name      string
				Arguments json.RawMessage
			}
		}
		if err != nil || json.NewDecoder(r.Body).Decode(&body) != nil || grant.EnvironmentID != "env-1" || grant.GroupUID != testGroupUID || grant.AnchorUID != "anchor-1" || grant.SessionTokenJTI != s.Status.TokenJTI || grant.Tool != body.Params.Name || grant.VerificationArgsSHA256 != fmt.Sprintf("%x", sha256.Sum256(body.Params.Arguments)) || len(grant.Capabilities) != 1 || grant.Capabilities[0] != "verify_readonly_source" {
			t.Error("invalid target, authorization, or arguments")
			w.WriteHeader(403)
			return
		}
		state := "running"
		if grant.VerificationHeartbeat {
			if grant.Tool != "verification_status" || string(body.Params.Arguments) != `{"run_id":"qa-1"}` {
				t.Error("heartbeat not bound to run")
			}
			state = "passed"
			renewed <- grant.TokenID
		} else if grant.Tool != "verification_start" || string(body.Params.Arguments) != "{}" {
			t.Error("unexpected forwarded call")
		}
		text := fmt.Sprintf(`{"run_id":"qa-1","status":%q,"env_id":"env-1"}`, state)
		fmt.Fprintf(w, `{"result":{"content":[{"type":"text","text":%q}]}}`, text)
	}))
	defer internal.Close()
	t.Setenv("MCP_TOKEN_SECRET", sessionKey)
	t.Setenv("AGENTENV_MCP_INTERNAL_URL", internal.URL)
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", grantKey)
	router := gin.New()
	AddAgentApisTo(router.Group(agentapi.Prefix, agentmw.AgentAuth(objects, GroupOfSession)))
	cube := httptest.NewTLSServer(router)
	defer cube.Close()
	entry := &mcp.Server{SessionFrom: (mcp.Verifier{Secret: sessionKey}).Session, Handler: mcp.Platform{BaseURL: cube.URL, Client: cube.Client(), Routes: mcp.RoutesFor()}}
	claims, err := mcp.SessionClaimsOf(s, s.Status.TokenJTI, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	token, err := mcp.SignSession(sessionKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	established, err := (mcp.Verifier{Secret: sessionKey}).Verify(token)
	if err != nil || !established.VerificationSession() {
		t.Fatalf("wrong verification token: %v, %+v", err, established)
	}
	check := httptest.NewRequest(http.MethodGet, agentapi.Prefix+"/environment/tools", nil)
	check.Header.Set("Authorization", "Bearer "+token)
	got := httptest.NewRecorder()
	router.ServeHTTP(got, check)
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "verification_start") {
		t.Fatalf("direct discovery %d: %s", got.Code, got.Body.String())
	}
	request := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		entry.ServeHTTP(w, r)
		return w
	}
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if w := request(list); w.Code != 200 || strings.Count(w.Body.String(), `"inputSchema"`) != 3 {
		t.Fatalf("QA catalogue: %d %s", w.Code, w.Body.String())
	}
	direct := httptest.NewRequest(http.MethodGet, agentapi.Group(), nil)
	direct.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, direct)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("QA token reached raw group API: %d", recorder.Code)
	}
	if w := request(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verification_start","arguments":{"env_id":"env-1"}}}`); w.Code != 200 || !strings.Contains(w.Body.String(), "qa-1") {
		t.Fatalf("QA start: %d %s", w.Code, w.Body.String())
	}
	select {
	case id := <-renewed:
		if id == "" {
			t.Fatal("empty grant ID")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("no fresh heartbeat for group verification")
	}
	if err := mustPivotClient(t).Direct().Delete(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if w := request(list); strings.Contains(w.Body.String(), "verification_start") {
		t.Fatal("revoked group retained tools")
	}
}
