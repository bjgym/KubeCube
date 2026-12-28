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
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/ownership"
)

func TestDeliveryThroughMCP(t *testing.T) {
	const sessionKey = "synthetic-session"
	const grantKey = "synthetic-internal"
	now := time.Now().UTC().Truncate(time.Second)
	expiry := metav1.NewTime(now.Add(time.Hour))
	s := &appv1.AgentSession{ObjectMeta: metav1.ObjectMeta{Name: "obs", Namespace: "project", UID: "observer"},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "obs"}, Mode: appv1.SessionModeReadOnly, Scope: &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{Name: "orders", UID: "p1"}},
			Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityPipeline},
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, TokenJTI: "session-jti", ExpiresAt: &expiry},
	}
	for _, tool := range mcp.DeliveryTools() {
		s.Spec.Tools = append(s.Spec.Tools, appv1.ToolName(tool.Name))
	}
	grant := &appv1.AgentPermission{ObjectMeta: metav1.ObjectMeta{Name: "read-a", Namespace: s.Namespace, UID: "grant-a", Generation: 1},
		Spec: appv1.AgentPermissionSpec{Source: appv1.PermissionSourceManual, Cluster: testCluster, SessionRef: &appv1.ObjectRef{Namespace: s.Namespace, Name: s.Name, UID: string(s.UID)},
			Effect: appv1.PermissionEffectAllow, Tools: s.Spec.Tools, Namespaces: []string{"a"},
			Target: appv1.PermissionTarget{Objects: []appv1.TargetObject{{APIVersion: "app.kubecube.io/v1", Kind: "ResourceGroup", Namespace: "a", Name: "orders", UID: "a-uid"}}}},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive, ObservedGeneration: 1},
	}
	group := &appv1.ResourceGroup{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "orders", UID: "a-uid"}, Spec: appv1.ResourceGroupSpec{Cluster: testCluster}, Status: appv1.ResourceGroupStatus{Phase: appv1.GroupPhaseReady}}
	project := &tenantv1.Project{ObjectMeta: metav1.ObjectMeta{Name: "orders", UID: "p1"}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "a", Labels: ownership.SpaceLabels("shop", "orders")}}
	startPlatform(t, []client.Object{project, ns, group, s, grant}, nil)
	cli := mustPivotClient(t).Direct()
	var allow atomic.Bool
	allow.Store(true)
	withAuthorize(t, func(_ context.Context, cluster, user string, attrs authorizer.Attributes) error {
		if cluster != testCluster || user != "obs" || attrs.GetNamespace() != "a" || attrs.GetVerb() != "get" || attrs.GetResource() != "resourcegroups" || !allow.Load() {
			return fmt.Errorf("not allowed")
		}
		return nil
	})
	var calls atomic.Int32
	var revoke atomic.Bool
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/mcp/internal/delivery" {
			t.Error("incorrect internal route")
		}
		parts := strings.Split(r.Header.Get("Authorization"), ".")
		if len(parts) != 3 || parts[0] != "Bearer kcdelg1" {
			t.Error("missing internal grant")
			w.WriteHeader(401)
			return
		}
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		mac := hmac.New(sha256.New, []byte(grantKey))
		mac.Write(raw)
		var g struct {
			Groups   []appv1.GroupRef
			Tool     string
			Sid      string
			Aud      string
			Exp, Iat int64
			Digest   string `json:"args_sha256"`
		}
		var body struct {
			Tool      string
			Arguments json.RawMessage
		}
		if !hmac.Equal(sig, mac.Sum(nil)) || json.Unmarshal(raw, &g) != nil || json.NewDecoder(r.Body).Decode(&body) != nil ||
			g.Aud != "kubecube-agentenv-delivery" || g.Tool != body.Tool || g.Sid != "observer" || g.Exp-g.Iat != 60 ||
			len(g.Groups) != 1 || g.Groups[0].UID != "a-uid" || g.Digest != fmt.Sprintf("%x", sha256.Sum256(body.Arguments)) {
			t.Error("grant not bound to projection and request")
		}
		calls.Add(1)
		if revoke.Load() {
			if err := cli.Delete(r.Context(), grant); err != nil {
				t.Error(err)
			}
		}
		_, _ = w.Write([]byte(`{"partial_view":true,"marker":"visible-read"}`))
	}))
	defer internal.Close()
	t.Setenv("MCP_TOKEN_SECRET", sessionKey)
	t.Setenv("AGENTENV_MCP_INTERNAL_URL", internal.URL+"/mcp/internal/environment")
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", grantKey)
	router := gin.New()
	AddAgentApisTo(router.Group(agentapi.Prefix, agentmw.AgentAuth(GroupObjects, GroupOfSession)))
	cube := httptest.NewTLSServer(router)
	defer cube.Close()
	entry := &mcp.Server{SessionFrom: (mcp.Verifier{Secret: sessionKey}).Session, Handler: mcp.Platform{BaseURL: cube.URL, Client: cube.Client(), Routes: mcp.RoutesFor()}}
	claims, err := mcp.SessionClaimsOf(s, s.Status.TokenJTI, now)
	if err != nil {
		t.Fatal(err)
	}
	token, err := mcp.SignSession(sessionKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	request := func(tool, args string) *httptest.ResponseRecorder {
		b := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
		if tool != "" {
			b = fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, args)
		}
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		entry.ServeHTTP(w, r)
		return w
	}
	list := request("", "")
	if list.Code != 200 || strings.Count(list.Body.String(), `"inputSchema"`) != 7 || strings.Contains(list.Body.String(), "propose_change") {
		t.Fatalf("catalogue status=%d body=%s", list.Code, list.Body.String())
	}
	for tool, args := range map[string]string{
		"env_verify_summary": `{"env_id":"stage"}`, "release_get": `{"release_id":"r1"}`, "release_list": `{}`, "release_checks": `{"release_id":"r1"}`,
		"release_timeline": `{"release_id":"r1","limit":1,"cursor":"a.b"}`, "release_diff": `{"release_id":"r1"}`, "release_evidence_get": `{"release_id":"r1","evidence_id":"ev1"}`,
	} {
		w := request(tool, args)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "visible-read") {
			t.Fatalf("%s: %d %s", tool, w.Code, w.Body.String())
		}
	}
	for _, tool := range []string{"propose_change", "request_permission", "get_logs", "browser_click", "helm_upgrade", "resource_apply", "get_resource"} {
		if w := request(tool, `{}`); !strings.Contains(w.Body.String(), `"isError":true`) {
			t.Errorf("did not refuse %s", tool)
		}
	}
	for _, args := range []string{`{"url":"unsafe"}`, `{"limit":101}`, `{"limit":0}`, `{"sort":"other"}`, `{"scope":"all"}`} {
		if w := request("release_list", args); strings.Contains(w.Body.String(), "visible-read") {
			t.Error("accepted invalid arguments")
		}
	}
	if calls.Load() != 7 {
		t.Fatalf("unexpected internal reads %d", calls.Load())
	}
	// The same token cannot bypass MCP via an ordinary agent route.
	for _, route := range []string{agentapi.Permissions(), agentapi.Group(), agentapi.SessionInfo()} {
		r := httptest.NewRequest(http.MethodGet, route, bytes.NewReader(nil))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("non-observer route %s status %d", route, w.Code)
		}
	}
	allow.Store(false)
	if w := request("release_get", `{"release_id":"r1"}`); w.Code != 403 {
		t.Errorf("owner denied status %d", w.Code)
	}
	allow.Store(true)
	revoke.Store(true)
	if w := request("release_list", `{}`); w.Code != 403 || strings.Contains(w.Body.String(), "visible-read") {
		t.Error("stale result released after mid-call revocation")
	}
	if w := request("", ""); w.Code != 200 || strings.Contains(w.Body.String(), "release_list") {
		t.Error("revoked tools still listed")
	}
	if w := request("release_timeline", `{"release_id":"r1","cursor":"a.b"}`); w.Code != 403 {
		t.Errorf("revoked cursor status %d", w.Code)
	}
	if err := cli.Delete(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"", "release_list"} {
		if w := request(tool, `{}`); w.Code != 401 {
			t.Errorf("deleted session %s status %d", tool, w.Code)
		}
	}
	if calls.Load() != 8 {
		t.Errorf("unexpected internal reads %d", calls.Load())
	}
}
