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

package platformmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	corev1 "k8s.io/api/core/v1"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt"
	"k8s.io/api/authentication/v1beta1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	authjwt "github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const testJWTSecret = "platform-mcp-unit-test"

type fakePivot struct {
	clusters      []ClusterSummary
	tenants       []TenantSummary
	projects      []ProjectSummary
	namespaces    []NamespaceSummary
	groups        []ResourceGroupSummary
	sessions      []AgentSessionSummary
	permissions   []RequestSummary
	modifications []RequestSummary
	changes       []RequestSummary
	users         []UserSummary
	// agentPermissions are the authorization records returned by
	// ListAgentPermissions and GetAgentPermission.
	agentPermissions []AgentPermissionSummary
}

func (p *fakePivot) ListClusters(context.Context) ([]ClusterSummary, error) {
	return p.clusters, nil
}

func (p *fakePivot) GetCluster(_ context.Context, name string) (ClusterSummary, error) {
	for _, item := range p.clusters {
		if item.Name == name {
			return item, nil
		}
	}
	return ClusterSummary{}, fmt.Errorf("cluster %s not found", name)
}

func (p *fakePivot) ListTenants(context.Context) ([]TenantSummary, error) {
	return p.tenants, nil
}

func (p *fakePivot) ListProjects(_ context.Context, tenant string) ([]ProjectSummary, error) {
	out := make([]ProjectSummary, 0)
	for _, item := range p.projects {
		if tenant == "" || item.Tenant == tenant {
			out = append(out, item)
		}
	}
	return out, nil
}

func (p *fakePivot) ListNamespaces(_ context.Context, _ string) ([]NamespaceSummary, error) {
	return p.namespaces, nil
}

func (p *fakePivot) ListResourceGroups(_ context.Context, cluster string) ([]ResourceGroupSummary, error) {
	out := make([]ResourceGroupSummary, 0)
	for _, item := range p.groups {
		if cluster == "" || item.Cluster == cluster {
			out = append(out, item)
		}
	}
	return out, nil
}

func (p *fakePivot) GetResourceGroup(_ context.Context, namespace, name string) (ResourceGroupSummary, error) {
	for _, item := range p.groups {
		if item.Namespace == namespace && item.Name == name {
			return item, nil
		}
	}
	return ResourceGroupSummary{}, fmt.Errorf("resource group %s/%s not found", namespace, name)
}

func (p *fakePivot) ListAgentSessions(_ context.Context, namespace, group string) ([]AgentSessionSummary, error) {
	out := make([]AgentSessionSummary, 0)
	for _, item := range p.sessions {
		if namespace != "" && item.Namespace != namespace {
			continue
		}
		if group != "" && item.GroupName != group {
			continue
		}
		out = append(out, item)
	}
	return out, nil
}

func (p *fakePivot) GetAgentSession(_ context.Context, namespace, name string) (AgentSessionSummary, error) {
	for _, item := range p.sessions {
		if item.Namespace == namespace && item.Name == name {
			return item, nil
		}
	}
	return AgentSessionSummary{}, fmt.Errorf("session %s/%s not found", namespace, name)
}

func (p *fakePivot) ListPermissionRequests(context.Context) ([]RequestSummary, error) {
	return p.permissions, nil
}

func (p *fakePivot) ListModificationRequests(context.Context) ([]RequestSummary, error) {
	return p.modifications, nil
}

func (p *fakePivot) ListChangeRequests(context.Context) ([]RequestSummary, error) {
	return p.changes, nil
}

func (p *fakePivot) ListUsers(context.Context) ([]UserSummary, error) {
	return p.users, nil
}

func (p *fakePivot) ListAgentPermissions(context.Context) ([]AgentPermissionSummary, error) {
	return p.agentPermissions, nil
}

func (p *fakePivot) GetAgentPermission(_ context.Context, namespace, name string) (AgentPermissionSummary, error) {
	for _, item := range p.agentPermissions {
		if item.Namespace == namespace && item.Name == name {
			return item, nil
		}
	}
	return AgentPermissionSummary{}, fmt.Errorf("permission %s/%s not found", namespace, name)
}

func (p *fakePivot) ListResourceGroupsIn(ctx context.Context, cluster string) ([]ResourceGroupSummary, error) {
	return p.ListResourceGroups(ctx, cluster)
}

func (p *fakePivot) GetResourceGroupIn(_ context.Context, cluster, namespace, name string) (ResourceGroupSummary, error) {
	for _, item := range p.groups {
		if item.Cluster == cluster && item.Namespace == namespace && item.Name == name {
			return item, nil
		}
	}
	return ResourceGroupSummary{}, fmt.Errorf("resource group %s/%s not found", namespace, name)
}

func (p *fakePivot) ListAgentSessionsIn(ctx context.Context, cluster, namespace, group string) ([]AgentSessionSummary, error) {
	items, err := p.ListAgentSessions(ctx, namespace, group)
	if err != nil {
		return nil, err
	}
	out := make([]AgentSessionSummary, 0, len(items))
	for _, item := range items {
		if item.Cluster == cluster {
			out = append(out, item)
		}
	}
	return out, nil
}

func (p *fakePivot) GetAgentSessionIn(_ context.Context, cluster, namespace, name string) (AgentSessionSummary, error) {
	for _, item := range p.sessions {
		if item.Cluster == cluster && item.Namespace == namespace && item.Name == name {
			return item, nil
		}
	}
	return AgentSessionSummary{}, fmt.Errorf("session %s/%s not found", namespace, name)
}

type fakeGrain struct {
	managed map[string]string
	allowed map[string]bool
}

func (g fakeGrain) ManagedNamespace(cluster string) (string, bool) {
	namespace, ok := g.managed[cluster]
	return namespace, ok
}

func (g fakeGrain) Resolve(cluster, namespace string) (agentgrain.Address, error) {
	if _, ok := g.managed[cluster]; !ok {
		return agentgrain.Address{}, fmt.Errorf("cluster %s is not namespace-grain", cluster)
	}
	return agentgrain.Address{
		Cluster:          cluster,
		ClusterUID:       "uid-" + cluster,
		MemberNamespace:  namespace,
		StorageNamespace: "kubecube-agent-" + cluster + "-" + namespace,
		Grain:            true,
	}, nil
}

func (g fakeGrain) IsAllowed(cluster, user string) bool {
	return g.allowed[cluster] && user == "admin"
}

type fakeAuditQuerier struct {
	records interface{}
	err     error
	user    string
	query   AuditQuery
}

func (q *fakeAuditQuerier) Search(_ context.Context, identity Identity, query AuditQuery) (interface{}, error) {
	q.user = identity.User
	q.query = query
	return q.records, q.err
}

func newHandlerFor(now time.Time, auth AuthorizeFunc, pivot Pivot, grain Grain, audit AuditQuerier) (*Handler, *MemoryGrantStore) {
	store := NewMemoryGrantStore()
	h := NewHandlerWithOptions(Options{
		Grants:       store,
		Pivot:        pivot,
		Grain:        grain,
		AuditQuerier: audit,
		Authorize:    auth,
		Now:          func() time.Time { return now },
	})
	return h, store
}

type authCall struct {
	cluster string
	user    string
	attrs   authorizer.Attributes
}

func newTestHandler(now time.Time, auth AuthorizeFunc) (*Handler, *MemoryGrantStore) {
	store := NewMemoryGrantStore()
	pivot := &fakePivot{
		clusters: []ClusterSummary{{Name: "cluster-a", Description: "demo", Status: "normal"}},
		groups: []ResourceGroupSummary{{
			Namespace: "demo", Name: "web", Cluster: "cluster-a", UID: "group-uid-1", DisplayName: "Web", Phase: "Ready",
		}},
		sessions: []AgentSessionSummary{{
			Namespace: "demo", Name: "web-session", UID: "session-uid-1", Owner: "alice", GroupName: "web",
			GroupUID: "group-uid-1", Cluster: "cluster-a", Phase: "Ready",
		}},
		permissions:   []RequestSummary{{Kind: "PermissionRequest", Namespace: "demo", Name: "pr-1", Phase: "Pending", Requester: "alice"}},
		modifications: []RequestSummary{{Kind: "ModificationRequest", Namespace: "demo", Name: "mr-1", Phase: "PendingUser", Requester: "alice"}},
		changes:       []RequestSummary{{Kind: "ChangeRequest", Namespace: "demo", Name: "cr-1", Phase: "Pending", Requester: "alice"}},
		users:         []UserSummary{{Name: "alice", PlatformAdmin: true}},
	}
	h := NewHandlerWithOptions(Options{
		Grants:    store,
		Pivot:     pivot,
		Authorize: auth,
		Now:       func() time.Time { return now },
	})
	return h, store
}

func consoleToken(t *testing.T, user string) string {
	t.Helper()
	t.Setenv("JWT_SECRET", testJWTSecret)
	token, err := authjwt.GetAuthJwtImpl().GenerateToken(&v1beta1.UserInfo{Username: user})
	if err != nil {
		t.Fatalf("generate console token: %v", err)
	}
	return token
}

func resourceSessionToken(t *testing.T, user string) string {
	t.Helper()
	claims := mcp.SessionClaims{
		SessionUID:       "session-uid-1",
		SessionNamespace: "demo",
		SessionName:      "web-session",
		GroupUID:         "group-uid-1",
		Tools:            []string{"list_group_resources"},
		StandardClaims: jwt.StandardClaims{
			Audience:  "mcp",
			Id:        "jti-1",
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
			Subject:   user,
		},
	}
	token, err := mcp.SignSession(testJWTSecret, claims)
	if err != nil {
		t.Fatalf("sign resource session token: %v", err)
	}
	return token
}

func newMCPRouter(h *Handler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	h.AddPlatformMCPTo(router)
	return router
}

func postJSON(router http.Handler, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

func rpcBody(t *testing.T, tool string, args interface{}) string {
	t.Helper()
	request := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      tool,
			"arguments": args,
		},
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("encode rpc request: %v", err)
	}
	return string(encoded)
}

func decodeRPC(t *testing.T, recorder *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var response map[string]interface{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response %q: %v", recorder.Body.String(), err)
	}
	return response
}

func allowAuthorization(context.Context, string, string, authorizer.Attributes) error {
	return nil
}

func TestAssistantPlatformMCPAssociatesPageAndCannotUseResourceSession(t *testing.T) {
	now := time.Now()
	h, _ := newTestHandler(now, allowAuthorization)
	router := newMCPRouter(h)
	token := consoleToken(t, "alice")

	recorder := postJSON(router, Prefix, rpcBody(t, "get_resource_group", map[string]interface{}{
		"namespace": "demo",
		"name":      "web",
	}), map[string]string{
		"Authorization":   "Bearer " + token,
		HeaderPageContext: `{"route":"/control/agent/resource-groups","cluster":"cluster-a"}`,
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("assistant tools/call = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	if result["isError"].(bool) {
		t.Fatalf("assistant tool call was refused: %s", recorder.Body.String())
	}
	structured := result["structuredContent"].(map[string]interface{})
	navigation, ok := structured["navigation"].(map[string]interface{})
	if !ok {
		t.Fatalf("assistant result has no automatic navigation: %s", recorder.Body.String())
	}
	// The console's group detail route is
	// /control/agent/resource-groups/:namespace/:name and it takes the cluster
	// from the workspace query, so the navigation must name the group's own
	// cluster or the page opens whatever cluster the caller had selected.
	if navigation["path"] != "/control/agent/resource-groups/demo/web?cluster=cluster-a" {
		t.Errorf("navigation path = %v, want the resource group page on its own cluster", navigation["path"])
	}
	resource, _ := navigation["resource"].(map[string]interface{})
	if resource["cluster"] != "cluster-a" {
		t.Errorf("navigation resource cluster = %v, want cluster-a: %s", resource["cluster"], recorder.Body.String())
	}
	// A group whose cluster is unknown keeps the original bare path.
	if path := groupNavigation("demo", "web", "").Path; path != "/control/agent/resource-groups/demo/web" {
		t.Errorf("a group navigation without a cluster changed its path: %s", path)
	}
	meta := result["_meta"].(map[string]interface{})
	if meta["kubecube.io/navigation"] == nil {
		t.Errorf("the MCP result metadata does not carry the navigation: %s", recorder.Body.String())
	}

	// The same tool with a resource MCP session token is an authentication
	// failure: a resource session's scope is not a platform user's RBAC.
	sessionToken := resourceSessionToken(t, "alice")
	recorder = postJSON(router, Prefix, rpcBody(t, "get_resource_group", map[string]interface{}{
		"namespace": "demo",
		"name":      "web",
	}), map[string]string{"Authorization": "Bearer " + sessionToken})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("resource session token on platform MCP = %d, want 401: %s", recorder.Code, recorder.Body.String())
	}
}

func TestAssistantNavigateOnlyEmitsInternalConsoleActions(t *testing.T) {
	h, _ := newTestHandler(time.Now(), allowAuthorization)
	router := newMCPRouter(h)
	headers := map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")}
	const group = "/control/agent/resource-groups/demo/web?cluster=cluster-a"
	for _, path := range []string{group, "https://example.invalid", "/unknown/page"} {
		rec := postJSON(router, Prefix, rpcBody(t, "navigate", map[string]interface{}{"path": path}), headers)
		result := decodeRPC(t, rec)["result"].(map[string]interface{})
		content, _ := result["structuredContent"].(map[string]interface{})
		nav, _ := content["navigation"].(map[string]interface{})
		if path == group {
			if result["isError"] != false || nav["path"] != group {
				t.Fatal("expected navigation to the selected resource group")
			}
		} else if result["isError"] != true || nav != nil {
			t.Errorf("unexpected navigation result for %q", path)
		}
	}
}

func TestAssistantUsesLiveUserRBAC(t *testing.T) {
	var calls []authCall
	auth := func(_ context.Context, cluster, user string, attrs authorizer.Attributes) error {
		calls = append(calls, authCall{cluster: cluster, user: user, attrs: attrs})
		if attrs.GetResource() == "resourcegroups" && attrs.GetVerb() == "get" {
			return fmt.Errorf("denied by test")
		}
		return nil
	}
	h, _ := newTestHandler(time.Now(), auth)
	router := newMCPRouter(h)
	recorder := postJSON(router, Prefix, rpcBody(t, "get_resource_group", map[string]interface{}{
		"namespace": "demo",
		"name":      "web",
	}), map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")})
	if recorder.Code != http.StatusOK {
		t.Fatalf("tools/call = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	if !result["isError"].(bool) {
		t.Fatalf("a denied RBAC call was not refused: %s", recorder.Body.String())
	}
	content := result["content"].([]interface{})[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(content, `"code":403`) {
		t.Errorf("refusal does not carry 403: %s", content)
	}
	if len(calls) != 1 || calls[0].user != "alice" || calls[0].attrs.GetResource() != "resourcegroups" || calls[0].attrs.GetVerb() != "get" {
		t.Errorf("RBAC was asked the wrong question: %+v", calls)
	}
}

func TestExternalPlatformMCPHasNoNavigationAndIsRevocable(t *testing.T) {
	now := time.Now()
	h, store := newTestHandler(now, allowAuthorization)
	grant, token, err := IssueGrant(now, "alice", "vscode", "test client", []string{"get_resource_group", "list_clusters"}, time.Hour)
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}
	if err := store.Create(context.Background(), grant); err != nil {
		t.Fatalf("store grant: %v", err)
	}
	router := newMCPRouter(h)

	recorder := postJSON(router, Prefix, rpcBody(t, "get_resource_group", map[string]interface{}{
		"namespace": "demo",
		"name":      "web",
	}), map[string]string{
		"Authorization":   "Bearer " + token,
		HeaderPageContext: `{"route":"/control/agent/resource-groups"}`,
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("external tools/call = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	structured := result["structuredContent"].(map[string]interface{})
	if _, exists := structured["navigation"]; exists {
		t.Errorf("external result must not carry navigation: %s", recorder.Body.String())
	}
	meta := result["_meta"].(map[string]interface{})
	if _, exists := meta["kubecube.io/navigation"]; exists {
		t.Errorf("external MCP result metadata must not carry navigation: %s", recorder.Body.String())
	}

	// An external grant cannot open console pages even if its tool list names
	// the assistant-only tool.
	grants, err := store.ListByOwner(context.Background(), "alice")
	if err != nil || len(grants) != 1 {
		t.Fatalf("list grants: %v, %v", grants, err)
	}
	grants[0].Tools = append(grants[0].Tools, "navigate")
	if err := store.Update(context.Background(), grants[0]); err != nil {
		t.Fatalf("update grant: %v", err)
	}
	recorder = postJSON(router, Prefix, rpcBody(t, "navigate", map[string]interface{}{
		"path": "/control/agent/resource-groups",
	}), map[string]string{"Authorization": "Bearer " + token})
	response = decodeRPC(t, recorder)
	result = response["result"].(map[string]interface{})
	if !result["isError"].(bool) {
		t.Fatalf("external navigate was allowed: %s", recorder.Body.String())
	}

	// Revocation takes effect on the next call.
	grant, err = store.GetByID(context.Background(), grant.ID)
	if err != nil {
		t.Fatalf("read grant: %v", err)
	}
	grant.Revoked = true
	revokedAt := now
	grant.RevokedAt = &revokedAt
	if err := store.Update(context.Background(), grant); err != nil {
		t.Fatalf("revoke grant: %v", err)
	}
	recorder = postJSON(router, Prefix, rpcBody(t, "list_clusters", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + token})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("revoked grant = %d, want 401: %s", recorder.Code, recorder.Body.String())
	}
	recorder = postJSON(router, Prefix, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		map[string]string{"Authorization": "Bearer " + token})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("revoked grant tools/list = %d, want 401: %s", recorder.Code, recorder.Body.String())
	}
}

func TestToolsListHonoursMode(t *testing.T) {
	now := time.Now()
	h, store := newTestHandler(now, allowAuthorization)
	router := newMCPRouter(h)
	request := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

	assistant := postJSON(router, Prefix, request, map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")})
	if assistant.Code != http.StatusOK {
		t.Fatalf("assistant tools/list = %d: %s", assistant.Code, assistant.Body.String())
	}
	if !toolsListContains(t, assistant, "navigate") {
		t.Errorf("assistant tools/list does not advertise navigate: %s", assistant.Body.String())
	}

	grant, token, err := IssueGrant(now, "alice", "vscode", "", nil, time.Hour)
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}
	if err := store.Create(context.Background(), grant); err != nil {
		t.Fatalf("store grant: %v", err)
	}
	external := postJSON(router, Prefix, request, map[string]string{"Authorization": "Bearer " + token})
	if external.Code != http.StatusOK {
		t.Fatalf("external tools/list = %d: %s", external.Code, external.Body.String())
	}
	if toolsListContains(t, external, "navigate") {
		t.Errorf("external tools/list advertises the assistant-only navigate tool: %s", external.Body.String())
	}
	if !toolsListContains(t, external, "get_resource_group") {
		t.Errorf("external tools/list with an empty allowlist does not advertise get_resource_group: %s", external.Body.String())
	}
}

func toolsListContains(t *testing.T, recorder *httptest.ResponseRecorder, name string) bool {
	t.Helper()
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	for _, raw := range result["tools"].([]interface{}) {
		if raw.(map[string]interface{})["name"] == name {
			return true
		}
	}
	return false
}

func TestExternalUsesLiveUserRBAC(t *testing.T) {
	now := time.Now()
	denied := fmt.Errorf("denied by test")
	var calls []authCall
	auth := func(_ context.Context, cluster, user string, attrs authorizer.Attributes) error {
		calls = append(calls, authCall{cluster: cluster, user: user, attrs: attrs})
		return denied
	}
	h, store := newTestHandler(now, auth)
	grant, token, err := IssueGrant(now, "alice", "vscode", "", []string{"list_clusters"}, time.Hour)
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}
	if err := store.Create(context.Background(), grant); err != nil {
		t.Fatalf("store grant: %v", err)
	}
	router := newMCPRouter(h)
	recorder := postJSON(router, Prefix, rpcBody(t, "list_clusters", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + token})
	if recorder.Code != http.StatusOK {
		t.Fatalf("tools/call = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	if !result["isError"].(bool) {
		t.Fatalf("an external grant bypassed the owner's RBAC: %s", recorder.Body.String())
	}
	if len(calls) != 1 || calls[0].user != "alice" || calls[0].attrs.GetResource() != "clusters" {
		t.Errorf("RBAC was asked the wrong question: %+v", calls)
	}
}

func TestExpiredGrantIsRefused(t *testing.T) {
	now := time.Now()
	h, store := newTestHandler(now, allowAuthorization)
	issuedAt := now.Add(-2 * time.Hour)
	grant, token, err := IssueGrant(issuedAt, "alice", "vscode", "", []string{"list_clusters"}, time.Hour)
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}
	if err := store.Create(context.Background(), grant); err != nil {
		t.Fatalf("store grant: %v", err)
	}
	router := newMCPRouter(h)
	recorder := postJSON(router, Prefix, rpcBody(t, "list_clusters", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + token})
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expired grant = %d, want 401: %s", recorder.Code, recorder.Body.String())
	}
}

func TestExternalGrantToolAllowlistNarrowsToolsList(t *testing.T) {
	now := time.Now()
	h, store := newTestHandler(now, allowAuthorization)
	grant, token, err := IssueGrant(now, "alice", "vscode", "", []string{"list_clusters"}, time.Hour)
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}
	if err := store.Create(context.Background(), grant); err != nil {
		t.Fatalf("store grant: %v", err)
	}
	router := newMCPRouter(h)

	request := map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
	encoded, _ := json.Marshal(request)
	recorder := postJSON(router, Prefix, string(encoded), map[string]string{"Authorization": "Bearer " + token})
	if recorder.Code != http.StatusOK {
		t.Fatalf("tools/list = %d: %s", recorder.Code, recorder.Body.String())
	}
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	tools := result["tools"].([]interface{})
	if len(tools) != 1 {
		t.Fatalf("tools/list = %d tools, want the one granted tool: %s", len(tools), recorder.Body.String())
	}
	name := tools[0].(map[string]interface{})["name"]
	if name != "list_clusters" {
		t.Errorf("tools/list returned %v, want list_clusters", name)
	}
}

func TestGrantManagementAPI(t *testing.T) {
	now := time.Now()
	h, store := newTestHandler(now, allowAuthorization)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(constants.UserName, "alice")
		c.Next()
	})
	var auditedResponse string
	router.Use(func(c *gin.Context) {
		c.Next()
		auditedResponse = c.GetString(constants.EventRespBody)
	})
	h.AddApisTo(router)

	create := postJSON(router, constants.ApiPathRoot+"/platformmcp/grants",
		`{"client":"vscode","description":"personal","tools":["list_clusters"],"expiresInSeconds":3600}`, nil)
	if create.Code != http.StatusOK {
		t.Fatalf("create grant = %d: %s", create.Code, create.Body.String())
	}
	var created map[string]interface{}
	if err := json.Unmarshal(create.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	token, _ := created["token"].(string)
	if !strings.HasPrefix(token, TokenPrefix) {
		t.Fatalf("create did not return a grant token: %s", create.Body.String())
	}
	grantPayload := created["grant"].(map[string]interface{})
	id := grantPayload["id"].(string)
	if _, leaked := grantPayload["tokenHash"]; leaked {
		t.Fatalf("the console grant view leaked the token digest: %s", create.Body.String())
	}
	if strings.Contains(auditedResponse, token) {
		t.Fatalf("the audited response body contains the one-time grant token: %s", auditedResponse)
	}
	if !strings.Contains(auditedResponse, `"grant"`) {
		t.Errorf("the audited response body is not the redacted grant view: %q", auditedResponse)
	}

	list := httptest.NewRequest(http.MethodGet, constants.ApiPathRoot+"/platformmcp/grants", nil)
	listRecorder := httptest.NewRecorder()
	router.ServeHTTP(listRecorder, list)
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("list grants = %d: %s", listRecorder.Code, listRecorder.Body.String())
	}
	var listed map[string]interface{}
	_ = json.Unmarshal(listRecorder.Body.Bytes(), &listed)
	items := listed["items"].([]interface{})
	if len(items) != 1 {
		t.Fatalf("list grants = %d, want 1: %s", len(items), listRecorder.Body.String())
	}

	revoke := httptest.NewRequest(http.MethodDelete, constants.ApiPathRoot+"/platformmcp/grants/"+id, nil)
	revokeRecorder := httptest.NewRecorder()
	router.ServeHTTP(revokeRecorder, revoke)
	if revokeRecorder.Code != http.StatusOK {
		t.Fatalf("revoke grant = %d: %s", revokeRecorder.Code, revokeRecorder.Body.String())
	}
	grant, err := store.GetByID(context.Background(), id)
	if err != nil || !grant.Revoked {
		t.Fatalf("grant was not revoked: %+v, %v", grant, err)
	}

	// The token issued before the revoke is refused on the next MCP call.
	mcpRouter := newMCPRouter(h)
	before := postJSON(mcpRouter, Prefix, rpcBody(t, "list_clusters", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + token})
	if before.Code != http.StatusUnauthorized {
		t.Fatalf("revoked grant token = %d, want 401: %s", before.Code, before.Body.String())
	}
}

func TestAssistantOnlyToolsAreNotGrantable(t *testing.T) {
	h, _ := newTestHandler(time.Now(), allowAuthorization)
	if _, err := h.validateGrantTools([]string{"navigate"}); err == nil {
		t.Fatal("validateGrantTools accepted the assistant-only navigate tool")
	}
	if _, err := h.validateGrantTools([]string{"no_such_tool"}); err == nil {
		t.Fatal("validateGrantTools accepted an unknown tool")
	}
}

func TestAuditRecordsPlatformToolCall(t *testing.T) {
	now := time.Now()
	h, _ := newTestHandler(now, allowAuthorization)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	var events []*audit.Event
	router.POST(Prefix, h.Auth(), auditWith(func(c *gin.Context, event *audit.Event) {
		events = append(events, event)
	}), h.serveMCP)

	recorder := postJSON(router, Prefix, rpcBody(t, "get_resource_group", map[string]interface{}{
		"namespace": "demo",
		"name":      "web",
	}), map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")})
	if recorder.Code != http.StatusOK {
		t.Fatalf("tools/call = %d: %s", recorder.Code, recorder.Body.String())
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	event := events[0]
	if event.EventName != EventNameToolCall || event.EventType != EventTypeToolCall {
		t.Errorf("audit event = %s/%s, want %s/%s", event.EventName, event.EventType, EventNameToolCall, EventTypeToolCall)
	}
	if event.Tool != "get_resource_group" || event.Decision != "allow" {
		t.Errorf("audit tool/decision = %s/%s, want get_resource_group/allow", event.Tool, event.Decision)
	}
	if event.ArgsHash == "" {
		t.Error("audit event has no argument digest")
	}
	if !strings.Contains(event.RequestParameters, `"owner":"alice"`) {
		t.Errorf("audit parameters do not name the platform user: %s", event.RequestParameters)
	}
}

func TestListAgentPermissionsFiltersByRBAC(t *testing.T) {
	now := time.Now()
	pivot := &fakePivot{
		agentPermissions: []AgentPermissionSummary{
			{Namespace: "tenant-a", Name: "ap-a", Effect: "Allow", GroupName: "web", Cluster: "cluster-a"},
			{Namespace: "tenant-b", Name: "ap-b", Effect: "Allow", GroupName: "other", Cluster: "cluster-a"},
		},
	}
	auth := func(_ context.Context, _ string, _ string, attrs authorizer.Attributes) error {
		if attrs.GetResource() != "agentpermissions" {
			return nil
		}
		if attrs.GetNamespace() == "tenant-a" {
			return nil
		}
		return fmt.Errorf("denied")
	}
	h, _ := newHandlerFor(now, auth, pivot, nil, nil)
	router := newMCPRouter(h)
	recorder := postJSON(router, Prefix, rpcBody(t, "list_agent_permissions", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")})
	if recorder.Code != http.StatusOK {
		t.Fatalf("list_agent_permissions = %d: %s", recorder.Code, recorder.Body.String())
	}
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	if result["isError"].(bool) {
		t.Fatalf("list_agent_permissions was refused: %s", recorder.Body.String())
	}
	items := result["structuredContent"].(map[string]interface{})["result"].(map[string]interface{})["items"].([]interface{})
	if len(items) != 1 {
		t.Fatalf("list_agent_permissions returned %d items, want only tenant-a: %s", len(items), recorder.Body.String())
	}
	item := items[0].(map[string]interface{})
	if item["namespace"] != "tenant-a" || item["name"] != "ap-a" {
		t.Errorf("list_agent_permissions leaked another tenant: %s", recorder.Body.String())
	}
}

func TestListAuditRecordsUsesQuerierAndKeepsExternalNavigationFree(t *testing.T) {
	now := time.Now()
	pivot := &fakePivot{}
	querier := &fakeAuditQuerier{records: map[string]interface{}{"Total": 1, "Events": []interface{}{}}}
	h, store := newHandlerFor(now, allowAuthorization, pivot, nil, querier)
	router := newMCPRouter(h)

	assistant := postJSON(router, Prefix, rpcBody(t, "list_audit_records", map[string]interface{}{
		"tool": "get_resource_group",
		"page": 2,
	}), map[string]string{"Authorization": "Bearer " + consoleToken(t, "admin")})
	if assistant.Code != http.StatusOK {
		t.Fatalf("list_audit_records = %d: %s", assistant.Code, assistant.Body.String())
	}
	response := decodeRPC(t, assistant)
	result := response["result"].(map[string]interface{})
	if result["isError"].(bool) {
		t.Fatalf("list_audit_records was refused: %s", assistant.Body.String())
	}
	structured := result["structuredContent"].(map[string]interface{})
	if structured["navigation"] == nil {
		t.Errorf("assistant audit query has no navigation: %s", assistant.Body.String())
	}
	if querier.user != "admin" || querier.query.Tool != "get_resource_group" || querier.query.Page != 2 {
		t.Errorf("audit querier saw user=%q query=%+v", querier.user, querier.query)
	}

	grant, token, err := IssueGrant(now, "admin", "vscode", "", []string{"list_audit_records"}, time.Hour)
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}
	if err := store.Create(context.Background(), grant); err != nil {
		t.Fatalf("store grant: %v", err)
	}
	external := postJSON(router, Prefix, rpcBody(t, "list_audit_records", map[string]interface{}{"tool": "get_resource_group"}),
		map[string]string{"Authorization": "Bearer " + token})
	if external.Code != http.StatusOK {
		t.Fatalf("external list_audit_records = %d: %s", external.Code, external.Body.String())
	}
	response = decodeRPC(t, external)
	result = response["result"].(map[string]interface{})
	structured = result["structuredContent"].(map[string]interface{})
	if _, exists := structured["navigation"]; exists {
		t.Errorf("external audit query carried navigation: %s", external.Body.String())
	}
}

func TestPrepareToolsReturnConfirmationAndNoExternalNavigation(t *testing.T) {
	now := time.Now()
	pivot := &fakePivot{groups: []ResourceGroupSummary{{Namespace: "demo", Name: "web", Cluster: "cluster-a", UID: "uid-web"}}}
	h, store := newHandlerFor(now, allowAuthorization, pivot, nil, nil)
	h.handoffClient = fake.NewClientBuilder().Build()
	router := newMCPRouter(h)

	args := map[string]interface{}{
		"action": "declare", "cluster": "cluster-a", "namespace": "demo", "group": "web",
		"apiVersion": "apps/v1", "kind": "Deployment", "name": "frontend",
	}
	assistant := postJSON(router, Prefix, rpcBody(t, "prepare_resource_group_member", args),
		map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")})
	if assistant.Code != http.StatusOK {
		t.Fatalf("prepare_resource_group_member = %d: %s", assistant.Code, assistant.Body.String())
	}
	response := decodeRPC(t, assistant)
	result := response["result"].(map[string]interface{})
	if result["isError"].(bool) {
		t.Fatalf("prepare tool was refused: %s", assistant.Body.String())
	}
	structured := result["structuredContent"].(map[string]interface{})
	navigation, ok := structured["navigation"].(map[string]interface{})
	if !ok {
		t.Fatalf("assistant prepare result has no navigation: %s", assistant.Body.String())
	}
	if !strings.Contains(navigation["path"].(string), "/control/agent/resource-groups/demo/web") {
		t.Errorf("prepare navigation = %v", navigation["path"])
	}
	prepared := structured["result"].(map[string]interface{})
	if prepared["requiresHumanSubmit"] != true || prepared["consolePath"] == nil {
		t.Errorf("prepare result is not a confirmation: %s", assistant.Body.String())
	}

	grant, token, err := IssueGrant(now, "alice", "vscode", "", []string{"prepare_resource_group_member"}, time.Hour)
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}
	if err := store.Create(context.Background(), grant); err != nil {
		t.Fatalf("store grant: %v", err)
	}
	external := postJSON(router, Prefix, rpcBody(t, "prepare_resource_group_member", args),
		map[string]string{"Authorization": "Bearer " + token})
	response = decodeRPC(t, external)
	result = response["result"].(map[string]interface{})
	structured = result["structuredContent"].(map[string]interface{})
	if _, exists := structured["navigation"]; exists {
		t.Errorf("external prepare result carried navigation: %s", external.Body.String())
	}
	prepared = structured["result"].(map[string]interface{})
	if prepared["requiresHumanSubmit"] != true || prepared["consolePath"] != nil || prepared["handoff"] == nil {
		t.Fatal("external result must carry a handoff without browser state")
	}
	u, err := url.Parse(prepared["handoff"].(map[string]interface{})["openUrl"].(string))
	if err != nil || u.RawQuery != "" || !strings.HasPrefix(u.Fragment, "handoff=") {
		t.Fatal("invalid handoff link")
	}
	ref := strings.TrimPrefix(u.Fragment, "handoff=")
	body, _ := json.Marshal(gin.H{"ref": ref})
	var secrets corev1.SecretList
	if err := h.handoffClient.List(context.Background(), &secrets); err != nil || len(secrets.Items) != 1 {
		t.Fatal("expected one server-side draft")
	}
	for _, data := range secrets.Items[0].Data {
		if bytes.Contains(data, []byte(ref)) || bytes.Contains(data, []byte(token)) {
			t.Fatal("handoff stored a raw reference or credential")
		}
	}
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set(constants.UserName, c.GetHeader("Test-User")) })
	h.AddApisTo(r)
	consume := func(user string) *httptest.ResponseRecorder {
		return postJSON(r, constants.ApiPathRoot+"/platformmcp/handoffs/consume", string(body), map[string]string{"Test-User": user})
	}
	if consume("not-the-owner").Code < 400 {
		t.Fatal("another user consumed the draft")
	}
	pivot.groups[0].UID = "replacement"
	if consume(grant.Owner).Code < 400 {
		t.Fatal("same-name replacement accepted")
	}
	pivot.groups[0].UID = "uid-web"
	got := consume(grant.Owner)
	if got.Code != 200 || !strings.Contains(got.Body.String(), prepared["draftId"].(string)) || strings.Contains(got.Body.String(), ref) {
		t.Fatalf("owner could not recover the same draft: %d", got.Code)
	}
	if consume(grant.Owner).Code < 400 {
		t.Fatal("handoff was reusable")
	}
}

func TestPrepareAgentSessionSchemaAndPrefill(t *testing.T) {
	now := time.Now()
	h, _ := newHandlerFor(now, allowAuthorization, &fakePivot{groups: []ResourceGroupSummary{{Namespace: "demo", Name: "web", Cluster: "cluster-a", UID: "uid-web"}}}, nil, nil)
	router := newMCPRouter(h)
	headers := map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")}

	listed := decodeRPC(t, postJSON(router, Prefix, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, headers))
	var properties map[string]interface{}
	for _, raw := range listed["result"].(map[string]interface{})["tools"].([]interface{}) {
		tool := raw.(map[string]interface{})
		if tool["name"] == "prepare_agent_session" {
			properties = tool["inputSchema"].(map[string]interface{})["properties"].(map[string]interface{})
		}
	}
	if properties == nil {
		t.Fatal("prepare_agent_session is missing from tools/list")
	}
	for _, key := range []string{"action", "cluster", "namespace", "group", "session", "ttl"} {
		if _, exists := properties[key]; !exists {
			t.Errorf("prepare_agent_session lost the accepted %q input", key)
		}
	}
	if len(properties) != 6 {
		t.Errorf("prepare_agent_session advertises %d inputs, want 6: %v", len(properties), properties)
	}

	recorder := postJSON(router, Prefix, rpcBody(t, "prepare_agent_session", map[string]interface{}{
		"action": "create", "cluster": "cluster-a", "namespace": "demo", "group": "web",
		"session": "staging", "ttl": "2h",
	}), headers)
	result := decodeRPC(t, recorder)["result"].(map[string]interface{})
	if result["isError"].(bool) {
		t.Fatalf("prepare_agent_session = %s", recorder.Body.String())
	}
	prepared := result["structuredContent"].(map[string]interface{})["result"].(map[string]interface{})
	prefill := prepared["fields"].(map[string]interface{})
	if len(prefill) != 2 || prepared["action"] != "agent_session_create" || prefill["session"] != "staging" || prefill["ttl"] != "2h" {
		t.Errorf("prepare_agent_session prefill = %v", prefill)
	}
}

func TestPrepareToolStillChecksRBAC(t *testing.T) {
	now := time.Now()
	h, _ := newHandlerFor(now, func(context.Context, string, string, authorizer.Attributes) error {
		return fmt.Errorf("denied")
	}, &fakePivot{}, nil, nil)
	router := newMCPRouter(h)
	recorder := postJSON(router, Prefix, rpcBody(t, "prepare_platform_user", map[string]interface{}{
		"username": "alice", "area": "user",
	}), map[string]string{"Authorization": "Bearer " + consoleToken(t, "alice")})
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	if !result["isError"].(bool) {
		t.Fatalf("a denied prepare tool was not refused: %s", recorder.Body.String())
	}
}

func TestGrainWorkspaceRequiresPlatformAdminAndUsesLogicalNamespace(t *testing.T) {
	now := time.Now()
	pivot := &fakePivot{
		groups: []ResourceGroupSummary{{
			Namespace: "demo", Name: "web", Cluster: "grain-1", Grain: true, UID: "group-uid-1",
		}},
		sessions: []AgentSessionSummary{{
			Namespace: "demo", Name: "web-session", Cluster: "grain-1", Grain: true,
			GroupName: "web", GroupUID: "group-uid-1", Phase: "Ready",
		}},
	}
	grain := fakeGrain{
		managed: map[string]string{"grain-1": "demo"},
		allowed: map[string]bool{"grain-1": true},
	}
	h, _ := newHandlerFor(now, allowAuthorization, pivot, grain, nil)
	router := newMCPRouter(h)

	admin := consoleToken(t, "admin")
	recorder := postJSON(router, Prefix, rpcBody(t, "list_resource_groups", map[string]interface{}{"cluster": "grain-1"}),
		map[string]string{"Authorization": "Bearer " + admin})
	response := decodeRPC(t, recorder)
	result := response["result"].(map[string]interface{})
	if result["isError"].(bool) {
		t.Fatalf("platform admin grain list was refused: %s", recorder.Body.String())
	}
	items := result["structuredContent"].(map[string]interface{})["result"].(map[string]interface{})["items"].([]interface{})
	if len(items) != 1 || items[0].(map[string]interface{})["namespace"] != "demo" {
		t.Fatalf("grain list did not present the logical namespace: %s", recorder.Body.String())
	}

	alice := consoleToken(t, "alice")
	recorder = postJSON(router, Prefix, rpcBody(t, "list_resource_groups", map[string]interface{}{"cluster": "grain-1"}),
		map[string]string{"Authorization": "Bearer " + alice})
	response = decodeRPC(t, recorder)
	result = response["result"].(map[string]interface{})
	if !result["isError"].(bool) {
		t.Fatalf("a non-admin was allowed into a namespace-grain workspace: %s", recorder.Body.String())
	}

	recorder = postJSON(router, Prefix, rpcBody(t, "list_resource_groups", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + admin})
	response = decodeRPC(t, recorder)
	result = response["result"].(map[string]interface{})
	items = result["structuredContent"].(map[string]interface{})["result"].(map[string]interface{})["items"].([]interface{})
	if len(items) != 0 {
		t.Fatalf("a platform-wide list exposed a grain storage record: %s", recorder.Body.String())
	}

	recorder = postJSON(router, Prefix, rpcBody(t, "get_resource_group", map[string]interface{}{
		"cluster": "grain-1", "namespace": "demo", "name": "web",
	}), map[string]string{"Authorization": "Bearer " + admin})
	response = decodeRPC(t, recorder)
	result = response["result"].(map[string]interface{})
	if result["isError"].(bool) {
		t.Fatalf("platform admin grain get was refused: %s", recorder.Body.String())
	}
	group := result["structuredContent"].(map[string]interface{})["result"].(map[string]interface{})
	if group["namespace"] != "demo" {
		t.Errorf("grain get did not present the logical namespace: %s", recorder.Body.String())
	}
}

func TestLiveRBACRevocationTakesEffectOnNextCall(t *testing.T) {
	now := time.Now()
	allowed := true
	auth := func(context.Context, string, string, authorizer.Attributes) error {
		if allowed {
			return nil
		}
		return fmt.Errorf("the grant was removed")
	}
	h, _ := newHandlerFor(now, auth, &fakePivot{
		clusters: []ClusterSummary{{Name: "cluster-a"}},
	}, nil, nil)
	router := newMCPRouter(h)
	token := consoleToken(t, "alice")

	first := postJSON(router, Prefix, rpcBody(t, "list_clusters", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + token})
	response := decodeRPC(t, first)
	if response["result"].(map[string]interface{})["isError"].(bool) {
		t.Fatalf("the first call was refused: %s", first.Body.String())
	}
	allowed = false
	second := postJSON(router, Prefix, rpcBody(t, "list_clusters", map[string]interface{}{}),
		map[string]string{"Authorization": "Bearer " + token})
	response = decodeRPC(t, second)
	if !response["result"].(map[string]interface{})["isError"].(bool) {
		t.Fatalf("RBAC removal did not take effect on the next call: %s", second.Body.String())
	}
}

func TestHandoffExpiryAndCleanup(t *testing.T) {
	now := time.Now()
	h, _ := newTestHandler(now, allowAuthorization)
	h.Now = func() time.Time { return now }
	h.handoffClient = fake.NewClientBuilder().Build()
	ctx := context.Background()
	id := Identity{User: "alice", Mode: ModeExternal, GrantID: "short", ExpiresAt: now.Add(time.Minute)}
	_, expiry, err := h.issueHandoff(ctx, id, "prepare_platform_user", json.RawMessage("{}"), "draft", "")
	if err != nil || !expiry.Equal(id.ExpiresAt) {
		t.Fatal("expiry must not exceed the grant", err)
	}
	id.ExpiresAt = now.Add(time.Hour)
	_, expiry, err = h.issueHandoff(ctx, id, "prepare_platform_user", json.RawMessage("{}"), "draft2", "")
	if err != nil || !expiry.Equal(now.Add(10*time.Minute)) {
		t.Fatal("handoff lifetime", err)
	}
	now = now.Add(2 * time.Minute)
	h.cleanupHandoffs(ctx)
	var secrets corev1.SecretList
	if err = h.handoffClient.List(ctx, &secrets); err != nil || len(secrets.Items) != 1 {
		t.Fatal("cleanup should leave the live draft", err)
	}
}

func TestPrepareContextAndAllowlist(t *testing.T) {
	h, _ := newHandlerFor(time.Now(), allowAuthorization, &fakePivot{groups: []ResourceGroupSummary{{Namespace: "team", Name: "proof", UID: "a", Cluster: "pivot"}}}, nil, nil)
	tool, _ := h.lookupTool("prepare_agent_session")
	call := &Call{Tool: tool, Identity: Identity{User: "alice", Mode: ModeAssistant, Page: PageContext{Cluster: "pivot", Namespace: "team", Group: "proof"}}, Arguments: json.RawMessage(`{"action":"create"}`)}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	result, err := h.runPlatformTool(context.Background(), c, call)
	if err != nil {
		t.Fatal(err)
	}
	draft := result["result"].(map[string]interface{})
	if draft["action"] != "agent_session_create" || draft["handoff"] != nil || !strings.Contains(draft["consolePath"].(string), "/sessions?") {
		t.Fatal("assistant must target the session wizard")
	}
	call.Identity.Mode = ModeExternal
	for _, bad := range []string{`{"action":"create"}`, `{"action":"create","cluster":"pivot","token":"not-allowed"}`, `{"action":"create","cluster":"pivot","group":{"password":"not-allowed"}}`} {
		call.Arguments = json.RawMessage(bad)
		if normalizeArguments(call) == nil {
			t.Fatal("accepted missing target or undeclared field")
		}
	}
}
