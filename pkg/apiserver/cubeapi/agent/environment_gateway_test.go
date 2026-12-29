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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const gatewayRequest = `{"metadata":{"name":"test-session"},"spec":{
 "scope":{"kind":"Project","ref":{"cluster":"member-a","name":"demo"}},
 "selection":{"mode":"All"},"tools":["list_permissions"],
 "capabilities":["environment"],"approval":{"defaultAction":"Auto"},
 "agentEnvGateway":{"scope":"user","tools":["env_list","app_env_create"]}}}`

func TestGatewaySessionPreviewCreationAndCall(t *testing.T) {
	project := &tenantv1.Project{ObjectMeta: metav1.ObjectMeta{Name: "demo", UID: "demo-id", Labels: map[string]string{constants.TenantLabel: "tenant-a"}}}
	project.Spec.Namespace = "project-demo"
	startPlatform(t, []client.Object{project, groupObject()}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()
	path := "/api/v1/cube/agentsessions"
	for _, tc := range []struct {
		from, to string
		status   int
	}{
		{`"user"`, `"ci"`, http.StatusForbidden},
		{`"env_list"`, `"unknown"`, http.StatusBadRequest},
		{`"env_list","app_env_create"`, "", http.StatusBadRequest},
		{`"environment"`, `"kubernetes"`, http.StatusBadRequest},
	} {
		got := perform(router, http.MethodPost, path, testUser, []byte(strings.Replace(gatewayRequest, tc.from, tc.to, 1)))
		if got.Code != tc.status {
			t.Fatalf("gateway %s = %d %s", tc.to, got.Code, got.Body)
		}
	}
	for _, policy := range []string{"Manual", "Deny", "Auto"} {
		body := strings.Replace(gatewayRequest, `"Auto"`, `"`+policy+`"`, 1)
		if rec := perform(router, http.MethodPost, path+"/preview", testUser, []byte(body)); rec.Code != 200 {
			t.Fatalf("gateway %s policy: %d %s", policy, rec.Code, rec.Body)
		}
	}
	preview := perform(router, http.MethodPost, path+"/preview", testUser, []byte(gatewayRequest))
	if preview.Code != 200 || !strings.Contains(preview.Body.String(), `"agentEnvGateway"`) {
		t.Fatalf("preview %d %s", preview.Code, preview.Body)
	}
	got := perform(router, http.MethodPost, path, testUser, []byte(gatewayRequest))
	if got.Code != 202 {
		t.Fatalf("create %d: %s", got.Code, got.Body)
	}
	var response struct {
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, got, &response)
	s := &response.Session
	if s.Spec.Owner.User != testUser || !mcp.AgentEnvGatewayAllows(s.Spec.AgentEnvGateway, "env_list") {
		t.Fatal("owner or allowlist lost")
	}
	patched := s.DeepCopy()
	patched.Spec.AgentEnvGateway.Tools = []string{"env_delete"}
	if checkSessionPatchImmutability(s, patched) == nil {
		t.Fatal("changed gateway without a rebuild")
	}
	s.UID = "session-id"
	expiry := metav1.NewTime(time.Now().Add(time.Hour))
	s.Status = appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expiry, TokenJTI: "test-session-jti"}
	facts, err := scope.FactsOf(s)
	if err != nil {
		t.Fatal(err)
	}
	resolver := permission.Set{Scoped: true, Scope: facts.Scope, Namespaces: []string{testNamespace}}
	const key = "local-fixture"
	received := make(chan mcp.EnvironmentGrantClaims, 1)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := mcp.VerifyEnvironmentGrant(key, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), time.Now())
		if err != nil {
			t.Error(err)
			w.WriteHeader(401)
			return
		}
		received <- claims
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"test","result":{"content":[{"type":"text","text":"empty-list"}]}}`))
	}))
	t.Cleanup(service.Close)
	t.Setenv("AGENTENV_MCP_INTERNAL_URL", service.URL)
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", key)
	surface := newSurfaceRouter(s, resolver)
	call := func(name, args string) *httptest.ResponseRecorder {
		return perform(surface, http.MethodPost, agentapi.Prefix+"/environment/tools/"+name, "", []byte(args))
	}
	if rejected := call("env_delete", `{}`); rejected.Code != 403 {
		t.Fatalf("wrong tool %d %s", rejected.Code, rejected.Body)
	}
	if rejected := call("app_env_create", `{"cluster":"member-a","namespace":"outside"}`); rejected.Code != 403 {
		t.Fatalf("wrong namespace %d %s", rejected.Code, rejected.Body)
	}
	if rejected := call("env_list", "[]"); rejected.Code != 400 {
		t.Fatalf("invalid arguments %d %s", rejected.Code, rejected.Body)
	}
	ok := call("env_list", "")
	if ok.Code != 200 || !strings.Contains(ok.Body.String(), "empty-list") {
		t.Fatalf("call %d %s", ok.Code, ok.Body)
	}
	select {
	case claims := <-received:
		if claims.Owner != testUser || claims.GatewayScope != "user" || claims.Tenant != "tenant-a" || claims.Project != "demo" || claims.Tool != "env_list" || claims.Cluster != testCluster || len(claims.Namespaces) != 1 || claims.Namespaces[0] != testNamespace || claims.GroupUID != "" {
			t.Fatalf("wrong delegation: %+v", claims)
		}
	default:
		t.Fatal("no internal call")
	}

	previous := authorizeModificationRBAC
	t.Cleanup(func() { authorizeModificationRBAC = previous })
	authorizeModificationRBAC = func(_ context.Context, cluster, user, verb, group, version, resource, subresource, namespace string) (bool, error) {
		return cluster == testCluster && user == testUser && verb == "create" && group == "apps" && version == "v1" && resource == "deployments" && subresource == "" && namespace == testNamespace, nil
	}
	target := fmt.Sprintf(`{"cluster":%q,"namespace":%q}`, testCluster, testNamespace)
	if created := call("app_env_create", target); created.Code != 200 {
		t.Fatalf("application environment %d %s", created.Code, created.Body)
	}
	if claims := <-received; len(claims.Namespaces) != 1 || claims.Namespaces[0] != testNamespace || claims.Tool != "app_env_create" {
		t.Fatalf("wrong creation boundary: %+v", claims)
	}
	bind := fmt.Sprintf(`{"cluster":%q,"group_namespace":%q,"group_name":%q,"group_uid":%q}`, testCluster, testNamespace, testGroupName, testGroupUID)
	ns, gid, err := gatewayCreationNamespace(context.Background(), s, "env_create", []byte(bind), resolver.Namespaces)
	if err != nil || ns != testNamespace || gid != testGroupUID {
		t.Fatalf("group binding: namespace=%s group=%s err=%v", ns, gid, err)
	}
	stale := strings.Replace(bind, testGroupUID, "stale", 1)
	if _, _, err := gatewayCreationNamespace(context.Background(), s, "env_create", []byte(stale), resolver.Namespaces); err == nil {
		t.Fatal("accepted a stale resource group")
	}
	authorizeModificationRBAC = func(context.Context, string, string, string, string, string, string, string, string) (bool, error) {
		return false, nil
	}
	if rejected := call("app_env_create", target); rejected.Code != 403 {
		t.Fatalf("deployment creation denied %d %s", rejected.Code, rejected.Body)
	}
}

func TestGatewayCIRequiresAdministratorOfLiveTarget(t *testing.T) {
	u := &userv1.User{ObjectMeta: metav1.ObjectMeta{Name: testUser}}
	u.Spec.ScopeBindings = []userv1.ScopeBinding{{ScopeType: userv1.ProjectScope, ScopeName: "demo", Role: constants.ProjectAdmin}}
	startPlatform(t, []client.Object{u}, nil)
	target := &controlPlaneTarget{kind: appv1.SessionScopeKindProject, tenant: "tenant-a", name: "demo"}
	gateway := &appv1.AgentEnvGateway{Scope: "ci"}
	if err := checkGatewayOwner(context.Background(), testUser, gateway, target); err != nil {
		t.Fatal(err)
	}
	target.name = "other"
	if checkGatewayOwner(context.Background(), testUser, gateway, target) == nil {
		t.Fatal("accepted administrator of another project")
	}
}

func TestEnvironmentCreationRetainsCapabilityNarrowing(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	rec := perform(newManualRouter(), http.MethodPost, "/api/v1/cube/agentsessions", testUser, []byte(`{"metadata":{"name":"env-session"},"spec":{"groupRef":{"name":"`+testGroupName+`","namespace":"`+testNamespace+`","cluster":"`+testCluster+`"},"tools":["agent_environment"],"capabilities":["environment"],"environmentCapabilities":["status"]}}`))
	if rec.Code != 202 || !strings.Contains(rec.Body.String(), `"environmentCapabilities":["status"]`) {
		t.Fatalf("narrowed session %d %s", rec.Code, rec.Body)
	}
}

func TestFixedEnvironmentSelectionRequiresRebuild(t *testing.T) {
	session := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Owner: appv1.SessionOwner{User: testUser},
		Scope: &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{
			Name: "demo", UID: "demo-id", Cluster: testCluster, Namespace: testNamespace,
		}},
		Selection: &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{{
			APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment", Namespace: testNamespace, Name: "env-1", UID: "env-uid",
		}}},
	}}
	if err := checkSessionPatchImmutability(session, session.DeepCopy()); err != nil {
		t.Fatalf("unchanged fixed environment refused: %v", err)
	}
	mixed := session.DeepCopy()
	mixed.Spec.Selection.Resources = append(mixed.Spec.Selection.Resources, appv1.TargetObject{
		APIVersion: "v1", Kind: "ConfigMap", Namespace: testNamespace, Name: "cfg", UID: "cfg-uid",
	})
	if err := checkSessionPatchImmutability(session, mixed); err != nil {
		t.Fatalf("fixed environment with an added Kubernetes object was refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*appv1.AgentSession)
	}{
		{"removed", func(s *appv1.AgentSession) { s.Spec.Selection.Resources = s.Spec.Selection.Resources[1:] }},
		{"changed UID", func(s *appv1.AgentSession) { s.Spec.Selection.Resources[0].UID = "other-uid" }},
		{"mode All", func(s *appv1.AgentSession) { s.Spec.Selection.Mode = appv1.SessionSelectionModeAll }},
		{"second environment", func(s *appv1.AgentSession) {
			s.Spec.Selection.Resources = append(s.Spec.Selection.Resources, appv1.TargetObject{
				APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment", Namespace: testNamespace, Name: "env-2", UID: "env-2-uid",
			})
		}},
	} {
		patched := mixed.DeepCopy()
		tc.mutate(patched)
		if checkSessionPatchImmutability(session, patched) == nil {
			t.Fatalf("fixed environment %s without a rebuild was accepted", tc.name)
		}
	}
	group := session.DeepCopy()
	group.Spec.Scope.Kind = appv1.SessionScopeKindResourceGroup
	groupPatched := group.DeepCopy()
	groupPatched.Spec.Selection.Resources[0].UID = "other-uid"
	if err := checkSessionPatchImmutability(group, groupPatched); err != nil {
		t.Fatalf("resource-group selection was constrained: %v", err)
	}
}

func callGatewayGrant(t *testing.T, session *appv1.AgentSession, resolver permission.Set, tool, raw string) (*httptest.ResponseRecorder, mcp.EnvironmentGrantClaims, bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(raw))
	c.Request = c.Request.WithContext(permission.WithResolver(c.Request.Context(), resolver))
	claims, ok := gatewayGrant(c, session, tool, []byte(raw))
	return recorder, claims, ok
}

// Ordinary tenant/project creation must verify the real member Namespace
// ownership before signing the verified placement. The legacy
// Gateway path remains on its original authorization.
func TestOrdinaryCreationUsesLiveNamespaceScope(t *testing.T) {
	t.Run("tenant fills the live project", func(t *testing.T) {
		tenant := &tenantv1.Tenant{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", UID: "tenant-a-uid"}, Spec: tenantv1.TenantSpec{Namespace: "tenant-a-ns"}}
		startPlatform(t, []client.Object{tenant}, []client.Object{modTestNamespaceObject(testNamespace, "tenant-a", "demo", appv1.EnvironmentDev)})
		withAuthorize(t, allowAll)
		previous := authorizeModificationRBAC
		t.Cleanup(func() { authorizeModificationRBAC = previous })
		authorizeModificationRBAC = func(_ context.Context, cluster, user, verb, group, version, resource, subresource, namespace string) (bool, error) {
			return cluster == testCluster && user == testUser && verb == "create" && group == "apps" && version == "v1" && resource == "deployments" && subresource == "" && namespace == testNamespace, nil
		}
		session := &appv1.AgentSession{
			ObjectMeta: metav1.ObjectMeta{Name: "ordinary", Namespace: "tenant-a-ns", UID: "ordinary-uid"},
			Spec: appv1.AgentSessionSpec{
				Owner:        appv1.SessionOwner{User: testUser},
				Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindTenant, Ref: appv1.ScopeRef{Name: "tenant-a", UID: "tenant-a-uid", Cluster: testCluster}},
				Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
				Selection:    &appv1.SessionSelection{Mode: appv1.SessionSelectionModeAll},
				Tools:        []appv1.ToolName{appv1.ToolName("env_create"), appv1.ToolName("app_env_create")},
			},
		}
		facts, err := scope.FactsOf(session)
		if err != nil {
			t.Fatal(err)
		}
		resolver := permission.Set{Scoped: true, Scope: facts.Scope, Namespaces: []string{testNamespace}}
		raw := fmt.Sprintf(`{"cluster":%q,"namespace":%q}`, testCluster, testNamespace)
		for _, tool := range []string{"env_create", "app_env_create"} {
			recorder, claims, ok := callGatewayGrant(t, session, resolver, tool, raw)
			if !ok || recorder.Code != http.StatusOK && recorder.Code != 0 {
				t.Fatalf("%s refused: %d %s", tool, recorder.Code, recorder.Body.String())
			}
			if !claims.PlacementVerified || claims.Tenant != "tenant-a" || claims.Project != "demo" || claims.GatewayScope != "user" || len(claims.Namespaces) != 1 || claims.Namespaces[0] != testNamespace {
				t.Fatalf("%s signed wrong boundary: %+v", tool, claims)
			}
		}
	})
	t.Run("tenant keeps user tools for explicit Kubernetes only", func(t *testing.T) {
		tenant := &tenantv1.Tenant{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", UID: "tenant-a-uid"}, Spec: tenantv1.TenantSpec{Namespace: "tenant-a-ns"}}
		startPlatform(t, []client.Object{tenant}, []client.Object{modTestNamespaceObject(testNamespace, "tenant-a", "demo", appv1.EnvironmentDev)})
		withAuthorize(t, allowAll)
		session := &appv1.AgentSession{
			ObjectMeta: metav1.ObjectMeta{Name: "ordinary", Namespace: "tenant-a-ns", UID: "ordinary-uid"},
			Spec: appv1.AgentSessionSpec{
				Owner:        appv1.SessionOwner{User: testUser},
				Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindTenant, Ref: appv1.ScopeRef{Name: "tenant-a", UID: "tenant-a-uid", Cluster: testCluster}},
				Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
				Selection: &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{
					{APIVersion: "apps/v1", Kind: "Deployment", Namespace: testNamespace, Name: "web", UID: "web-uid"},
				}},
				Tools: []appv1.ToolName{appv1.ToolName("app_list")},
			},
		}
		facts, err := scope.FactsOf(session)
		if err != nil {
			t.Fatal(err)
		}
		resolver := permission.Set{Scoped: true, Scope: facts.Scope, Namespaces: []string{testNamespace}}
		recorder, claims, ok := callGatewayGrant(t, session, resolver, "app_list", "{}")
		if !ok || recorder.Code != http.StatusOK && recorder.Code != 0 {
			t.Fatalf("explicit Kubernetes session refused: %d %s", recorder.Code, recorder.Body.String())
		}
		if claims.GatewayScope != "user" || len(claims.Namespaces) != 1 || claims.Namespaces[0] != testNamespace {
			t.Fatalf("explicit Kubernetes signed wrong boundary: %+v", claims)
		}
	})
	t.Run("tenant refuses another tenant", func(t *testing.T) {
		tenant := &tenantv1.Tenant{ObjectMeta: metav1.ObjectMeta{Name: "tenant-a", UID: "tenant-a-uid"}, Spec: tenantv1.TenantSpec{Namespace: "tenant-a-ns"}}
		startPlatform(t, []client.Object{tenant}, []client.Object{modTestNamespaceObject(testNamespace, "tenant-b", "demo", appv1.EnvironmentDev)})
		withAuthorize(t, allowAll)
		previous := authorizeModificationRBAC
		t.Cleanup(func() { authorizeModificationRBAC = previous })
		authorizeModificationRBAC = func(context.Context, string, string, string, string, string, string, string, string) (bool, error) {
			return true, nil
		}
		session := &appv1.AgentSession{
			ObjectMeta: metav1.ObjectMeta{Name: "ordinary", Namespace: "tenant-a-ns", UID: "ordinary-uid"},
			Spec: appv1.AgentSessionSpec{
				Owner:        appv1.SessionOwner{User: testUser},
				Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindTenant, Ref: appv1.ScopeRef{Name: "tenant-a", UID: "tenant-a-uid", Cluster: testCluster}},
				Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
				Selection:    &appv1.SessionSelection{Mode: appv1.SessionSelectionModeAll},
				Tools:        []appv1.ToolName{appv1.ToolName("app_env_create")},
			},
		}
		facts, err := scope.FactsOf(session)
		if err != nil {
			t.Fatal(err)
		}
		resolver := permission.Set{Scoped: true, Scope: facts.Scope, Namespaces: []string{testNamespace}}
		raw := fmt.Sprintf(`{"cluster":%q,"namespace":%q}`, testCluster, testNamespace)
		if recorder, _, ok := callGatewayGrant(t, session, resolver, "app_env_create", raw); ok || recorder.Code != http.StatusForbidden {
			t.Fatalf("cross-tenant creation accepted or wrong status: %d %s", recorder.Code, recorder.Body.String())
		}
	})
}
