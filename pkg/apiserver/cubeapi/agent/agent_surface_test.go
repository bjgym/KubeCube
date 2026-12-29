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
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	clientSetFake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// stubResolver answers every authorization question with one decision.
type stubResolver struct{ decision permission.Decision }

func (r stubResolver) Decide(context.Context, appv1.ToolName, permission.Target) permission.Decision {
	return r.decision
}

func (r stubResolver) DecideOperation(context.Context, appv1.PermissionOperation, permission.Target) permission.Decision {
	return r.decision
}

// newSurfaceRouter builds the agent surface behind a stand-in for the session
// middleware: the real one needs a signed token and a cluster, while these tests
// are about what the handlers do once a session exists. Extra middleware runs
// after the session is established and before the route, so a test can observe
// what the handler attached to the request (for example the audit chain).
func newSurfaceRouter(session *appv1.AgentSession, resolver permission.Resolver, extra ...gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()

	authenticate := func(c *gin.Context) {
		if session == nil {
			response.FailReturn(c, errcode.AuthenticateError)
			return
		}
		c.Set(agentmw.ContextAgentSession, *session)
		c.Set(agentmw.ContextAgentSessionUID, string(session.UID))
		c.Set(agentmw.ContextAgentGroupUID, session.Spec.GroupRef.UID)
		c.Set(agentmw.ContextAgentSessionNS, session.Namespace)
		c.Set(agentmw.ContextAgentSessionName, session.Name)
		c.Set(agentmw.ContextAgentOwner, session.Spec.Owner.User)
		c.Set(agentmw.ContextAgentSessionCluster, session.Spec.GroupRef.Cluster)
		c.Set(agentmw.ContextAgentMode, string(sessionTokenMode(session)))
		c.Set(constants.UserName, session.Spec.Owner.User)
		c.Request = c.Request.WithContext(permission.WithResolver(c.Request.Context(), resolver))
		c.Next()
	}

	middlewares := append([]gin.HandlerFunc{authenticate}, extra...)
	group := router.Group(agentapi.Prefix, middlewares...)
	AddAgentApisTo(group)
	return router
}

func readySession() *appv1.AgentSession {
	return sessionObject("uid-1", appv1.SessionPhaseReady, "jti-1")
}

func TestAgentSurfaceWithoutSessionIs401(t *testing.T) {
	router := newSurfaceRouter(nil, stubResolver{})

	recorder := perform(router, http.MethodGet, agentapi.Group(), "", nil)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("GET group without a session = %d, want 401", recorder.Code)
	}
}

func TestAgentSurfaceSecretIsForbidden(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("v1", "Secret", testNamespace, "credentials", nil),
	))

	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+testNamespace+"/secrets/credentials?apiVersion=v1", "", nil)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("GET a Secret = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "Secret") {
		t.Errorf("the refusal does not say the object is a Secret: %s", recorder.Body.String())
	}
}

func TestAgentSurfaceOutOfScopeCarriesHint(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "other", nil),
	))

	resolver := stubResolver{decision: permission.Decision{
		Reason: "no authorization of this session reaches the object",
		Hint:   true,
	}}
	router := newSurfaceRouter(readySession(), resolver)
	recorder := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+testNamespace+"/deployments/other?apiVersion=apps/v1", "", nil)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("GET an object out of scope = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}

	var refusal struct {
		Code int `json:"code"`
		Data struct {
			Hint struct {
				RequestPermission bool `json:"request_permission"`
				SuggestedTarget   struct {
					Namespace  string `json:"namespace"`
					APIVersion string `json:"apiVersion"`
					Kind       string `json:"kind"`
					Name       string `json:"name"`
				} `json:"suggested_target"`
			} `json:"hint"`
			Tool string `json:"tool"`
		} `json:"data"`
	}
	decodeInto(t, recorder, &refusal)

	if refusal.Code != http.StatusForbidden {
		t.Errorf("the refusal carries code %d, want 403", refusal.Code)
	}
	if !refusal.Data.Hint.RequestPermission {
		t.Errorf("the refusal does not let the caller ask for the scope: %s", recorder.Body.String())
	}
	if refusal.Data.Hint.SuggestedTarget.Name != "other" || refusal.Data.Hint.SuggestedTarget.Namespace != testNamespace {
		t.Errorf("the suggested target = %+v, want demo-space1/other", refusal.Data.Hint.SuggestedTarget)
	}
	if refusal.Data.Tool != string(appv1.ToolGetResource) {
		t.Errorf("the refusal names tool %q, want %q", refusal.Data.Tool, appv1.ToolGetResource)
	}
	if !strings.Contains(recorder.Body.String(), "request_permission") ||
		!strings.Contains(recorder.Body.String(), "suggested_target") {
		t.Errorf("the refusal body does not carry the hint keys: %s", recorder.Body.String())
	}
}

func TestAgentSurfaceReadsAnAllowedObject(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "shop-web"}),
	))

	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+testNamespace+"/deployments/web?apiVersion=apps/v1", "", nil)

	if recorder.Code != http.StatusOK {
		t.Fatalf("GET an allowed object = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	object := &unstructured.Unstructured{}
	decodeInto(t, recorder, &object.Object)
	if object.GetKind() != "Deployment" || object.GetName() != "web" {
		t.Errorf("the answer = %s %s, want Deployment web", object.GetKind(), object.GetName())
	}
}

func TestAgentSurfaceRequiresAPIVersion(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", nil),
	))

	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+testNamespace+"/deployments/web", "", nil)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("GET an object without apiVersion = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

func TestAgentSurfacePermissionsHasTwoColumns(t *testing.T) {
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "perm-baseline", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  testCluster,
			GroupRef: &appv1.GroupRef{Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
	absorbed := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "perm-narrow", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    testCluster,
			SessionRef: &appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "uid-1"},
			Namespaces: []string{testNamespace},
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive, AbsorbedBy: "perm-wide"},
	}
	// A permission of another session must not appear.
	other := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "perm-other", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    testCluster,
			SessionRef: &appv1.ObjectRef{Namespace: testNamespace, Name: "sess-2", UID: "uid-2"},
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}

	startPlatform(t, []client.Object{groupObject(), baseline, absorbed, other}, nil)
	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})

	recorder := perform(router, http.MethodGet, agentapi.Permissions(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET permissions = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Active   []appv1.AgentPermission `json:"active"`
		Absorbed []appv1.AgentPermission `json:"absorbed"`
	}
	decodeInto(t, recorder, &answer)
	if len(answer.Active) != 1 || answer.Active[0].Name != "perm-baseline" {
		t.Errorf("the active column = %+v, want the baseline only", answer.Active)
	}
	if len(answer.Absorbed) != 1 || answer.Absorbed[0].Name != "perm-narrow" {
		t.Errorf("the absorbed column = %+v, want the absorbed authorization only", answer.Absorbed)
	}
}

func TestAgentSurfaceListsDeclaredMembers(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic())
	withGroupObjects(t, []*unstructured.Unstructured{
		unstructuredObject("app.kubecube.io/v1", "AgentEnvironment", testNamespace, "env-1", map[string]string{resourcegroup.Label: testGroupUID}),
		ownedBy("apps/v1", "Deployment", testNamespace, "web", "app.kubecube.io/v1", "AgentEnvironment", "env-1"),
	})

	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet, agentapi.Group(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET group = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Declared []memberView `json:"declared"`
		Derived  []memberView `json:"derived"`
	}
	decodeInto(t, recorder, &answer)
	if len(answer.Declared) != 1 || answer.Declared[0].Name != "env-1" {
		t.Errorf("the declared members = %+v, want the environment anchor", answer.Declared)
	}
	if answer.Declared[0].Class != "declared" {
		t.Errorf("the member's class = %q, want declared", answer.Declared[0].Class)
	}
	if len(answer.Derived) != 1 || answer.Derived[0].Name != "web" {
		t.Errorf("the derived members = %+v, want the deployment under the anchor", answer.Derived)
	}
	if !strings.Contains(recorder.Body.String(), "web") {
		t.Errorf("the answer does not name the member: %s", recorder.Body.String())
	}
}

// describe_group carries the group's conditions beside the phase word, because
// the word is where the reading went wrong: "Pending" reads like the
// Kubernetes kind, one that moves on its own, while a group's pending state
// ends only when a person declares a member. The ready condition's reason and
// message are the instruction a caller acts on.
func TestAgentSurfaceDescribesGroupCarriesConditions(t *testing.T) {
	group := groupObject()
	group.Status.Phase = appv1.GroupPhasePending
	group.Status.Members = appv1.MemberSummary{}
	group.Status.Conditions = []metav1.Condition{{
		Type:               "Ready",
		Status:             metav1.ConditionFalse,
		Reason:             "NoMembers",
		Message:            "nothing has been declared into this group yet",
		ObservedGeneration: group.Generation,
	}}
	startPlatform(t, []client.Object{group}, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic())
	withGroupObjects(t, nil)

	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet, agentapi.GroupDescription(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET group description = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Phase      string             `json:"phase"`
		Conditions []metav1.Condition `json:"conditions"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Phase != "Pending" {
		t.Errorf("phase = %q, want the display summary to keep its value", answer.Phase)
	}
	found := false
	for _, condition := range answer.Conditions {
		if condition.Type != "Ready" {
			continue
		}
		found = true
		if condition.Reason != "NoMembers" {
			t.Errorf("ready reason = %q, want NoMembers", condition.Reason)
		}
		if !strings.Contains(condition.Message, "declared") {
			t.Errorf("ready message = %q, want it to name the action", condition.Message)
		}
	}
	if !found {
		t.Errorf("the answer carried no ready condition: %+v", answer.Conditions)
	}
}

// The chart-version tool answers what this platform can know rather than
// inventing repository data: no versions, an empty installed list, and a note
// saying why.
func TestAgentSurfaceListChartVersionsAnswersWithoutARepository(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})

	recorder := perform(router, http.MethodGet, agentapi.Prefix+"/charts/foo/versions", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET chart versions = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Chart    string   `json:"chart"`
		Versions []string `json:"versions"`
		Notes    []string `json:"notes"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Chart != "foo" {
		t.Errorf("the answer names the chart %q, want foo", answer.Chart)
	}
	if len(answer.Versions) != 0 {
		t.Errorf("the answer invented versions %v", answer.Versions)
	}
	if len(answer.Notes) == 0 {
		t.Error("the answer does not say why it has no versions")
	}
}

func TestAgentSurfaceRegistersEveryCatalogueTool(t *testing.T) {
	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})

	patterns := router.Routes()
	session := readySession()
	arguments := json.RawMessage(`{
		"namespace": "` + testNamespace + `",
		"apiVersion": "apps/v1",
		"kind": "Deployment",
		"name": "web",
		"pod": "web-1",
		"container": "app",
		"tailLines": 100,
		"chart": "foo",
		"changeSet": "change-0001",
		"id": "pr-1",
		"phase": "Pending"
	}`)

	for tool, route := range mcp.RoutesFor() {
		path, err := route.Path(mcp.Session{UID: string(session.UID), Mode: sessionTokenMode(session)}, arguments)
		if err != nil {
			t.Errorf("tool %s builds no path: %v", tool, err)
			continue
		}
		if !routeMatches(patterns, route.Method, path) {
			t.Errorf("tool %s calls %s %s, and the surface registers no such route", tool, route.Method, path)
		}
	}
}

// The introspection endpoint an optional component calls with a session token
// answers the scope the token established and never echoes a credential or the
// token id.
func TestAgentSurfaceSessionInfoCarriesScopeWithoutCredentials(t *testing.T) {
	session := readySession()
	router := newSurfaceRouter(session, stubResolver{})

	recorder := perform(router, http.MethodGet, agentapi.Prefix+"/session", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET session = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Session struct {
			UID            string   `json:"uid"`
			GroupUID       string   `json:"groupUID"`
			Owner          string   `json:"owner"`
			SandboxEnabled *bool    `json:"sandboxEnabled"`
			Tools          []string `json:"tools"`
			Phase          string   `json:"phase"`
			ExpiresAt      string   `json:"expiresAt"`
		} `json:"session"`
	}
	decodeInto(t, recorder, &answer)

	if answer.Session.UID != "uid-1" || answer.Session.GroupUID != testGroupUID || answer.Session.Owner != testUser {
		t.Errorf("session info = %+v, want the authenticated session", answer.Session)
	}
	if answer.Session.SandboxEnabled == nil || *answer.Session.SandboxEnabled || answer.Session.Phase != string(appv1.SessionPhaseReady) {
		t.Errorf("session sandbox/phase = %v/%q", answer.Session.SandboxEnabled, answer.Session.Phase)
	}
	if len(answer.Session.Tools) == 0 || answer.Session.ExpiresAt == "" {
		t.Errorf("session info carries no tools or expiry: %+v", answer.Session)
	}
	for _, secret := range []string{"jti", `"token"`, "Bearer"} {
		if strings.Contains(recorder.Body.String(), secret) {
			t.Errorf("the session answer echoes %q: %s", secret, recorder.Body.String())
		}
	}
}

// Using an isolated agent environment is a session capability: a session that
// was not granted agent_environment is refused, and a granted session is told
// to use the one unified resource MCP entry with its existing session token.
func TestAgentSurfaceAgentEnvironmentRequiresTheTool(t *testing.T) {
	session := readySession()
	router := newSurfaceRouter(session, stubResolver{})

	recorder := perform(router, http.MethodGet, agentapi.Prefix+"/environment", "", nil)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("GET environment without the tool = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}

	session.Spec.Tools = append(session.Spec.Tools, appv1.ToolAgentEnvironment)
	recorder = perform(router, http.MethodGet, agentapi.Prefix+"/environment", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET environment with the tool = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Tool        string `json:"tool"`
		GroupUID    string `json:"groupUID"`
		MCPEndpoint string `json:"mcpEndpoint"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Tool != string(appv1.ToolAgentEnvironment) || answer.GroupUID != testGroupUID {
		t.Errorf("environment answer = %+v", answer)
	}
	if answer.MCPEndpoint != "/mcp" {
		t.Errorf("environment endpoint = %q, want the unified resource MCP path", answer.MCPEndpoint)
	}
	if !strings.Contains(recorder.Body.String(), "no separate environment credential") {
		t.Errorf("the environment guidance still asks for another credential: %s", recorder.Body.String())
	}
}

// routeMatches reports whether one registered route and method serve a path.
func routeMatches(routes gin.RoutesInfo, method, path string) bool {
	// A tool's path may carry a query, which a route never does.
	if index := strings.Index(path, "?"); index >= 0 {
		path = path[:index]
	}
	for _, route := range routes {
		if route.Method != method || !sameShape(route.Path, path) {
			continue
		}
		return true
	}
	return false
}

// sameShape compares two paths, treating a segment that starts with ':' as one
// that matches any segment.
func sameShape(pattern, path string) bool {
	patternParts := strings.Split(pattern, "/")
	pathParts := strings.Split(path, "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for i := range patternParts {
		if strings.HasPrefix(patternParts[i], ":") {
			if pathParts[i] == "" {
				return false
			}
			continue
		}
		if patternParts[i] != pathParts[i] {
			return false
		}
	}
	return true
}

// The namespace-grain fixtures below exercise the agent surface the way a grain
// session reaches it: the session and its group sit in a derived pivot storage
// namespace, the member objects live in the member namespace, and the member
// access runs on the stored credential rather than an impersonated owner.
const (
	surfaceGrainCluster   = "sit-98"
	surfaceGrainUID       = "cluster-uid-sit-98"
	surfaceGrainNamespace = "gym"
)

func surfaceGrainStorage() string {
	return agentgrain.StorageNamespaceFor(surfaceGrainUID, surfaceGrainNamespace)
}

// surfaceDiscovery answers the namespaced resource list an enumeration walks.
// The fake member client does not build discovery, so a test hands it over.
type surfaceDiscovery struct {
	discovery.DiscoveryInterface
	resources []*metav1.APIResourceList
}

func (d surfaceDiscovery) ServerPreferredNamespacedResources() ([]*metav1.APIResourceList, error) {
	return d.resources, nil
}

// surfaceMemberClient gives the fake member client one discovery answer while
// keeping every other call of the fake client intact.
type surfaceMemberClient struct {
	mgrclient.Client
	discovery discovery.DiscoveryInterface
}

func (c surfaceMemberClient) Discovery() discovery.DiscoveryInterface {
	return c.discovery
}

// startGrainSurfacePlatform builds a fake platform with one namespace-grain
// member whose member client answers the given namespaced resources.
func startGrainSurfacePlatform(t *testing.T, pivotObjects []client.Object, resources []*metav1.APIResourceList) {
	t.Helper()

	scheme := testScheme(t)
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs:   pivotObjects,
	})
	clients.InitCubeClientSetWithOpts(nil)

	raw := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: surfaceGrainCluster, UID: types.UID(surfaceGrainUID)},
		Spec: clusterv1.ClusterSpec{
			IsMemberCluster:  true,
			AccessScope:      clusterv1.NamespaceScope,
			ManagedNamespace: surfaceGrainNamespace,
		},
	}
	member := &multicluster.InternalCluster{
		Name: surfaceGrainCluster,
		Client: surfaceMemberClient{
			Client:    mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme}),
			discovery: surfaceDiscovery{resources: resources},
		},
		Config:     &rest.Config{Host: "127.0.0.1"},
		RawCluster: raw,
	}
	if err := multicluster.Interface().Add(surfaceGrainCluster, member); err != nil {
		t.Fatalf("adding the grain member cluster: %v", err)
	}
}

func surfaceGrainGroup(storage string) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: storage,
			UID:       types.UID(testGroupUID),
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         surfaceGrainCluster,
				constants.AgentMemberNamespaceAnnotation: surfaceGrainNamespace,
			},
		},
		Spec: appv1.ResourceGroupSpec{
			DisplayName: "Shop Web",
			Cluster:     surfaceGrainCluster,
			Agent:       appv1.AgentPolicy{DefaultMode: appv1.SessionModeReadOnly},
		},
		Status: appv1.ResourceGroupStatus{Phase: appv1.GroupPhaseReady, GroupUID: testGroupUID},
	}
}

func surfaceGrainSession(storage string) *appv1.AgentSession {
	expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sess-grain-1",
			Namespace: storage,
			UID:       types.UID("uid-grain-1"),
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         surfaceGrainCluster,
				constants.AgentMemberNamespaceAnnotation: surfaceGrainNamespace,
			},
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "root", Client: "claude-code"},
			GroupRef: appv1.GroupRef{
				Name:      testGroupName,
				UID:       testGroupUID,
				Cluster:   surfaceGrainCluster,
				Namespace: storage,
			},

			Tools: agentgrain.GrainSessionTools(),
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expiresAt},
	}
}

// withMemberReadsRecordingConfig replaces the member clients for one test and
// records every configuration they were built from, so impersonation can be
// asserted as absent rather than inferred from a successful read.
func withMemberReadsRecordingConfig(t *testing.T, objects dynamic.Interface) *[]*rest.Config {
	t.Helper()

	var configs []*rest.Config
	previousDynamic, previousClientset := newMemberDynamic, newMemberClientset
	newMemberDynamic = func(config *rest.Config) (dynamic.Interface, error) {
		configs = append(configs, config)
		return objects, nil
	}
	newMemberClientset = func(config *rest.Config) (kubernetes.Interface, error) {
		configs = append(configs, config)
		return clientSetFake.NewSimpleClientset(), nil
	}
	t.Cleanup(func() {
		newMemberDynamic = previousDynamic
		newMemberClientset = previousClientset
	})
	return &configs
}

func assertNoImpersonation(t *testing.T, configs []*rest.Config) {
	t.Helper()
	if len(configs) == 0 {
		t.Fatal("the member access was built from no recorded configuration")
	}
	for _, config := range configs {
		if config == nil {
			t.Fatal("a member access configuration was nil")
		}
		impersonate := config.Impersonate
		if impersonate.UserName != "" || len(impersonate.Groups) != 0 || len(impersonate.Extra) != 0 ||
			impersonate.UID != "" {
			t.Errorf("grain member access impersonated %+v, want the stored credential itself", impersonate)
		}
	}
}

func surfaceDeploymentResources() []*metav1.APIResourceList {
	return []*metav1.APIResourceList{
		{
			GroupVersion: "apps/v1",
			APIResources: []metav1.APIResource{{
				Name:       "deployments",
				Kind:       "Deployment",
				Namespaced: true,
				Verbs:      []string{"get", "list"},
			}},
		},
		{
			GroupVersion: "app.kubecube.io/v1",
			APIResources: []metav1.APIResource{{
				Name:       "agentenvironments",
				Kind:       "AgentEnvironment",
				Namespaced: true,
				Verbs:      []string{"get", "list"},
			}},
		},
	}
}

// A grain session reads its member cluster with the stored credential and walks
// the member namespace, not the derived storage namespace its own objects live
// in. The decoy object in the storage namespace must not be listed.
func TestAgentSurfaceGrainGroupWalkUsesStoredCredentialAndMemberNamespace(t *testing.T) {
	storage := surfaceGrainStorage()
	startGrainSurfacePlatform(t,
		[]client.Object{surfaceGrainGroup(storage), surfaceGrainSession(storage)},
		surfaceDeploymentResources())
	withMemberMapper(t, memberMapper())
	member := newFakeDynamic(
		unstructuredObject("app.kubecube.io/v1", "AgentEnvironment", surfaceGrainNamespace, "env-1",
			map[string]string{resourcegroup.Label: testGroupUID}),
		ownedBy("apps/v1", "Deployment", surfaceGrainNamespace, "web", "app.kubecube.io/v1", "AgentEnvironment", "env-1"),
		unstructuredObject("apps/v1", "Deployment", storage, "storage-decoy",
			map[string]string{resourcegroup.Label: testGroupUID}),
	)
	configs := withMemberReadsRecordingConfig(t, member)

	router := newSurfaceRouter(surfaceGrainSession(storage), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet, agentapi.Group(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET grain group = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Declared []memberView `json:"declared"`
		Derived  []memberView `json:"derived"`
	}
	decodeInto(t, recorder, &answer)
	if len(answer.Declared) != 1 || answer.Declared[0].Name != "env-1" {
		t.Fatalf("the grain declared members = %+v, want the member-namespace env-1", answer.Declared)
	}
	if answer.Declared[0].Namespace != surfaceGrainNamespace {
		t.Errorf("member namespace = %q, want the logical member namespace %q",
			answer.Declared[0].Namespace, surfaceGrainNamespace)
	}
	if strings.Contains(recorder.Body.String(), "storage-decoy") {
		t.Errorf("the walk listed an object from the pivot storage namespace: %s", recorder.Body.String())
	}
	assertNoImpersonation(t, *configs)
}

// The resource routes address the member namespace the caller names, authorize
// against the existing resolver and never rewrite a grain request to the storage
// namespace. get_events and render_member work through the same stored-credential
// access; a logs request on a non-Pod is refused for its kind, which proves the
// access was established for a grain session.
func TestAgentSurfaceGrainResourceRoutesUseRequestNamespace(t *testing.T) {
	storage := surfaceGrainStorage()
	startGrainSurfacePlatform(t,
		[]client.Object{surfaceGrainGroup(storage), surfaceGrainSession(storage)},
		nil)
	withMemberMapper(t, memberMapper())
	member := newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", surfaceGrainNamespace, "web", nil),
	)
	configs := withMemberReadsRecordingConfig(t, member)

	router := newSurfaceRouter(surfaceGrainSession(storage), stubResolver{decision: permission.Decision{Allowed: true}})

	got := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+surfaceGrainNamespace+"/deployments/web?apiVersion=apps/v1", "", nil)
	if got.Code != http.StatusOK {
		t.Fatalf("GET grain resource = %d, want 200: %s", got.Code, got.Body.String())
	}

	// A path naming the storage namespace finds nothing in the member cluster:
	// the surface does not translate it to the member namespace.
	inStorage := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+storage+"/deployments/web?apiVersion=apps/v1", "", nil)
	if inStorage.Code != http.StatusNotFound {
		t.Errorf("GET a resource addressed by the storage namespace = %d, want 404: %s",
			inStorage.Code, inStorage.Body.String())
	}

	events := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+surfaceGrainNamespace+"/deployments/web/events?apiVersion=apps/v1", "", nil)
	if events.Code != http.StatusOK {
		t.Fatalf("GET grain events = %d, want 200: %s", events.Code, events.Body.String())
	}
	var eventAnswer struct {
		Namespace string `json:"namespace"`
	}
	decodeInto(t, events, &eventAnswer)
	if eventAnswer.Namespace != surfaceGrainNamespace {
		t.Errorf("events answer namespace = %q, want %q", eventAnswer.Namespace, surfaceGrainNamespace)
	}

	// The logs handler reads the target before its kind check, so a 400 here
	// proves the grain member access was built rather than refused.
	logs := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+surfaceGrainNamespace+"/deployments/web/logs?apiVersion=apps/v1", "", nil)
	if logs.Code != http.StatusBadRequest {
		t.Errorf("GET logs for a Deployment = %d, want 400 for the kind: %s", logs.Code, logs.Body.String())
	}

	render := perform(router, http.MethodPost, agentapi.RenderMember(), "",
		[]byte(`{"member":"`+surfaceGrainNamespace+`/Deployment/web","values":{"apiVersion":"apps/v1"}}`))
	if render.Code != http.StatusOK {
		t.Fatalf("POST render_member = %d, want 200: %s", render.Code, render.Body.String())
	}
	if !strings.Contains(render.Body.String(), "name: web") {
		t.Errorf("render_member answered no manifest for web: %s", render.Body.String())
	}

	assertNoImpersonation(t, *configs)
}

// The session's authorizations are read from the pivot storage namespace and
// presented under the logical member namespace, so the agent never sees the
// internal key.
func TestAgentSurfaceGrainPermissionsArePresentedLogically(t *testing.T) {
	storage := surfaceGrainStorage()
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: storage},
		Spec: appv1.AgentPermissionSpec{
			Cluster: surfaceGrainCluster,
			GroupRef: &appv1.GroupRef{
				Name: testGroupName, UID: testGroupUID, Cluster: surfaceGrainCluster, Namespace: storage,
			},
			Effect: appv1.PermissionEffectAllow,
			Source: appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
	startGrainSurfacePlatform(t,
		[]client.Object{surfaceGrainGroup(storage), surfaceGrainSession(storage), baseline},
		nil)

	router := newSurfaceRouter(surfaceGrainSession(storage), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet, agentapi.Permissions(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET grain permissions = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Active []appv1.AgentPermission `json:"active"`
	}
	decodeInto(t, recorder, &answer)
	if len(answer.Active) != 1 || answer.Active[0].Name != "baseline-shop-web" {
		t.Fatalf("the active grain authorizations = %+v, want the baseline read from the storage namespace", answer.Active)
	}
	if answer.Active[0].Namespace != surfaceGrainNamespace {
		t.Errorf("authorization namespace = %q, want the logical member namespace %q",
			answer.Active[0].Namespace, surfaceGrainNamespace)
	}
	if ref := answer.Active[0].Spec.GroupRef; ref == nil || ref.Namespace != surfaceGrainNamespace {
		t.Errorf("authorization groupRef = %+v, want logical namespace %q", ref, surfaceGrainNamespace)
	}
	if strings.Contains(recorder.Body.String(), storage) {
		t.Errorf("the permissions answer exposed the pivot storage namespace: %s", recorder.Body.String())
	}
}

// The decision side reads the grain baseline from the pivot storage namespace
// and its membership through the same walk the listing uses: the real loader is
// configured with GroupObjects, so a declared member in the member namespace is
// readable through the stored credential and an object outside the group is
// refused with the usual scope hint.
func TestAgentSurfaceGrainAuthorizesAgainstBaselineMembership(t *testing.T) {
	storage := surfaceGrainStorage()
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: storage},
		Spec: appv1.AgentPermissionSpec{
			Cluster: surfaceGrainCluster,
			GroupRef: &appv1.GroupRef{
				Name: testGroupName, UID: testGroupUID, Cluster: surfaceGrainCluster, Namespace: storage,
			},
			Effect: appv1.PermissionEffectAllow,
			Source: appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
	startGrainSurfacePlatform(t,
		[]client.Object{surfaceGrainGroup(storage), surfaceGrainSession(storage), baseline},
		surfaceDeploymentResources())
	withMemberMapper(t, memberMapper())
	member := newFakeDynamic(
		anchorObject(surfaceGrainNamespace, "env-1", "node-mysql", map[string]string{resourcegroup.Label: testGroupUID}),
		ownedBy("apps/v1", "Deployment", surfaceGrainNamespace, "web", "app.kubecube.io/v1", "AgentEnvironment", "env-1"),
		unstructuredObject("apps/v1", "Deployment", surfaceGrainNamespace, "other", nil),
	)
	configs := withMemberReadsRecordingConfig(t, member)

	session := surfaceGrainSession(storage)
	loader := permission.Loader{Objects: GroupObjects}
	resolver, err := loader.Resolve(context.Background(), session)
	if err != nil {
		t.Fatalf("resolving the grain baseline: %v", err)
	}
	router := newSurfaceRouter(session, resolver)

	allowed := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+surfaceGrainNamespace+"/deployments/web?apiVersion=apps/v1", "", nil)
	if allowed.Code != http.StatusOK {
		t.Fatalf("GET a declared grain member = %d, want 200: %s", allowed.Code, allowed.Body.String())
	}
	refused := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+surfaceGrainNamespace+"/deployments/other?apiVersion=apps/v1", "", nil)
	if refused.Code != http.StatusForbidden {
		t.Fatalf("GET an object outside the grain group = %d, want 403: %s", refused.Code, refused.Body.String())
	}
	if !strings.Contains(refused.Body.String(), "suggested_target") {
		t.Errorf("the refusal carries no scope hint: %s", refused.Body.String())
	}
	assertNoImpersonation(t, *configs)
}

// A grain session without its address annotation cannot name the member
// namespace, and the walk refuses rather than defaulting to the storage key.
func TestAgentSurfaceGrainSessionWithoutAddressFailsSafely(t *testing.T) {
	storage := surfaceGrainStorage()
	session := surfaceGrainSession(storage)
	session.Annotations = nil
	startGrainSurfacePlatform(t,
		[]client.Object{surfaceGrainGroup(storage), session},
		nil)

	router := newSurfaceRouter(session, stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet, agentapi.Group(), "", nil)
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("GET group from an unaddressed grain session = %d, want 500: %s",
			recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), constants.AgentMemberNamespaceAnnotation) {
		t.Errorf("the refusal does not name the missing annotation: %s", recorder.Body.String())
	}
}

// A cluster-grain member keeps the existing impersonated owner access, with the
// session marker group attached.
func TestNormalClusterReadStillImpersonatesTheOwner(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withMemberMapper(t, memberMapper())
	member := newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", nil),
	)
	configs := withMemberReadsRecordingConfig(t, member)

	router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{Allowed: true}})
	recorder := perform(router, http.MethodGet,
		agentapi.Prefix+"/resources/"+testNamespace+"/deployments/web?apiVersion=apps/v1", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET normal resource = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	if len(*configs) == 0 {
		t.Fatal("the normal member access was built from no recorded configuration")
	}
	for _, config := range *configs {
		if config.Impersonate.UserName != testUser {
			t.Errorf("normal access impersonated %q, want %q", config.Impersonate.UserName, testUser)
		}
		wantGroups := []string{constants.AgentGroupPrefix + "uid-1"}
		if len(config.Impersonate.Groups) != 1 || config.Impersonate.Groups[0] != wantGroups[0] {
			t.Errorf("normal access groups = %v, want %v", config.Impersonate.Groups, wantGroups)
		}
	}
}

// Include the REST request builder's name validation that the in-memory client skips.
type validatingGroupClient struct{ client.Client }

func (v validatingGroupClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := new(rest.Request).Name(key.Name).Error(); err != nil {
		return err
	}
	return v.Client.Get(ctx, key, obj, opts...)
}

type validatingPivot struct{ mgrclient.Client }

func (v validatingPivot) Direct() client.Client {
	return validatingGroupClient{v.Client.Direct()}
}

func TestScopeProbeGroupReads(t *testing.T) {
	for _, variant := range []string{"Tenant", "Project", "ResourceGroup", "Legacy"} {
		t.Run(variant, func(t *testing.T) {
			session := readySession()
			session.Spec.Tools = append(session.Spec.Tools, appv1.ToolDescribeGroup)
			baseline := &appv1.AgentPermission{
				ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: testNamespace},
				Spec:       appv1.AgentPermissionSpec{Cluster: testCluster, GroupRef: session.Spec.GroupRef.DeepCopy(), Source: appv1.PermissionSourceBaseline, Effect: appv1.PermissionEffectAllow},
				Status:     appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
			}
			manual := baseline.DeepCopy()
			manual.Name = "manual-group"
			manual.Spec.Source = appv1.PermissionSourceManual
			manual.Spec.Namespaces = []string{testNamespace}
			manual.Spec.Tools = []appv1.ToolName{appv1.ToolGetResource}
			other := manual.DeepCopy()
			other.Name = "unrelated-group"
			other.Spec.GroupRef.UID = "other-uid"
			expired := manual.DeepCopy()
			expired.Name = "expired"
			expired.CreationTimestamp = metav1.NewTime(time.Now().Add(-time.Hour))
			expired.Spec.TTL = &metav1.Duration{Duration: time.Minute}
			wantCode, wantGrants := http.StatusOK, 2
			switch variant {
			case "Legacy":
			case "ResourceGroup":
				effective, _ := session.EffectiveScope()
				session.Spec.Scope = &effective
				session.Spec.GroupRef = appv1.GroupRef{}
			default:
				session.Spec.Scope = &appv1.SessionScope{Kind: appv1.SessionScopeKind(variant), Ref: appv1.ScopeRef{Name: "team", UID: "team-uid", Cluster: testCluster}}
				session.Spec.GroupRef = appv1.GroupRef{}
				wantCode, wantGrants = http.StatusConflict, 0
			}
			startPlatform(t, []client.Object{groupObject(), baseline, manual, other, expired}, nil)
			p, err := multicluster.Interface().Get(constants.LocalCluster)
			if err != nil {
				t.Fatal(err)
			}
			original := p.Client
			p.Client = validatingPivot{original}
			t.Cleanup(func() { p.Client = original })
			withGroupObjects(t, nil)
			router := newSurfaceRouter(session, stubResolver{})
			for _, path := range []string{agentapi.GroupDescription(), agentapi.Group()} {
				w := perform(router, http.MethodGet, path, "", nil)
				if w.Code != wantCode {
					t.Errorf("%s got HTTP %d (want %d): %s", path, w.Code, wantCode, w.Body.String())
				}
			}
			if variant == "ResourceGroup" {
				resolver, group, _, err := buildSessionResolver(context.Background(), session)
				if err != nil || group == nil || group.Name != testGroupName {
					t.Errorf("effective permissions could not resolve the scoped group: %v", err)
				} else if set, ok := resolver.(permission.Set); !ok || len(set.Grants) != wantGrants {
					t.Errorf("expected both the baseline and manual grant in the effective permissions")
				}
			}
			w := perform(router, http.MethodGet, agentapi.Permissions(), "", nil)
			var answer struct{ Active, Absorbed []appv1.AgentPermission }
			decodeInto(t, w, &answer)
			if w.Code != http.StatusOK || len(answer.Active) != wantGrants || len(answer.Absorbed) != 0 {
				t.Errorf("want %d active grants, got %s", wantGrants, w.Body.String())
			}
			for _, grant := range answer.Active {
				if grant.Name != baseline.Name && grant.Name != manual.Name {
					t.Errorf("unexpected grant %q in list_permissions", grant.Name)
				}
			}
			if variant != "Legacy" && session.Spec.GroupRef.Name != "" {
				t.Fatal("discovery changed the original session")
			}
		})
	}
}

func TestScopeProbeSessionPermissions(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject} {
		t.Run(string(kind), func(t *testing.T) {
			session := readySession()
			session.Spec.GroupRef = appv1.GroupRef{}
			session.Spec.Scope = &appv1.SessionScope{
				Kind: kind,
				Ref:  appv1.ScopeRef{Name: "team", UID: "team-uid", Cluster: testCluster},
			}
			grant := &appv1.AgentPermission{
				ObjectMeta: metav1.ObjectMeta{Name: "session-read", Namespace: session.Namespace},
				Spec: appv1.AgentPermissionSpec{
					SessionRef: &appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
					Cluster:    testCluster, Namespaces: []string{testNamespace}, Tools: []appv1.ToolName{appv1.ToolGetResource},
					Source: appv1.PermissionSourceRequest, Effect: appv1.PermissionEffectAllow,
				},
				Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
			}
			other := grant.DeepCopy()
			other.Name = "other-cluster"
			other.Spec.Cluster = "member-b"
			startPlatform(t, []client.Object{grant, other}, nil)
			w := perform(newSurfaceRouter(session, stubResolver{}), http.MethodGet, agentapi.Permissions(), "", nil)
			var answer struct{ Active, Absorbed []appv1.AgentPermission }
			decodeInto(t, w, &answer)
			if w.Code != http.StatusOK || len(answer.Active) != 1 || answer.Active[0].Name != grant.Name || len(answer.Absorbed) != 0 {
				t.Errorf("want only the session grant for %s, got %s", testCluster, w.Body.String())
			}
		})
	}
}

func sessionTokenMode(session *appv1.AgentSession) appv1.SessionMode {
	if session.WantsSandbox() {
		return appv1.SessionModeSandbox
	}
	return appv1.SessionModeReadOnly
}
