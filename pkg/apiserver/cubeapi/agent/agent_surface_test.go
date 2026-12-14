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

package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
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

// newSurfaceRouter builds the agent surface behind a stand-in for the session
// middleware: the real one needs a signed token and a cluster, while these tests
// are about what the handlers do once a session exists.
func newSurfaceRouter(session *appv1.AgentSession, resolver permission.Resolver) *gin.Engine {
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
		c.Set(agentmw.ContextAgentMode, string(session.Spec.Mode))
		c.Set(constants.UserName, session.Spec.Owner.User)
		c.Request = c.Request.WithContext(permission.WithResolver(c.Request.Context(), resolver))
		c.Next()
	}

	group := router.Group(agentapi.Prefix, authenticate)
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
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{resourcegroup.Label: testGroupUID}),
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
	if len(answer.Declared) != 1 || answer.Declared[0].Name != "web" {
		t.Errorf("the declared members = %+v, want web", answer.Declared)
	}
	if answer.Declared[0].Class != "declared" {
		t.Errorf("the member's class = %q, want declared", answer.Declared[0].Class)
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
		path, err := route.Path(mcp.Session{UID: string(session.UID), Mode: session.Spec.Mode}, arguments)
		if err != nil {
			t.Errorf("tool %s builds no path: %v", tool, err)
			continue
		}
		if !routeMatches(patterns, route.Method, path) {
			t.Errorf("tool %s calls %s %s, and the surface registers no such route", tool, route.Method, path)
		}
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
