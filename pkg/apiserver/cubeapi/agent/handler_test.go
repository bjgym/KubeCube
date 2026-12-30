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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	clientSetFake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apis"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	testNamespace = "demo-space1"
	testCluster   = "member-a"
	testGroupName = "shop-web"
	testGroupUID  = "group-uid-1"
	testUser      = "alice"
)

// testScheme knows the platform's own types and the Kubernetes types the fake
// clients have to build and serve.
func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := apis.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the platform's types: %v", err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the core types: %v", err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the apps types: %v", err)
	}
	return scheme
}

// startPlatform replaces the multi-cluster manager with fakes: one pivot holding
// the objects the human API writes, and one member cluster the reads impersonate
// into.
func startPlatform(t *testing.T, pivotObjects, memberObjects []client.Object) {
	t.Helper()

	scheme := testScheme(t)
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs:   pivotObjects,
		Lists:  []client.ObjectList{},
	})
	clients.InitCubeClientSetWithOpts(nil)

	member := &multicluster.InternalCluster{
		Client: mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme, Objs: memberObjects}),
		Config: &rest.Config{Host: "127.0.0.1"},
	}
	if err := multicluster.Interface().Add(testCluster, member); err != nil {
		t.Fatalf("adding the member cluster: %v", err)
	}
}

// withAuthorize replaces the human API's authorization decision for one test.
func withAuthorize(t *testing.T, decide func(ctx context.Context, cluster, user string, attrs authorizer.Attributes) error) {
	t.Helper()
	previous := checkAuthorize
	checkAuthorize = decide
	t.Cleanup(func() { checkAuthorize = previous })
}

// withMemberReads replaces the member-cluster clients for one test.
func withMemberReads(t *testing.T, objects dynamic.Interface) {
	t.Helper()
	previousDynamic, previousClientset := newMemberDynamic, newMemberClientset
	newMemberDynamic = func(*rest.Config) (dynamic.Interface, error) { return objects, nil }
	newMemberClientset = func(*rest.Config) (kubernetes.Interface, error) { return clientSetFake.NewSimpleClientset(), nil }
	t.Cleanup(func() {
		newMemberDynamic = previousDynamic
		newMemberClientset = previousClientset
	})
}

// withMemberMapper replaces the member cluster's REST mapper for one test.
func withMemberMapper(t *testing.T, mapper meta.RESTMapper) {
	t.Helper()
	previous := memberMapperOf
	memberMapperOf = func(string) (meta.RESTMapper, error) { return mapper, nil }
	t.Cleanup(func() { memberMapperOf = previous })
}

// withGroupObjects replaces the group listing for one test.
func withGroupObjects(t *testing.T, objects []*unstructured.Unstructured) {
	t.Helper()
	previous := groupObjectsOf
	groupObjectsOf = func(context.Context, appv1.AgentSession) ([]*unstructured.Unstructured, error) {
		return objects, nil
	}
	t.Cleanup(func() { groupObjectsOf = previous })
}

// withMemberObjects replaces the enumeration a person's member list reads, the
// same way `withGroupObjects` replaces the one a session's list reads.
func withMemberObjects(t *testing.T, objects []*unstructured.Unstructured) {
	t.Helper()
	previous := memberObjectsFor
	memberObjectsFor = func(context.Context, *appv1.ResourceGroup, string) ([]*unstructured.Unstructured, error) {
		return objects, nil
	}
	t.Cleanup(func() { memberObjectsFor = previous })
}

// withCandidateObjects replaces the narrower candidate read for one test.
func withCandidateObjects(t *testing.T, objects []*unstructured.Unstructured) {
	t.Helper()
	previous := candidateObjectsFor
	candidateObjectsFor = func(context.Context, *appv1.ResourceGroup, string) ([]*unstructured.Unstructured, error) {
		return objects, nil
	}
	t.Cleanup(func() { candidateObjectsFor = previous })
}

// memberMapper is the mapper the member-cluster reads resolve their kinds with.
func memberMapper() meta.RESTMapper {
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Secret"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Event"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "app.kubecube.io", Version: "v1", Kind: "ResourceGroup"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "app.kubecube.io", Version: "v1", Kind: "AgentSession"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "app.kubecube.io", Version: "v1", Kind: "AgentEnvironment"}, meta.RESTScopeNamespace)
	return mapper
}

// groupObject is a group the human API reads and the surface describes.
func groupObject() *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: testNamespace,
			UID:       types.UID(testGroupUID),
		},
		Spec: appv1.ResourceGroupSpec{
			DisplayName: "Shop Web",
			Cluster:     testCluster,
			Agent: appv1.AgentPolicy{
				DefaultMode:   appv1.SessionModeReadOnly,
				MaxSessionTTL: &metav1.Duration{Duration: 8 * time.Hour},
			},
		},
		Status: appv1.ResourceGroupStatus{
			Phase:       appv1.GroupPhaseReady,
			GroupUID:    testGroupUID,
			Environment: appv1.EnvironmentDev,
		},
	}
}

// sessionObject is one session of the test group.
func sessionObject(uid string, phase appv1.SessionPhase, jti string) *appv1.AgentSession {
	expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sess-1",
			Namespace: testNamespace,
			UID:       types.UID(uid),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: testUser},
			GroupRef: appv1.GroupRef{
				Name:      testGroupName,
				UID:       testGroupUID,
				Cluster:   testCluster,
				Namespace: testNamespace,
			},
			Tools: []appv1.ToolName{
				appv1.ToolListGroupResources,
				appv1.ToolListPermissions,
				appv1.ToolGetResource,
			},
		},
		Status: appv1.AgentSessionStatus{
			Phase:     phase,
			ExpiresAt: &expiresAt,
			TokenJTI:  jti,
		},
	}
}

func newManualRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	// The console's authentication is not under test here; this stands in for it
	// by establishing the user a header names.
	router.Use(func(c *gin.Context) {
		if user := c.GetHeader("X-Test-User"); user != "" {
			c.Set(constants.UserName, user)
		}
		c.Next()
	})
	NewHandler().AddApisTo(router)
	return router
}

func perform(r http.Handler, method, path, user string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if user != "" {
		request.Header.Set("X-Test-User", user)
	}
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, request)
	return recorder
}

func decodeInto(t *testing.T, recorder *httptest.ResponseRecorder, into interface{}) {
	t.Helper()
	if err := json.Unmarshal(recorder.Body.Bytes(), into); err != nil {
		t.Fatalf("decoding %q: %v", recorder.Body.String(), err)
	}
}

func allowAll(ctx context.Context, cluster, user string, attrs authorizer.Attributes) error {
	return nil
}

func attrsFor(user, verb, namespace, resource string) *authorizer.AttributesRecord {
	return &authorizer.AttributesRecord{
		User:            &userInfo{name: user},
		Verb:            verb,
		Namespace:       namespace,
		APIGroup:        appGroupVersion.Group,
		APIVersion:      appGroupVersion.Version,
		Resource:        resource,
		ResourceRequest: true,
	}
}

// userInfo is the smallest user.Info an authorization question carries.
type userInfo struct{ name string }

func (u *userInfo) GetName() string               { return u.name }
func (u *userInfo) GetUID() string                { return "" }
func (u *userInfo) GetGroups() []string           { return nil }
func (u *userInfo) GetExtra() map[string][]string { return nil }

// fakeDynamic is a dynamic client over a fixed set of unstructured objects.
//
// The vendored tree does not carry client-go's dynamic fake, and the surface's
// reads go through a dynamic client, so the test carries the few methods those
// reads use.
type fakeDynamic struct {
	objects map[schema.GroupVersionResource]map[string]*unstructured.Unstructured
}

func newFakeDynamic(objects ...*unstructured.Unstructured) *fakeDynamic {
	fake := &fakeDynamic{objects: make(map[schema.GroupVersionResource]map[string]*unstructured.Unstructured)}
	for _, object := range objects {
		group, version, err := splitAPIVersion(object.GetAPIVersion())
		if err != nil {
			panic(err)
		}
		plural, _ := meta.UnsafeGuessKindToResource(schema.GroupVersionKind{Group: group, Version: version, Kind: object.GetKind()})
		if fake.objects[plural] == nil {
			fake.objects[plural] = make(map[string]*unstructured.Unstructured)
		}
		fake.objects[plural][objectKey(object.GetNamespace(), object.GetName())] = object.DeepCopy()
	}
	return fake
}

var _ dynamic.Interface = (*fakeDynamic)(nil)

// object returns the object the fake stores for one type, namespace and name.
func (f *fakeDynamic) object(resource schema.GroupVersionResource, namespace, name string) *unstructured.Unstructured {
	return f.objects[resource][objectKey(namespace, name)]
}

func (f *fakeDynamic) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &fakeResource{dynamic: f, resource: resource}
}

// fakeResource is one resource of one namespace, or of no namespace.
type fakeResource struct {
	dynamic   *fakeDynamic
	resource  schema.GroupVersionResource
	namespace string
}

var _ dynamic.NamespaceableResourceInterface = (*fakeResource)(nil)

func (r *fakeResource) Namespace(namespace string) dynamic.ResourceInterface {
	return &fakeResource{dynamic: r.dynamic, resource: r.resource, namespace: namespace}
}

func (r *fakeResource) Get(_ context.Context, name string, _ metav1.GetOptions, _ ...string) (*unstructured.Unstructured, error) {
	object := r.dynamic.objects[r.resource][objectKey(r.namespace, name)]
	if object == nil {
		return nil, apierrors.NewNotFound(schema.GroupResource{Group: r.resource.Group, Resource: r.resource.Resource}, name)
	}
	return object.DeepCopy(), nil
}

func (r *fakeResource) List(_ context.Context, _ metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	list := &unstructured.UnstructuredList{}
	for key, object := range r.dynamic.objects[r.resource] {
		if r.namespace != "" && !strings.HasPrefix(key, r.namespace+"/") {
			continue
		}
		list.Items = append(list.Items, *object.DeepCopy())
	}
	return list, nil
}

func (r *fakeResource) Update(_ context.Context, object *unstructured.Unstructured, _ metav1.UpdateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if r.dynamic.objects[r.resource] == nil {
		r.dynamic.objects[r.resource] = make(map[string]*unstructured.Unstructured)
	}
	stored := object.DeepCopy()
	r.dynamic.objects[r.resource][objectKey(stored.GetNamespace(), stored.GetName())] = stored
	return stored.DeepCopy(), nil
}

func (r *fakeResource) Create(ctx context.Context, obj *unstructured.Unstructured, _ metav1.CreateOptions, _ ...string) (*unstructured.Unstructured, error) {
	if r.dynamic.object(r.resource, r.namespace, obj.GetName()) != nil {
		return nil, apierrors.NewAlreadyExists(r.resource.GroupResource(), obj.GetName())
	}
	return r.Update(ctx, obj, metav1.UpdateOptions{})
}

func (r *fakeResource) UpdateStatus(context.Context, *unstructured.Unstructured, metav1.UpdateOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("the test fake does not write status")
}

func (r *fakeResource) Delete(_ context.Context, name string, _ metav1.DeleteOptions, _ ...string) error {
	key := objectKey(r.namespace, name)
	if _, ok := r.dynamic.objects[r.resource][key]; !ok {
		return apierrors.NewNotFound(schema.GroupResource{Group: r.resource.Group, Resource: r.resource.Resource}, name)
	}
	delete(r.dynamic.objects[r.resource], key)
	return nil
}

func (r *fakeResource) DeleteCollection(context.Context, metav1.DeleteOptions, metav1.ListOptions) error {
	return fmt.Errorf("the test fake does not delete collections")
}

func (r *fakeResource) Watch(context.Context, metav1.ListOptions) (watch.Interface, error) {
	return nil, fmt.Errorf("the test fake does not watch")
}

func (r *fakeResource) Patch(_ context.Context, name string, _ types.PatchType, data []byte, _ metav1.PatchOptions, _ ...string) (*unstructured.Unstructured, error) {
	object := &unstructured.Unstructured{}
	if err := json.Unmarshal(data, &object.Object); err != nil {
		return nil, err
	}
	object.SetNamespace(r.namespace)
	object.SetName(name)
	if r.dynamic.objects[r.resource] == nil {
		r.dynamic.objects[r.resource] = make(map[string]*unstructured.Unstructured)
	}
	stored := object.DeepCopy()
	r.dynamic.objects[r.resource][objectKey(r.namespace, name)] = stored
	return stored.DeepCopy(), nil
}

func (r *fakeResource) Apply(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions, ...string) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("the test fake does not apply")
}

func (r *fakeResource) ApplyStatus(context.Context, string, *unstructured.Unstructured, metav1.ApplyOptions) (*unstructured.Unstructured, error) {
	return nil, fmt.Errorf("the test fake does not apply status")
}

func objectKey(namespace, name string) string { return namespace + "/" + name }

// unstructuredObject builds one object a cluster would return.
func unstructuredObject(apiVersion, kind, namespace, name string, labels map[string]string) *unstructured.Unstructured {
	metadata := map[string]interface{}{"name": name, "labels": toInterfaceMap(labels)}
	if namespace != "" {
		metadata["namespace"] = namespace
	}
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   metadata,
	}}
}

// anchorObject builds one environment anchor. It is one object a group can
// declare; the template name is what a group template policy compares against.
func anchorObject(namespace, name, templateName string, labels map[string]string) *unstructured.Unstructured {
	object := unstructuredObject("app.kubecube.io/v1", "AgentEnvironment", namespace, name, labels)
	if templateName != "" {
		if err := unstructured.SetNestedField(object.Object, templateName, "spec", "templateName"); err != nil {
			panic(err)
		}
	}
	return object
}

// ownedBy builds an object reached through its owner's chain: it carries no
// group label of its own, which is exactly why the membership walk needs it.
func ownedBy(apiVersion, kind, namespace, name, ownerAPIVersion, ownerKind, ownerName string) *unstructured.Unstructured {
	object := unstructuredObject(apiVersion, kind, namespace, name, nil)
	reference := map[string]interface{}{
		"apiVersion": ownerAPIVersion,
		"kind":       ownerKind,
		"name":       ownerName,
		// The walk matches owners by name in this fixture; the UID is what a real
		// cluster adds and what keeps a recreated owner from deriving anything.
		"uid": ownerName + "-uid",
	}
	if err := unstructured.SetNestedSlice(object.Object, []interface{}{reference}, "metadata", "ownerReferences"); err != nil {
		panic(err)
	}
	return object
}

func toInterfaceMap(values map[string]string) map[string]interface{} {
	out := make(map[string]interface{}, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

// tokenOf verifies a token the same way the platform does, so a test can assert
// what the token establishes rather than only that it is a string.
func tokenOf(t *testing.T, secret, token string) mcp.Session {
	t.Helper()
	established, err := (mcp.Verifier{Secret: secret}).Verify(token)
	if err != nil {
		t.Fatalf("the issued token does not verify: %v", err)
	}
	return established
}

func TestManualAPIWithoutLoginIs401(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentsessions", "",
		[]byte(`{"metadata":{"name":"sess-1"},"spec":{"groupRef":{"name":"`+testGroupName+`","namespace":"`+testNamespace+`","cluster":"`+testCluster+`"}}}`))

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("POST session without a login = %d, want 401", recorder.Code)
	}
}

func TestManualAPIRefusesWhenAuthorizeRefuses(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, func(context.Context, string, string, authorizer.Attributes) error {
		return fmt.Errorf("forbidden: no rule allows it")
	})

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentsessions", testUser,
		[]byte(`{"metadata":{"name":"sess-1"},"spec":{"groupRef":{"name":"`+testGroupName+`","namespace":"`+testNamespace+`","cluster":"`+testCluster+`"}}}`))

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("POST session without a grant = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
}

func TestCreateSessionForcesOwnerAndAnswers202WithoutToken(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)

	router := newManualRouter()
	recorder := perform(router, http.MethodPost,
		"/api/v1/cube/agentsessions", testUser,
		[]byte(`{"metadata":{"name":"sess-1","namespace":"`+testNamespace+`"},
			"spec":{"groupRef":{"name":"`+testGroupName+`","namespace":"`+testNamespace+`","cluster":"`+testCluster+`"},"owner":{"user":"mallory","client":"acceptance"},
			"tools":["list_group_resources","get_resource"]}}`))

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("POST session = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), `"token":`) {
		t.Fatalf("the creation answer carries a token: %s", recorder.Body.String())
	}

	var answer struct {
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, recorder, &answer)

	if answer.Session.Spec.Owner.User != testUser {
		t.Errorf("the session's owner = %q, want the login user %q", answer.Session.Spec.Owner.User, testUser)
	}
	if answer.Session.Namespace != testNamespace || answer.Session.Name != "sess-1" {
		t.Errorf("the session = %s/%s, want %s/sess-1", answer.Session.Namespace, answer.Session.Name, testNamespace)
	}
	if answer.Session.Spec.GroupRef.UID != testGroupUID {
		t.Errorf("the session's group = %q, want %q", answer.Session.Spec.GroupRef.UID, testGroupUID)
	}
	if answer.Session.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("the creation answer reports phase %q, want %q", answer.Session.Status.Phase, appv1.SessionPhasePending)
	}

	// The forged owner must not have reached the object either.
	stored := &appv1.AgentSession{}
	cli := clients.Interface().Kubernetes(constants.LocalCluster)
	if err := cli.Direct().Get(context.Background(), clientKey(testNamespace, "sess-1"), stored); err != nil {
		t.Fatalf("reading the created session: %v", err)
	}
	if stored.Spec.Owner.User != testUser {
		t.Errorf("the stored owner = %q, want %q", stored.Spec.Owner.User, testUser)
	}
}

func TestIssueTokenBeforeReadyIsConflict(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), sessionObject("uid-1", appv1.SessionPhasePending, "")}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentsessions/"+testNamespace+"/sess-1/token", testUser, nil)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("POST token on a pending session = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
}

func TestIssueTokenOnReadySessionAnswersOnceAndStoresOnlyJTI(t *testing.T) {
	const secret = "unit-test-secret"
	t.Setenv("MCP_TOKEN_SECRET", secret)

	startPlatform(t, []client.Object{groupObject(), sessionObject("uid-1", appv1.SessionPhaseReady, "")}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	recorder := perform(router, http.MethodPost,
		"/api/v1/cube/agentsessions/"+testNamespace+"/sess-1/token", testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("POST token on a ready session = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Token   string             `json:"token"`
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Token == "" {
		t.Fatal("the token answer is empty")
	}
	if answer.Session.Status.TokenJTI == "" {
		t.Fatal("the token's id was not recorded on the session")
	}

	// The token establishes the session the object describes.
	established := tokenOf(t, secret, answer.Token)
	if established.Owner != testUser {
		t.Errorf("the token's subject = %q, want %q", established.Owner, testUser)
	}
	if established.UID != "uid-1" {
		t.Errorf("the token's session = %q, want uid-1", established.UID)
	}
	if established.TokenJTI != answer.Session.Status.TokenJTI {
		t.Errorf("the token's id = %q, and the session recorded %q", established.TokenJTI, answer.Session.Status.TokenJTI)
	}
	if established.Mode != appv1.SessionModeReadOnly {
		t.Errorf("the token's mode = %q, want %q", established.Mode, appv1.SessionModeReadOnly)
	}

	// The token is answered once: the object keeps its id and never the string.
	read := perform(router, http.MethodGet, "/api/v1/cube/agentsessions/"+testNamespace+"/sess-1", testUser, nil)
	if read.Code != http.StatusOK {
		t.Fatalf("GET session = %d, want 200: %s", read.Code, read.Body.String())
	}
	if strings.Contains(read.Body.String(), `"token":`) {
		t.Fatalf("the session object carries the token: %s", read.Body.String())
	}
	if !strings.Contains(read.Body.String(), answer.Session.Status.TokenJTI) {
		t.Fatalf("the session object does not carry the token's id: %s", read.Body.String())
	}
}

func TestRevokeSessionEndsTheToken(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), sessionObject("uid-1", appv1.SessionPhaseReady, "old-jti")}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	recorder := perform(router, http.MethodDelete, "/api/v1/cube/agentsessions/"+testNamespace+"/sess-1", testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("DELETE session = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	read := perform(router, http.MethodGet, "/api/v1/cube/agentsessions/"+testNamespace+"/sess-1", testUser, nil)
	var session appv1.AgentSession
	decodeInto(t, read, &session)
	if session.Status.Phase != appv1.SessionPhaseRevoked {
		t.Errorf("the revoked session is %q, want %q", session.Status.Phase, appv1.SessionPhaseRevoked)
	}
	if session.Status.TokenJTI != "" {
		t.Errorf("the revoked session still records the token id %q", session.Status.TokenJTI)
	}

	t.Setenv("MCP_TOKEN_SECRET", "unit-test-secret")
	again := perform(router, http.MethodPost, "/api/v1/cube/agentsessions/"+testNamespace+"/sess-1/token", testUser, nil)
	if again.Code != http.StatusConflict {
		t.Fatalf("POST token on a revoked session = %d, want 409", again.Code)
	}
}

func TestCheckAuthorizeRefusesWhenItCannotBeSure(t *testing.T) {
	startPlatform(t, nil, nil)

	// The fake member cluster has no REST mapper, which is exactly the case the
	// boundary has to refuse rather than fall back on.
	if err := checkAuthorize(context.Background(), testCluster, testUser, attrsFor(testUser, constants.GetVerb, testNamespace, "resourcegroups")); err == nil {
		t.Fatal("CheckAuthorize with no REST mapper = nil, want a refusal")
	}
	if err := checkAuthorize(context.Background(), "no-such-cluster", testUser, attrsFor(testUser, constants.GetVerb, testNamespace, "resourcegroups")); err == nil {
		t.Fatal("CheckAuthorize on an unknown cluster = nil, want a refusal")
	}
	if err := checkAuthorize(context.Background(), testCluster, "", attrsFor(testUser, constants.GetVerb, testNamespace, "resourcegroups")); err == nil {
		t.Fatal("CheckAuthorize with no user = nil, want a refusal")
	}
	if err := checkAuthorize(context.Background(), testCluster, "someone-else", attrsFor(testUser, constants.GetVerb, testNamespace, "resourcegroups")); err == nil {
		t.Fatal("CheckAuthorize about another user = nil, want a refusal")
	}
}

func TestCreateResourceGroupRequiresTheNamespaceToBeInItsCluster(t *testing.T) {
	startPlatform(t, nil, []client.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}}})
	withAuthorize(t, allowAll)
	router := newManualRouter()

	recorder := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace="+testNamespace, testUser,
		[]byte(`{"metadata":{"name":"`+testGroupName+`"},"spec":{"cluster":"`+testCluster+`"}}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("POST group = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	stored := &appv1.ResourceGroup{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().
		Get(context.Background(), clientKey(testNamespace, testGroupName), stored); err != nil {
		t.Fatalf("reading the created group: %v", err)
	}
	if stored.Spec.Cluster != testCluster {
		t.Errorf("the created group's cluster = %q, want %q", stored.Spec.Cluster, testCluster)
	}

	// A cluster the platform does not know cannot be the group's cluster.
	unknown := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace="+testNamespace, testUser,
		[]byte(`{"metadata":{"name":"other-group"},"spec":{"cluster":"no-such-cluster"}}`))
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("POST group in an unknown cluster = %d, want 400: %s", unknown.Code, unknown.Body.String())
	}
}

func TestDeclareAndReleaseAnOrdinaryResource(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, memberMapper())
	deployment := unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "shop-web"})
	member := newFakeDynamic(deployment)
	withMemberReads(t, member)
	router := newManualRouter()
	gvr := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}

	declared := perform(router, http.MethodPost,
		"/api/v1/cube/resourcegroups/"+testNamespace+"/"+testGroupName+"/members", testUser,
		[]byte(`{"apiVersion":"apps/v1","kind":"Deployment","name":"web"}`))
	if declared.Code != http.StatusOK {
		t.Fatalf("POST ordinary member = %d, want 200: %s", declared.Code, declared.Body.String())
	}
	stored := member.object(gvr, testNamespace, "web")
	if stored == nil || stored.GetLabels()[resourcegroup.Label] != testGroupUID {
		t.Fatalf("the ordinary member was not labelled: %v", stored.GetLabels())
	}

	released := perform(router, http.MethodDelete,
		"/api/v1/cube/resourcegroups/"+testNamespace+"/"+testGroupName+"/members/Deployment/web?apiVersion=apps/v1", testUser, nil)
	if released.Code != http.StatusOK {
		t.Fatalf("DELETE ordinary member = %d, want 200: %s", released.Code, released.Body.String())
	}
	stored = member.object(gvr, testNamespace, "web")
	if stored == nil {
		t.Fatal("releasing the ordinary member deleted the object")
	}
	if _, present := stored.GetLabels()[resourcegroup.Label]; present {
		t.Errorf("releasing the ordinary member left the group label: %v", stored.GetLabels())
	}
}

func TestDeclareMemberWritesTheGroupLabel(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, memberMapper())
	member := newFakeDynamic(
		anchorObject(testNamespace, "env-1", "node-mysql", map[string]string{"app": "shop-web"}),
	)
	withMemberReads(t, member)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/resourcegroups/"+testNamespace+"/"+testGroupName+"/members", testUser,
		[]byte(`{"apiVersion":"app.kubecube.io/v1","kind":"AgentEnvironment","name":"env-1"}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("POST member = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	stored := member.object(schema.GroupVersionResource{Group: "app.kubecube.io", Version: "v1", Resource: "agentenvironments"}, testNamespace, "env-1")
	if stored == nil {
		t.Fatal("the member was not updated")
	}
	if stored.GetLabels()[resourcegroup.Label] != testGroupUID {
		t.Errorf("the member's group label = %q, want %q", stored.GetLabels()[resourcegroup.Label], testGroupUID)
	}
	if stored.GetLabels()["app"] != "shop-web" {
		t.Errorf("declaring the member dropped its own labels: %v", stored.GetLabels())
	}
}

// A group is a container a person fills, and the person has to be able to see
// what is in it.
//
// The counts on the group's status answer "how many", not "which": a member
// that lost its label and a member that was never declared look the same in a
// total. This endpoint answers the list the counts cannot, in the same shape the
// agent's `list_group_resources` already answers - one implementation, so a
// person and a session cannot be told different things about the same group.
func TestListMembersAnswersTheDeclaredAndTheDerived(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, memberMapper())
	withMemberObjects(t, []*unstructured.Unstructured{
		anchorObject(testNamespace, "env-1", "node-mysql", map[string]string{resourcegroup.Label: testGroupUID}),
		ownedBy("apps/v1", "Deployment", testNamespace, "web", "app.kubecube.io/v1", "AgentEnvironment", "env-1"),
		ownedBy("apps/v1", "ReplicaSet", testNamespace, "web-6d4f", "apps/v1", "Deployment", "web"),
		ownedBy("v1", "Pod", testNamespace, "web-6d4f-x2k", "apps/v1", "ReplicaSet", "web-6d4f"),
		// a member of nothing: it must not appear
		unstructuredObject("apps/v1", "Deployment", testNamespace, "unrelated", nil),
	})

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/resourcegroups/"+testNamespace+"/"+testGroupName+"/members", testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET members = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Group    string `json:"group"`
		GroupUID string `json:"groupUID"`
		Declared []struct {
			Class string `json:"class"`
			Kind  string `json:"kind"`
			Name  string `json:"name"`
		} `json:"declared"`
		Derived []struct {
			Class       string `json:"class"`
			Kind        string `json:"kind"`
			Name        string `json:"name"`
			DerivedFrom string `json:"derivedFrom"`
		} `json:"derived"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatalf("the answer is not JSON: %v: %s", err, recorder.Body.String())
	}

	if answer.Group != testGroupName || answer.GroupUID != testGroupUID {
		t.Errorf("group = %q/%q, want %q/%q", answer.Group, answer.GroupUID, testGroupName, testGroupUID)
	}
	if len(answer.Declared) != 1 || answer.Declared[0].Name != "env-1" || answer.Declared[0].Kind != "AgentEnvironment" {
		t.Errorf("declared = %+v, want the one environment anchor env-1", answer.Declared)
	}
	if len(answer.Derived) != 3 {
		t.Errorf("derived = %d entries, want the Deployment, ReplicaSet and Pod: %+v", len(answer.Derived), answer.Derived)
	}
	for _, derived := range answer.Derived {
		if derived.Name == "unrelated" {
			t.Errorf("an object that belongs to no group was listed as a member")
		}
		// A derived member is reached through its owner, so the list has to say
		// which object it came from: "these four appeared on their own" is the
		// question this field answers.
		if derived.DerivedFrom == "" {
			t.Errorf("derived member %s/%s names no owner", derived.Kind, derived.Name)
		}
	}
}

// The request and change-request APIs are served now, and they run on the
// console's authentication: a call that reached them without a logged-in person
// is refused rather than answered as a stub.
func TestRequestAPIsRequireALoggedInCaller(t *testing.T) {
	startPlatform(t, nil, nil)
	router := newManualRouter()

	for _, path := range []string{
		"/api/v1/cube/permissionrequests",
		"/api/v1/cube/changerequests",
	} {
		recorder := perform(router, http.MethodGet, path, "", nil)
		if recorder.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without a caller = %d, want 401: %s", path, recorder.Code, recorder.Body.String())
		}
	}
}
