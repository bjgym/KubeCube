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

package permission

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainFallbackCluster   = "sit-98"
	grainFallbackClusterID = "cluster-uid-sit-98"
	grainFallbackNS        = "gym"
	grainFallbackGroupUID  = "group-uid-grain"
)

func grainFallbackStorage() string {
	return agentgrain.StorageNamespaceFor(grainFallbackClusterID, grainFallbackNS)
}

// grainLoaderSession is a namespace-grain session: its own object lives in the
// derived pivot storage namespace, while its group's members live in the member
// namespace.
func grainLoaderSession(storage string) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sess-grain-1",
			Namespace: storage,
			UID:       "uid-grain-1",
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         grainFallbackCluster,
				constants.AgentMemberNamespaceAnnotation: grainFallbackNS,
			},
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "root"},
			GroupRef: appv1.GroupRef{
				Name:      "shop-web",
				UID:       grainFallbackGroupUID,
				Cluster:   grainFallbackCluster,
				Namespace: storage,
			},
			Mode: appv1.SessionModeReadOnly,
		},
	}
}

func grainObject(apiVersion, kind, namespace, name, uid string, labels map[string]string, owners ...metav1.OwnerReference) *unstructured.Unstructured {
	object := &unstructured.Unstructured{}
	object.SetAPIVersion(apiVersion)
	object.SetKind(kind)
	object.SetNamespace(namespace)
	object.SetName(name)
	object.SetUID(types.UID(uid))
	object.SetLabels(labels)
	object.SetOwnerReferences(owners)
	return object
}

func grainBaseline(storage string) appv1.AgentPermission {
	return appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: storage},
		Spec: appv1.AgentPermissionSpec{
			Cluster: grainFallbackCluster,
			GroupRef: &appv1.GroupRef{
				Name: "shop-web", UID: grainFallbackGroupUID,
				Cluster: grainFallbackCluster, Namespace: storage,
			},
			Effect: appv1.PermissionEffectAllow,
			Source: appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
}

// A namespace-grain baseline reads its membership from the callback and matches
// it in the member namespace: the walk is handed the session as stored (with
// its address annotation), the authorizations are read from the storage
// namespace, and a target is a member only in the namespace the member object
// actually lives in. A deny scoped to the session still wins over the baseline.
func TestLoaderGrainBaselineUsesMemberNamespaceFromCallback(t *testing.T) {
	ctx := context.Background()
	storage := grainFallbackStorage()
	session := grainLoaderSession(storage)

	anchorOwner := metav1.OwnerReference{
		APIVersion: "app.kubecube.io/v1", Kind: "AgentEnvironment", Name: "env-1", UID: "uid-env",
	}
	objects := []*unstructured.Unstructured{
		grainObject("app.kubecube.io/v1", "AgentEnvironment", grainFallbackNS, "env-1", "uid-env",
			map[string]string{resourcegroup.Label: grainFallbackGroupUID}),
		grainObject("apps/v1", "Deployment", grainFallbackNS, "web", "uid-web", nil, anchorOwner),
		grainObject("apps/v1", "Deployment", grainFallbackNS, "api", "uid-api", nil, anchorOwner),
		grainObject("apps/v1", "ReplicaSet", grainFallbackNS, "web-rs", "uid-rs", nil,
			metav1.OwnerReference{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "uid-web", Controller: boolPtr(true),
			}),
	}

	var objectSession *appv1.AgentSession
	var authorizationNS string
	deny := appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-web", Namespace: storage},
		Spec: appv1.AgentPermissionSpec{
			Cluster: grainFallbackCluster,
			SessionRef: &appv1.ObjectRef{
				Namespace: storage, Name: "sess-grain-1", UID: "uid-grain-1",
			},
			Namespaces: []string{grainFallbackNS},
			Target: appv1.PermissionTarget{
				Objects: []appv1.TargetObject{{
					Namespace: grainFallbackNS, APIVersion: "apps/v1", Kind: "Deployment", Name: "web",
				}},
			},
			Tools:  []appv1.ToolName{appv1.ToolGetResource},
			Effect: appv1.PermissionEffectDeny,
			Source: appv1.PermissionSourceManual,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}

	loader := Loader{
		Objects: func(_ context.Context, got *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			objectSession = got
			return objects, nil
		},
		Authorizations: func(_ context.Context, namespace string) ([]appv1.AgentPermission, error) {
			authorizationNS = namespace
			return []appv1.AgentPermission{grainBaseline(storage), deny}, nil
		},
	}

	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if authorizationNS != storage {
		t.Errorf("authorizations read from namespace %q, want the storage namespace %q", authorizationNS, storage)
	}
	if objectSession == nil || objectSession.Namespace != storage ||
		objectSession.Annotations[constants.AgentMemberNamespaceAnnotation] != grainFallbackNS {
		t.Errorf("the membership walk received session %+v, want the stored grain session with its address annotation", objectSession)
	}

	// The derived ReplicaSet is reached through the declared Deployment's owner
	// chain, and the target namespace is the member namespace.
	derived := target(grainFallbackNS, "web-rs", replicaSetGVR, nil, nil)
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, derived); !decision.Allowed {
		t.Errorf("derived grain member = %+v, want it allowed through the group closure", decision)
	}

	// A deny scoped to the session still wins over the group baseline.
	web := target(grainFallbackNS, "web", deploymentGVR, nil, nil)
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, web); decision.Allowed {
		t.Errorf("denied grain member = %+v, want the session's deny to win", decision)
	}
	api := target(grainFallbackNS, "api", deploymentGVR, nil, nil)
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, api); !decision.Allowed {
		t.Errorf("allowed grain member = %+v, want the baseline to allow api", decision)
	}

	// A target naming the storage namespace is not a member even when an object
	// with the same name is one in the member namespace.
	inStorage := target(storage, "web", deploymentGVR, nil, nil)
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, inStorage); decision.Allowed {
		t.Errorf("a target in the storage namespace = %+v, want it refused", decision)
	}
	// Nor is an object of the same name in another namespace.
	otherNS := target("other-space", "api", deploymentGVR, nil, nil)
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, otherNS); decision.Allowed {
		t.Errorf("a target outside the member namespace = %+v, want it refused", decision)
	}
}

// fallbackClient gives the fake member client the REST mapper the label-only
// fallback consults while keeping the rest of the fake client intact.
type fallbackClient struct {
	mgrclient.Client
	mapper meta.RESTMapper
}

func (c fallbackClient) RESTMapper() meta.RESTMapper { return c.mapper }

// The label-only fallback for a grain session evaluates membership in the
// target's own namespace on the member cluster with the stored credential. It
// never substitutes the member namespace for the storage namespace and never
// impersonates the session owner, so it cannot widen what a label-only read
// allows.
func TestLoaderGrainFallbackMembershipDoesNotBroaden(t *testing.T) {
	ctx := context.Background()
	storage := grainFallbackStorage()

	var mu sync.Mutex
	var paths []string
	var impersonated []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		impersonated = append(impersonated, r.Header.Get("Impersonate-User"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/namespaces/"+grainFallbackNS+"/deployments") {
			fmt.Fprintf(w,
				`{"apiVersion":"apps/v1","kind":"DeploymentList","metadata":{},"items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","namespace":%q,"labels":{%q:%q}}}]}`,
				grainFallbackNS, resourcegroup.Label, grainFallbackGroupUID)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`))
	}))
	defer server.Close()

	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("building the scheme: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: scheme})
	clients.InitCubeClientSetWithOpts(nil)

	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, meta.RESTScopeNamespace)
	member := &multicluster.InternalCluster{
		Name: grainFallbackCluster,
		Client: fallbackClient{
			Client: mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme}),
			mapper: mapper,
		},
		Config: &rest.Config{Host: server.URL},
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: grainFallbackCluster, UID: types.UID(grainFallbackClusterID)},
			Spec: clusterv1.ClusterSpec{
				IsMemberCluster:  true,
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: grainFallbackNS,
			},
		},
	}
	if err := multicluster.Interface().Add(grainFallbackCluster, member); err != nil {
		t.Fatalf("adding the grain fallback cluster: %v", err)
	}

	session := grainLoaderSession(storage)

	// A nil enumeration selects the label-only fallback.
	membership, err := (Loader{}).membershipOf(ctx, session)
	if err != nil {
		t.Fatalf("membershipOf without enumeration: %v", err)
	}
	if _, ok := membership.(clusterMembership); !ok {
		t.Fatalf("membershipOf without enumeration = %T, want clusterMembership", membership)
	}

	inMember := target(grainFallbackNS, "web", deploymentGVR, nil, nil)
	if !membership.Contains(ctx, grainFallbackGroupUID, inMember) {
		t.Fatalf("fallback membership refused a labelled member in the member namespace; paths = %v", paths)
	}

	mu.Lock()
	if len(paths) != 1 || paths[0] != "/apis/apps/v1/namespaces/"+grainFallbackNS+"/deployments" {
		mu.Unlock()
		t.Fatalf("fallback listed %v, want the member namespace only", paths)
	}
	if impersonated[0] != "" {
		mu.Unlock()
		t.Errorf("fallback impersonated %q, want the stored credential itself", impersonated[0])
	}
	mu.Unlock()

	// A target in the storage namespace is looked up there (and absent), never
	// mapped onto the member namespace.
	inStorage := target(storage, "web", deploymentGVR, nil, nil)
	if membership.Contains(ctx, grainFallbackGroupUID, inStorage) {
		t.Error("the fallback allowed a target in the storage namespace")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 2 {
		t.Fatalf("fallback made %d requests, want 2: %v", len(paths), paths)
	}
	if paths[1] != "/apis/apps/v1/namespaces/"+storage+"/deployments" {
		t.Errorf("fallback listed %q for a storage-namespace target, want that namespace, not the member namespace", paths[1])
	}
	if impersonated[1] != "" {
		t.Errorf("fallback impersonated %q, want the stored credential itself", impersonated[1])
	}
}
