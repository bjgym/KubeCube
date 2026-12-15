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

package yamldeploy

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
)

func setUpYAMLDeployGuard(t *testing.T) {
	t.Helper()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clusterv1.AddToScheme,
		userv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("building scheme: %v", err)
		}
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs: []client.Object{
			&userv1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "root"},
				Status:     userv1.UserStatus{PlatformAdmin: true},
			},
			&userv1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice"}},
		},
	})
	clients.InitCubeClientSetWithOpts(nil)

	fakeMgr, ok := multicluster.Interface().(*multicluster.FakerManagerImpl)
	if !ok {
		t.Fatalf("expected fake multicluster manager, got %T", multicluster.Interface())
	}
	fakeMgr.Clusters["sit-98"] = &multicluster.InternalCluster{
		Name: "sit-98",
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
			Spec: clusterv1.ClusterSpec{
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: "gym",
			},
		},
	}
}

func deploymentIn(namespace string) unstructured.Unstructured {
	obj := unstructured.Unstructured{}
	obj.SetAPIVersion("apps/v1")
	obj.SetKind("Deployment")
	obj.SetName("demo")
	obj.SetNamespace(namespace)
	return obj
}

// TestYAMLDeployGuardEnforcesAdminAndNamespace covers the YAML path's two
// pivot-side checks: a namespace-only credential cannot impersonate the console
// user, so the caller must be a platform administrator; and every object must
// live in the managed namespace.
func TestYAMLDeployGuardEnforcesAdminAndNamespace(t *testing.T) {
	setUpYAMLDeployGuard(t)

	if err := namespaceGrainDeployGuard("sit-98", "root", []unstructured.Unstructured{deploymentIn("gym")}); err != nil {
		t.Errorf("platform admin deploying into the managed namespace must pass, got %v", err)
	}
	if err := namespaceGrainDeployGuard("sit-98", "alice", []unstructured.Unstructured{deploymentIn("gym")}); err == nil || !strings.Contains(err.Error(), "platform administrator") {
		t.Errorf("tenant user must be refused, got %v", err)
	}
	if err := namespaceGrainDeployGuard("sit-98", "root", []unstructured.Unstructured{deploymentIn("other")}); err == nil || !strings.Contains(err.Error(), `only accepts objects in namespace "gym"`) {
		t.Errorf("foreign namespace must be refused, got %v", err)
	}
	if err := namespaceGrainDeployGuard("sit-98", "root", []unstructured.Unstructured{deploymentIn("")}); err == nil || !strings.Contains(err.Error(), "carries no namespace") {
		t.Errorf("cluster-scoped object must be refused, got %v", err)
	}
}
