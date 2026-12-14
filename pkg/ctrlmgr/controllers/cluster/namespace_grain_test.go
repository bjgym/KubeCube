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

package controllers

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
)

func nsGrainScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = clusterv1.AddToScheme(s)
	return s
}

// TestNamespaceGrainInstallSetStaysInsideTheNamespace is the design's hard
// boundary: no object the grain installs may be cluster-scoped, and no object
// may live outside managedNamespace. RBAC cannot delegate cluster-scoped
// creates to a namespace Role, so a single violation here would resurrect the
// sit-98 failure under a new name.
func TestNamespaceGrainInstallSetStaysInsideTheNamespace(t *testing.T) {
	const namespace = "user-own-ns"
	objects := []struct {
		kind      string
		namespace string
	}{
		{"Role", nsRole(namespace).Namespace},
		{"RoleBinding", nsRoleBinding(namespace).Namespace},
		{"ServiceAccount", nsServiceAccount(namespace).Namespace},
	}
	for _, o := range objects {
		if o.namespace != namespace {
			t.Errorf("%s lands in namespace %q, want %q: the install set must never leave the managed namespace", o.kind, o.namespace, namespace)
		}
	}

	// The Role must not be a ClusterRole in disguise: the rules it carries are
	// namespace-scoped by construction (rbacv1.Role has no cluster scope), so
	// the check here is that the builder returns a Role, never a ClusterRole.
	var _ *rbacv1.Role = nsRole(namespace)
}

// TestNsRoleGrantsNoClusterScopedPower pins the Role's rules: everything it
// names is namespaced. A rule naming a cluster-scoped resource (nodes,
// persistentvolumes, customresourcedefinitions) would be dead weight through a
// Role — and a lie in review.
func TestNsRoleGrantsNoClusterScopedPower(t *testing.T) {
	clusterScopedResources := map[string]bool{
		"namespaces": true, "nodes": true, "persistentvolumes": true,
		"customresourcedefinitions": true, "clusterroles": true,
		"clusterrolebindings": true, "validatingwebhookconfigurations": true,
		"mutatingwebhookconfigurations": true, "apiservices": true,
	}
	role := nsRole("user-own-ns")
	for _, rule := range role.Rules {
		for _, resource := range rule.Resources {
			if clusterScopedResources[resource] {
				t.Errorf("ns-grain Role names cluster-scoped resource %q; namespace-grain install sets never touch cluster scope", resource)
			}
		}
	}
	if len(role.Rules) == 0 {
		t.Fatal("ns-grain Role carries no rules; the agent would be unable to read its own namespace")
	}
}

// TestNsAgentWorkloadRunsInTheUserNamespace verifies the workload builders
// retarget from the platform namespace to the managed one, and that the agent
// launches in ns mode.
func TestNsAgentWorkloadRunsInTheUserNamespace(t *testing.T) {
	cluster := &clusterv1.Cluster{ObjectMeta: metav1.ObjectMeta{Name: "sit-98"}}
	deployment, svc, err := nsAgentWorkload(cluster, "user-own-ns")
	if err != nil {
		t.Fatalf("nsAgentWorkload() error = %v", err)
	}
	if deployment.Namespace != "user-own-ns" {
		t.Errorf("deployment namespace = %q, want the managed namespace", deployment.Namespace)
	}
	if svc.Namespace != "user-own-ns" {
		t.Errorf("service namespace = %q, want the managed namespace", svc.Namespace)
	}
	if deployment.Spec.Template.Spec.ServiceAccountName != "kubecube-warden" {
		t.Errorf("serviceAccountName = %q, want the ns-grain agent identity", deployment.Spec.Template.Spec.ServiceAccountName)
	}
	foundMode := false
	for _, arg := range deployment.Spec.Template.Spec.Containers[0].Args {
		if arg == "-access-scope=namespace" {
			foundMode = true
		}
	}
	if !foundMode {
		t.Error("agent launches without -access-scope=namespace; ns mode would silently never engage")
	}
}

// TestSetNamespaceGrainStatusNeverUsesInitFailed pins the ladder's promise: a
// restricted member is expressed as an unlit level with a reason, never as the
// cluster-grain failure state.
func TestSetNamespaceGrainStatusNeverUsesInitFailed(t *testing.T) {
	cluster := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
		Spec: clusterv1.ClusterSpec{
			AccessScope:      clusterv1.NamespaceScope,
			ManagedNamespace: "user-own-ns",
		},
		Status: clusterv1.ClusterStatus{Anchor: &clusterv1.MemberAnchor{NamespaceUID: "uid-1"}},
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "user-own-ns", UID: "uid-1"}}
	existing := []runtime.Object{cluster.DeepCopy(), ns, deploymentFor("user-own-ns", "warden")}
	// WithStatusSubresource matters: without it the fake client writes status
	// through the main Update, and a Status().Update call sees no object.
	r := &ClusterReconciler{Client: fake.NewClientBuilder().WithScheme(nsGrainScheme()).WithRuntimeObjects(existing...).WithStatusSubresource(&clusterv1.Cluster{}).Build()}

	if err := r.setNamespaceGrainStatus(context.Background(), cluster, clusterv1.LevelObserved, "agent deployment pending: whatever"); err != nil {
		t.Fatalf("setNamespaceGrainStatus() error = %v", err)
	}
	fresh := &clusterv1.Cluster{}
	_ = r.Get(context.Background(), types.NamespacedName{Name: cluster.Name}, fresh)
	if fresh.Status.Reason == "" {
		t.Error("a restricted member must carry its reason on the object; the sit-98 defect was the reason living only in logs")
	}
	if fresh.Status.State != nil && *fresh.Status.State == clusterv1.ClusterInitFailed {
		t.Error("namespace-grain members never enter initFailed; restriction is an unlit layer, not a failure state")
	}
}

// deploymentFor builds a minimal Deployment object so the fake client can
// store it.
func deploymentFor(namespace, name string) *appsv1.Deployment {
	replicas := int32(1)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
		},
	}
}
