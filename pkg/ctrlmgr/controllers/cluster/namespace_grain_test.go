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

package controllers

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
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
	cluster := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
		Spec: clusterv1.ClusterSpec{
			AccessScope:      clusterv1.NamespaceScope,
			ManagedNamespace: namespace,
			KubeConfig:       []byte("apiVersion: v1\nkind: Config\n"),
		},
	}
	objects := []struct {
		kind      string
		namespace string
	}{
		{"Role", namespacegrain.Role(namespace).Namespace},
		{"RoleBinding", namespacegrain.RoleBinding(namespace).Namespace},
		{"ServiceAccount", namespacegrain.ServiceAccount(namespace).Namespace},
		{"Secret", namespacegrain.KubeConfigSecret(cluster, namespace).Namespace},
		{"Deployment", namespacegrain.AgentDeployment(cluster, namespace).Namespace},
	}
	for _, o := range objects {
		if o.namespace != namespace {
			t.Errorf("%s lands in namespace %q, want %q: the install set must never leave the managed namespace", o.kind, o.namespace, namespace)
		}
	}

	// The Role must not be a ClusterRole in disguise: the rules it carries are
	// namespace-scoped by construction (rbacv1.Role has no cluster scope), so
	// the check here is that the builder returns a Role, never a ClusterRole.
	var _ *rbacv1.Role = namespacegrain.Role(namespace)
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
	role := namespacegrain.Role("user-own-ns")
	for _, rule := range role.Rules {
		if len(rule.NonResourceURLs) > 0 {
			t.Errorf("ns-grain Role names non-resource URLs %q; a namespaced Role cannot apply to non-resource URLs and the API server rejects it", rule.NonResourceURLs)
		}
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

// TestNsAgentWorkloadRunsInTheUserNamespace verifies the workload builder emits
// a namespace-mode agent that a namespace credential can actually run: it
// mounts the local kubeconfig Secret the install set creates, asks for no
// pivot kubeconfig, TLS material, chart downloader, hostPath or privilege, and
// launches in ns mode.
func TestNsAgentWorkloadRunsInTheUserNamespace(t *testing.T) {
	cluster := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
		Spec:       clusterv1.ClusterSpec{KubeConfig: []byte("local-credential")},
	}
	deployment := namespacegrain.AgentDeployment(cluster, "user-own-ns")
	if deployment.Namespace != "user-own-ns" {
		t.Errorf("deployment namespace = %q, want the managed namespace", deployment.Namespace)
	}
	if deployment.Spec.Template.Spec.ServiceAccountName != namespacegrain.ServiceAccountName {
		t.Errorf("serviceAccountName = %q, want the ns-grain agent identity", deployment.Spec.Template.Spec.ServiceAccountName)
	}
	if len(deployment.Spec.Template.Spec.InitContainers) != 0 {
		t.Errorf("ns-grain agent has init containers; the chart downloader is a cluster-grain concern")
	}
	podSpec := deployment.Spec.Template.Spec
	if len(podSpec.Volumes) != 1 || podSpec.Volumes[0].Secret == nil {
		t.Fatalf("ns-grain agent must mount exactly one Secret volume, got %+v", podSpec.Volumes)
	}
	if got := podSpec.Volumes[0].Secret.SecretName; got != namespacegrain.KubeConfigSecretName {
		t.Errorf("agent mounts Secret %q, want the local kubeconfig Secret %q", got, namespacegrain.KubeConfigSecretName)
	}
	for _, mount := range podSpec.Containers[0].VolumeMounts {
		if mount.MountPath == "/etc/tls" || mount.MountPath == "/etc/localtime" || mount.MountPath == "/root/helmchartpkg" {
			t.Errorf("ns-grain agent mounts %q; TLS, localtime hostPath and chart packages are cluster-grain concerns", mount.MountPath)
		}
	}
	if sc := podSpec.Containers[0].SecurityContext; sc == nil || sc.Privileged == nil || *sc.Privileged {
		t.Errorf("ns-grain agent must not request privileged mode")
	}
	foundMode := false
	for _, arg := range deployment.Spec.Template.Spec.Containers[0].Args {
		if arg == "-access-scope=namespace" {
			foundMode = true
		}
		if strings.HasPrefix(arg, "-pivot-cluster-kubeconfig") || strings.HasPrefix(arg, "-tls-") {
			t.Errorf("ns-grain agent arg %q requires credentials or listener material the namespace does not own", arg)
		}
	}
	if !foundMode {
		t.Error("agent launches without -access-scope=namespace; ns mode would silently never engage")
	}
	localKubeConfig := namespacegrain.KubeConfigSecret(cluster, "user-own-ns")
	if string(localKubeConfig.Data[namespacegrain.LocalKubeConfigKey]) != "local-credential" {
		t.Error("kubeconfig Secret does not carry the submitted namespace credential")
	}
	if _, hasPivot := localKubeConfig.Data["pivotCluster"]; hasPivot {
		t.Error("kubeconfig Secret carries a pivot credential into a namespace the user can read")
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

// TestBackfillNamespaceGrainAnchorPersistsObservedIdentity proves the controller
// can arm drift detection when admission's status write was lost. The Cluster
// CRD has a status subresource, so a Create cannot carry status; the anchor must
// be written by a status update or the drift check silently never runs.
func TestBackfillNamespaceGrainAnchorPersistsObservedIdentity(t *testing.T) {
	const (
		namespace = "gym"
		saUID     = "02b4d575-ab74-4710-8a63-ea2bce4c275b"
	)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(
		`{"kubernetes.io":{"namespace":"gym","serviceaccount":{"uid":"02b4d575-ab74-4710-8a63-ea2bce4c275b"}}}`))
	token := header + "." + payload + ".sig"
	rawKubeConfig := []byte(fmt.Sprintf(`
apiVersion: v1
kind: Config
clusters:
- name: member
  cluster:
    server: https://192.0.2.48:6443
contexts:
- name: member
  context:
    cluster: member
    user: member-user
current-context: member
users:
- name: member-user
  user:
    token: %s
`, token))

	cluster := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
		Spec: clusterv1.ClusterSpec{
			AccessScope:           clusterv1.NamespaceScope,
			ManagedNamespace:      namespace,
			KubernetesAPIEndpoint: "https://192.0.2.48:6443",
			KubeConfig:            rawKubeConfig,
		},
	}
	r := &ClusterReconciler{Client: fake.NewClientBuilder().
		WithScheme(nsGrainScheme()).
		WithRuntimeObjects(cluster.DeepCopy()).
		WithStatusSubresource(&clusterv1.Cluster{}).
		Build()}

	if err := r.backfillNamespaceGrainAnchor(context.Background(), cluster, "namespace-uid-1"); err != nil {
		t.Fatalf("backfillNamespaceGrainAnchor() error = %v", err)
	}
	if cluster.Status.Anchor == nil {
		t.Fatal("in-memory cluster was not given the persisted anchor")
	}

	fresh := &clusterv1.Cluster{}
	if err := r.Get(context.Background(), types.NamespacedName{Name: cluster.Name}, fresh); err != nil {
		t.Fatalf("read back cluster: %v", err)
	}
	if fresh.Status.Anchor == nil {
		t.Fatal("status.anchor was not persisted; drift detection would be blind")
	}
	if fresh.Status.Anchor.NamespaceUID != "namespace-uid-1" {
		t.Errorf("anchor namespace UID = %q, want the observed UID", fresh.Status.Anchor.NamespaceUID)
	}
	if fresh.Status.Anchor.ServerURL != "https://192.0.2.48:6443" {
		t.Errorf("anchor server URL = %q", fresh.Status.Anchor.ServerURL)
	}
	if fresh.Status.Anchor.ServiceAccountUID != saUID {
		t.Errorf("anchor ServiceAccount UID = %q, want %q", fresh.Status.Anchor.ServiceAccountUID, saUID)
	}
	if fresh.Status.VerifiedLevel != clusterv1.LevelRecorded {
		t.Errorf("verified level = %q, want %q", fresh.Status.VerifiedLevel, clusterv1.LevelRecorded)
	}
}

// TestEnsureNamespaceGrainResourcesInstallsSetAndWaitsForAgent pins the L2
// install set and its readiness contract. Every object lands inside
// managedNamespace; no Service is installed because the ns-mode warden serves
// nothing inbound; and a Deployment that has not reported available replicas is
// returned as an error so the reconcile can requeue rather than claim L2.
func TestEnsureNamespaceGrainResourcesInstallsSetAndWaitsForAgent(t *testing.T) {
	const namespace = "user-own-ns"
	cluster := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
		Spec: clusterv1.ClusterSpec{
			AccessScope:      clusterv1.NamespaceScope,
			ManagedNamespace: namespace,
			KubeConfig:       []byte("local-credential"),
		},
	}
	cli := fake.NewClientBuilder().
		WithScheme(nsGrainScheme()).
		WithStatusSubresource(&appsv1.Deployment{}).
		Build()

	if err := ensureNamespaceGrainResources(context.Background(), cli, cluster); err == nil {
		t.Fatal("a freshly created agent Deployment cannot be ready; ensureNamespaceGrainResources must report it pending")
	}

	for _, check := range []struct {
		kind string
		name string
		obj  client.Object
	}{
		{"Role", namespacegrain.RoleName, &rbacv1.Role{}},
		{"RoleBinding", namespacegrain.RoleBindingName, &rbacv1.RoleBinding{}},
		{"ServiceAccount", namespacegrain.ServiceAccountName, &corev1.ServiceAccount{}},
		{"Secret", namespacegrain.KubeConfigSecretName, &corev1.Secret{}},
		{"Deployment", namespacegrain.AgentName, &appsv1.Deployment{}},
	} {
		if err := cli.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: check.name}, check.obj); err != nil {
			t.Errorf("%s %s/%s was not installed: %v", check.kind, namespace, check.name, err)
		}
	}
	services := &corev1.ServiceList{}
	if err := cli.List(context.Background(), services, &client.ListOptions{Namespace: namespace}); err != nil {
		t.Fatalf("list services: %v", err)
	}
	if len(services.Items) != 0 {
		t.Errorf("ns-grain install set created %d Services; ns-mode warden listens on nothing", len(services.Items))
	}

	// Simulate kubelet reporting the Deployment available; the next call sees
	// the AlreadyExists objects, tolerates them, and now reports ready.
	deployment := &appsv1.Deployment{}
	if err := cli.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: namespacegrain.AgentName}, deployment); err != nil {
		t.Fatalf("read agent deployment: %v", err)
	}
	deployment.Status.ObservedGeneration = deployment.Generation
	deployment.Status.UpdatedReplicas = 1
	deployment.Status.AvailableReplicas = 1
	if err := cli.Status().Update(context.Background(), deployment); err != nil {
		t.Fatalf("mark deployment ready: %v", err)
	}
	if err := ensureNamespaceGrainResources(context.Background(), cli, cluster); err != nil {
		t.Errorf("ensureNamespaceGrainResources() once the agent is available = %v, want nil", err)
	}
}

// TestDeleteNamespaceGrainResourcesRemovesHeartbeatConfigMap pins the cleanup
// of the agent-written heartbeat. A re-onboarded member must not read the old
// membership's last payload as its first heartbeat.
func TestDeleteNamespaceGrainResourcesRemovesHeartbeatConfigMap(t *testing.T) {
	const namespace = "gym"
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: namespacegrain.HeartbeatConfigMapName, Namespace: namespace},
		Data:       map[string]string{namespacegrain.HeartbeatDataKey: `{"cluster":"sit-98"}`},
	}
	clientset := k8sfake.NewSimpleClientset(cm)

	if err := deleteNamespaceGrainResources(context.Background(), clientset, namespace); err != nil {
		t.Fatalf("deleteNamespaceGrainResources: %v", err)
	}
	if _, err := clientset.CoreV1().ConfigMaps(namespace).Get(context.Background(), namespacegrain.HeartbeatConfigMapName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("heartbeat ConfigMap should be removed with the rest of the install set; get err = %v", err)
	}
}
