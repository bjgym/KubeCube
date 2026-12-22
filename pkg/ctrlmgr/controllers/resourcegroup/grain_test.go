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

package resourcegroup

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	rg "github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainClusterName = "sit-98"
	grainClusterUID  = "cluster-uid-sit-98"
	grainNamespace   = "gym"
	grainGroupName   = "shop-web"
	grainGroupID     = "group-uid-grain"
)

func grainStorage() string {
	return agentgrain.StorageNamespaceFor(grainClusterUID, grainNamespace)
}

// setupGrainCluster registers a namespace-grain member with the fake
// multi-cluster manager so the controller resolves its address the way
// production does.
func setupGrainCluster(t *testing.T) {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cannot build the scheme: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: scheme})
	clients.InitCubeClientSetWithOpts(nil)

	member := &multicluster.InternalCluster{
		Name:   grainClusterName,
		Client: mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme}),
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: grainClusterName, UID: types.UID(grainClusterUID)},
			Spec: clusterv1.ClusterSpec{
				IsMemberCluster:  true,
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: grainNamespace,
			},
		},
	}
	if err := multicluster.Interface().Add(grainClusterName, member); err != nil {
		t.Fatalf("adding the grain cluster: %v", err)
	}
}

func grainGroup(storage string, annotations map[string]string) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:        grainGroupName,
			Namespace:   storage,
			UID:         types.UID(grainGroupID),
			Annotations: annotations,
		},
		Spec: appv1.ResourceGroupSpec{Cluster: grainClusterName},
	}
}

func grainAddressAnnotations() map[string]string {
	return map[string]string{
		constants.AgentClusterAnnotation:         grainClusterName,
		constants.AgentMemberNamespaceAnnotation: grainNamespace,
	}
}

func grainMemberObject(apiVersion, kind, namespace, name string, labels map[string]string) *unstructured.Unstructured {
	object := &unstructured.Unstructured{}
	object.SetAPIVersion(apiVersion)
	object.SetKind(kind)
	object.SetNamespace(namespace)
	object.SetName(name)
	object.SetUID(types.UID("uid-" + name))
	object.SetLabels(labels)
	return object
}

func newGrainReconciler(t *testing.T, objects ...client.Object) (*Reconciler, client.Client) {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cannot build the scheme: %v", err)
	}
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(&appv1.ResourceGroup{}).
		Build()
	return &Reconciler{Client: fakeClient}, fakeClient
}

func reconcileGrainGroup(t *testing.T, r *Reconciler, storage string) (ctrl.Result, error) {
	t.Helper()
	return r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: storage, Name: grainGroupName},
	})
}

// grainNamespaceViewer records which namespace the controller asked about, so
// the test can prove the member namespace was used instead of the storage key.
type grainNamespaceViewer struct {
	namespaceLabels map[string]string
	err             error

	cluster   string
	namespace string
}

func (v *grainNamespaceViewer) NamespaceLabels(_ context.Context, cluster, namespace string) (map[string]string, error) {
	v.cluster = cluster
	v.namespace = namespace
	return v.namespaceLabels, v.err
}

func (v *grainNamespaceViewer) ProjectLabels(context.Context, string) (map[string]string, error) {
	return nil, nil
}

func (v *grainNamespaceViewer) ClusterLabels(context.Context, string) (map[string]string, error) {
	return nil, nil
}

// A namespace-grain group's objects are stored in the derived pivot namespace,
// but its members and their environment live in the logical member namespace.
func TestReconcileGrainGroupReadsMemberNamespace(t *testing.T) {
	setupGrainCluster(t)
	storage := grainStorage()
	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{
		grainMemberObject("app.kubecube.io/v1", "AgentEnvironment", grainNamespace, "env-1", map[string]string{rg.Label: grainGroupID}),
	}}
	viewer := &grainNamespaceViewer{namespaceLabels: map[string]string{constants.EnvironmentLabel: "staging"}}
	r, fakeClient := newGrainReconciler(t, grainGroup(storage, grainAddressAnnotations()))
	r.Members = lister
	r.Namespaces = viewer

	if _, err := reconcileGrainGroup(t, r, storage); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	if lister.cluster != grainClusterName || lister.namespace != grainNamespace {
		t.Errorf("the members were read from %s/%s, want %s/%s",
			lister.cluster, lister.namespace, grainClusterName, grainNamespace)
	}
	if viewer.cluster != grainClusterName || viewer.namespace != grainNamespace {
		t.Errorf("the environment was read from %s/%s, want %s/%s",
			viewer.cluster, viewer.namespace, grainClusterName, grainNamespace)
	}

	stored := &appv1.ResourceGroup{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: storage, Name: grainGroupName}, stored); err != nil {
		t.Fatalf("reading the group from its storage namespace: %v", err)
	}
	if stored.Status.Members.Declared != 1 {
		t.Errorf("declared members = %d, want the member in %q", stored.Status.Members.Declared, grainNamespace)
	}
	if stored.Status.Environment != appv1.EnvironmentStaging {
		t.Errorf("environment = %q, want %q from the member namespace", stored.Status.Environment, appv1.EnvironmentStaging)
	}
}

// A grain group whose member namespace cannot be resolved fails the pass rather
// than listing the synthetic storage namespace or recording an empty scope.
func TestReconcileGrainGroupWithoutValidTargetFailsSafely(t *testing.T) {
	setupGrainCluster(t)
	storage := grainStorage()

	cases := map[string]map[string]string{
		"missing address annotation": nil,
		"foreign member namespace": {
			constants.AgentClusterAnnotation:         grainClusterName,
			constants.AgentMemberNamespaceAnnotation: "other",
		},
	}

	for name, annotations := range cases {
		t.Run(name, func(t *testing.T) {
			lister := &fakeMemberLister{objects: []*unstructured.Unstructured{
				grainMemberObject("app.kubecube.io/v1", "AgentEnvironment", grainNamespace, "env-1", map[string]string{rg.Label: grainGroupID}),
			}}
			viewer := &grainNamespaceViewer{namespaceLabels: map[string]string{constants.EnvironmentLabel: "staging"}}
			r, fakeClient := newGrainReconciler(t, grainGroup(storage, annotations))
			r.Members = lister
			r.Namespaces = viewer

			if _, err := reconcileGrainGroup(t, r, storage); err == nil {
				t.Fatal("a grain group without a valid member namespace was reconciled")
			}
			if lister.cluster != "" || lister.namespace != "" {
				t.Errorf("the controller read members from %s/%s, want no member read", lister.cluster, lister.namespace)
			}
			if viewer.namespace != "" {
				t.Errorf("the controller read environment labels from %q, want no read", viewer.namespace)
			}

			stored := &appv1.ResourceGroup{}
			if err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: storage, Name: grainGroupName}, stored); err != nil {
				t.Fatalf("reading the group back: %v", err)
			}
			if stored.Status.Members != (appv1.MemberSummary{}) || stored.Status.Environment != "" {
				t.Errorf("status = %+v, want nothing recorded from an unaddressable group", stored.Status)
			}
		})
	}
}

// A cluster-grain group keeps its existing behavior even with a grain member in
// the manager: its own namespace is the member namespace.
func TestReconcileNormalGroupKeepsMemberNamespace(t *testing.T) {
	setupGrainCluster(t)

	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{anchor("env-1", "env-uid", "node-mysql")}}
	viewer := &grainNamespaceViewer{namespaceLabels: map[string]string{constants.EnvironmentLabel: "staging"}}
	r, fakeClient, _ := newReconciler(t, lister)
	r.Namespaces = viewer

	mustReconcile(t, r)

	if lister.cluster != testCluster || lister.namespace != testNamespace {
		t.Errorf("the normal group's members were read from %s/%s, want %s/%s",
			lister.cluster, lister.namespace, testCluster, testNamespace)
	}
	if viewer.cluster != testCluster || viewer.namespace != testNamespace {
		t.Errorf("the normal group's environment was read from %s/%s, want %s/%s",
			viewer.cluster, viewer.namespace, testCluster, testNamespace)
	}
	group := readGroup(t, fakeClient)
	if group.Status.Members.Declared != 1 {
		t.Errorf("declared members = %d, want 1", group.Status.Members.Declared)
	}
}
