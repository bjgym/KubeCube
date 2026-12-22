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

package agentgrain

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	testCluster = "sit-98"
	testUID     = "cluster-uid-sit-98"
	testManaged = "gym"
	testOther   = "other"
)

func setupGrainManager(t *testing.T, clusters map[string]struct {
	uid     string
	managed string
	grain   bool
}) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("core scheme: %v", err)
	}
	if err := clusterv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cluster scheme: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: scheme})
	clients.InitCubeClientSetWithOpts(nil)
	for name, spec := range clusters {
		raw := &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(spec.uid)},
			Spec:       clusterv1.ClusterSpec{IsMemberCluster: true},
		}
		if spec.grain {
			raw.Spec.AccessScope = clusterv1.NamespaceScope
			raw.Spec.ManagedNamespace = spec.managed
		}
		internal := &multicluster.InternalCluster{
			Name:       name,
			Client:     mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme}),
			RawCluster: raw,
		}
		if err := multicluster.Interface().Add(name, internal); err != nil {
			t.Fatalf("adding cluster %q: %v", name, err)
		}
	}
}

func TestStorageNamespaceForIsStableAndCollisionFree(t *testing.T) {
	first := StorageNamespaceFor("uid-a", "gym")
	second := StorageNamespaceFor("uid-b", "gym")
	other := StorageNamespaceFor("uid-a", "other")

	if first != StorageNamespaceFor("uid-a", "gym") {
		t.Error("the same (cluster UID, member namespace) pair must always map to the same storage namespace")
	}
	if first == second {
		t.Error("two clusters managing a namespace with the same name must not share storage")
	}
	if first == other {
		t.Error("two member namespaces in one cluster must not share storage")
	}
	if !strings.HasPrefix(first, StorageNamespacePrefix) {
		t.Errorf("storage namespace %q lacks prefix %q", first, StorageNamespacePrefix)
	}
	if len(first) > 63 {
		t.Errorf("storage namespace %q is longer than a DNS label", first)
	}
}

func TestResolveUsesStorageOnlyForNamespaceGrain(t *testing.T) {
	setupGrainManager(t, map[string]struct {
		uid     string
		managed string
		grain   bool
	}{
		testCluster: {uid: testUID, managed: testManaged, grain: true},
		"member-a":  {uid: "member-uid", grain: false},
		"no-uid":    {uid: "", managed: "gym", grain: true},
	})

	normal, err := Resolve("member-a", "demo-space")
	if err != nil {
		t.Fatalf("resolve normal: %v", err)
	}
	if normal.Grain || normal.StorageNamespace != "demo-space" {
		t.Errorf("normal address = %+v, want storage == member namespace and Grain false", normal)
	}

	grain, err := Resolve(testCluster, testManaged)
	if err != nil {
		t.Fatalf("resolve grain: %v", err)
	}
	if !grain.Grain || grain.StorageNamespace != StorageNamespaceFor(testUID, testManaged) || grain.ClusterUID != testUID {
		t.Errorf("grain address = %+v", grain)
	}

	if _, err := Resolve(testCluster, testOther); err == nil {
		t.Error("a grain cluster resolved to a namespace it does not manage")
	}
	if _, err := Resolve("no-uid", testManaged); err == nil {
		t.Error("a grain without a cluster UID resolved a storage namespace")
	}
	if _, err := Resolve(testCluster, ""); err == nil {
		t.Error("an empty member namespace resolved an address")
	}
}

func TestTargetNamespaceOfOnlyTrustsGrainAnnotations(t *testing.T) {
	setupGrainManager(t, map[string]struct {
		uid     string
		managed string
		grain   bool
	}{
		testCluster: {uid: testUID, managed: testManaged, grain: true},
		"member-a":  {uid: "member-uid", grain: false},
	})

	grain := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "shop",
			Namespace: StorageNamespaceFor(testUID, testManaged),
			Annotations: map[string]string{
				constants.AgentMemberNamespaceAnnotation: testManaged,
			},
		},
		Spec: appv1.ResourceGroupSpec{Cluster: testCluster},
	}
	if got, err := TargetNamespaceOfGroup(grain); err != nil || got != testManaged {
		t.Errorf("TargetNamespaceOfGroup(grain) = %q, %v; want %q", got, err, testManaged)
	}

	grain.Annotations[constants.AgentMemberNamespaceAnnotation] = "elsewhere"
	if _, err := TargetNamespaceOfGroup(grain); err == nil {
		t.Error("a grain annotation naming an unmanaged namespace was accepted")
	}

	missing := grain.DeepCopy()
	missing.Annotations = nil
	if _, err := TargetNamespaceOfGroup(missing); err == nil {
		t.Error("a grain object without its member namespace annotation was accepted")
	}

	// A normal-cluster object must ignore an injected annotation: its namespace is
	// always its member namespace.
	normal := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "shop",
			Namespace:   "demo-space",
			Annotations: map[string]string{constants.AgentMemberNamespaceAnnotation: "elsewhere"},
		},
		Spec: appv1.ResourceGroupSpec{Cluster: "member-a"},
	}
	if got, err := TargetNamespaceOfGroup(normal); err != nil || got != "demo-space" {
		t.Errorf("TargetNamespaceOfGroup(normal) = %q, %v; want demo-space", got, err)
	}
}

func TestEnsureStorageNamespaceIsIdempotentAndRefusesForeignNamespaces(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("core scheme: %v", err)
	}
	if err := clusterv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cluster scheme: %v", err)
	}
	pivot := fake.NewClientBuilder().WithScheme(scheme).Build()
	addr := Address{
		Cluster:          testCluster,
		ClusterUID:       testUID,
		MemberNamespace:  testManaged,
		StorageNamespace: StorageNamespaceFor(testUID, testManaged),
		Grain:            true,
	}

	if err := EnsureStorageNamespace(context.Background(), pivot, addr); err != nil {
		t.Fatalf("first ensure: %v", err)
	}
	ns := &corev1.Namespace{}
	if err := pivot.Get(context.Background(), client.ObjectKey{Name: addr.StorageNamespace}, ns); err != nil {
		t.Fatalf("read storage namespace: %v", err)
	}
	if !IsStorageNamespace(ns) {
		t.Error("the storage namespace is not labelled as agent storage")
	}
	if ns.Annotations[constants.AgentClusterAnnotation] != testCluster ||
		ns.Annotations[constants.AgentMemberNamespaceAnnotation] != testManaged {
		t.Errorf("storage namespace address annotations = %v", ns.Annotations)
	}
	if len(ns.OwnerReferences) != 1 || ns.OwnerReferences[0].Kind != "Cluster" ||
		ns.OwnerReferences[0].UID != types.UID(testUID) {
		t.Errorf("storage namespace owner references = %+v, want the cluster as owner", ns.OwnerReferences)
	}
	if err := EnsureStorageNamespace(context.Background(), pivot, addr); err != nil {
		t.Errorf("second ensure must be idempotent: %v", err)
	}

	// A user who happened to create a namespace with the derived name must not
	// have it adopted and reclassified as agent storage.
	foreign := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: addr.StorageNamespace},
	}).Build()
	if err := EnsureStorageNamespace(context.Background(), foreign, addr); err == nil {
		t.Error("an existing user namespace was adopted as agent storage")
	}

	// A storage namespace belonging to another workspace is refused as well.
	otherNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: addr.StorageNamespace,
		Labels: map[string]string{
			constants.AgentStorageLabel: "true",
		},
		Annotations: map[string]string{
			constants.AgentClusterAnnotation:         testCluster,
			constants.AgentMemberNamespaceAnnotation: "other",
		},
	}}
	mismatch := fake.NewClientBuilder().WithScheme(scheme).WithObjects(otherNS).Build()
	if err := EnsureStorageNamespace(context.Background(), mismatch, addr); err == nil {
		t.Error("a storage namespace annotated for another member namespace was reused")
	}
}

func TestGrainSessionToolsExcludeWritesAndRequests(t *testing.T) {
	allowed := map[appv1.ToolName]bool{}
	for _, tool := range GrainSessionTools() {
		allowed[tool] = true
	}
	for _, required := range []appv1.ToolName{
		appv1.ToolListGroupResources,
		appv1.ToolListPermissions,
		appv1.ToolDescribeGroup,
		appv1.ToolGetResource,
		appv1.ToolGetEvents,
		appv1.ToolGetLogs,
		appv1.ToolRenderMember,
		appv1.ToolListChartVersions,
	} {
		if !allowed[required] {
			t.Errorf("grain tool set is missing %q", required)
		}
	}
	for _, refused := range []appv1.ToolName{
		appv1.ToolSandboxApply,
		appv1.ToolSandboxRollback,
		appv1.ToolRunSmokeTest,
		appv1.ToolDestroySandbox,
		appv1.ToolProposeChange,
		appv1.ToolRequestScaleWorkload,
		appv1.ToolRequestSetContainerImage,
		appv1.ToolRequestRestartWorkload,
		appv1.ToolRequestDeleteWorkload,
		appv1.ToolValidateChange,
		appv1.ToolRequestPermission,
		appv1.ToolGetRequest,
		appv1.ToolListRequests,
		appv1.ToolAwaitRequest,
		appv1.ToolCancelRequest,
	} {
		if allowed[refused] {
			t.Errorf("grain tool set must not contain %q", refused)
		}
		if GrainSessionToolAllowed(refused) {
			t.Errorf("GrainSessionToolAllowed(%q) = true", refused)
		}
	}

	// The returned slice must not alias the package's own backing array.
	first := GrainSessionTools()
	first[0] = appv1.ToolSandboxApply
	if GrainSessionTools()[0] == appv1.ToolSandboxApply {
		t.Error("GrainSessionTools returned an aliased slice")
	}

	disallowed := GrainDisallowedTools([]appv1.ToolName{appv1.ToolGetResource, appv1.ToolSandboxApply, appv1.ToolProposeChange})
	if len(disallowed) != 2 || disallowed[0] != appv1.ToolSandboxApply || disallowed[1] != appv1.ToolProposeChange {
		t.Errorf("GrainDisallowedTools = %v, want the two write/submit tools", disallowed)
	}

	// A grain has no sandbox, so every modification request tool is refused.
	requests := GrainDisallowedTools([]appv1.ToolName{
		appv1.ToolRequestScaleWorkload,
		appv1.ToolRequestSetContainerImage,
		appv1.ToolRequestRestartWorkload,
		appv1.ToolRequestDeleteWorkload,
	})
	if len(requests) != 4 {
		t.Errorf("GrainDisallowedTools(modification requests) = %v, want all four refused", requests)
	}
}

func TestIsStorageNamespaceUsesLabelNotName(t *testing.T) {
	if IsStorageNamespace(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: StorageNamespacePrefix + "guess"}}) {
		t.Error("a namespace with only the reserved-looking name was treated as storage")
	}
	if !IsStorageNamespace(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "anything",
		Labels: map[string]string{constants.AgentStorageLabel: "true"},
	}}) {
		t.Error("a labelled storage namespace was not recognised")
	}
}
