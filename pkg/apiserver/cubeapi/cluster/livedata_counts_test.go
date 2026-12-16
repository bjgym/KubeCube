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

package cluster

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func livedataTestNode(name string, status corev1.ConditionStatus) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}},
			Capacity: corev1.ResourceList{
				corev1.ResourceCPU:              resource.MustParse("4"),
				corev1.ResourceMemory:           resource.MustParse("8Gi"),
				corev1.ResourceStorage:          resource.MustParse("100Gi"),
				corev1.ResourceEphemeralStorage: resource.MustParse("10Gi"),
			},
		},
	}
}

// TestClusterLivedataCountsReadyNodesAndManagedSpaces pins the two derived
// numbers the cluster list/detail show for a whole-cluster member: Ready nodes
// over total nodes, and spaces over total namespaces. A space is a namespace at
// ownership level "space"; a project's own namespace and a tenant's own
// namespace are not spaces, and nodes without Ready=True are not normal.
func TestClusterLivedataCountsReadyNodesAndManagedSpaces(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add core scheme: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: scheme})

	objects := []client.Object{
		livedataTestNode("ready-1", corev1.ConditionTrue),
		livedataTestNode("ready-2", corev1.ConditionTrue),
		livedataTestNode("not-ready", corev1.ConditionFalse),
		livedataTestNode("unknown", corev1.ConditionUnknown),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "space-1", Labels: ownership.SpaceLabels("t1", "p1")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "space-2", Labels: ownership.SpaceLabels("t1", "p1")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "project-1", Labels: ownership.ProjectLabels("t1", "p1")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tenant-1", Labels: ownership.TenantLabels("t1")}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "plain"}},
		// Internal agent storage is not part of the cluster's space inventory.
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kubecube-agent-storage", Labels: map[string]string{constants.AgentStorageLabel: "true"}}},
	}
	cli := mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme, Objs: objects})

	info, err := makeLivedataInfo(context.Background(), cli, "member-1", clusterInfoOpts{nodeLabelSelector: labels.Everything()})
	if err != nil {
		t.Fatalf("makeLivedataInfo: %v", err)
	}
	if info.NodeCount != 4 || info.NodeReadyCount != 2 {
		t.Errorf("nodes = %d ready / %d total, want 2/4", info.NodeReadyCount, info.NodeCount)
	}
	if info.NamespaceCount != 5 || info.ManagedNamespaceCount != 2 {
		t.Errorf("namespaces = %d managed / %d total, want 2/5", info.ManagedNamespaceCount, info.NamespaceCount)
	}
}
