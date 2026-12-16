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
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
)

// nsLivedataDirectOnly serves List from Direct and fails any Cache list. It
// models a namespace-only member credential: a cluster-wide cached list is
// Forbidden, while listing pods in the managed namespace is allowed.
type nsLivedataDirectOnly struct {
	mgrclient.Client
	direct ctrlclient.Client
}

func (c nsLivedataDirectOnly) Cache() cache.Cache {
	return nsLivedataFailingCache{}
}

func (c nsLivedataDirectOnly) Direct() ctrlclient.Client {
	return c.direct
}

type nsLivedataFailingCache struct {
	cache.Cache
}

func (nsLivedataFailingCache) List(_ context.Context, _ ctrlclient.ObjectList, _ ...ctrlclient.ListOption) error {
	return fmt.Errorf("cluster-wide cache list must not be used for namespace-grain livedata")
}

func nsPod(namespace, name, cpu string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "c",
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse(cpu),
						corev1.ResourceMemory: resource.MustParse("128Mi"),
					},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

// TestNsGrainLivedataListsOnlyTheManagedNamespace proves livedata for a
// namespace-grain member reads pods directly from the managed namespace and
// never starts a cluster-wide cached pod list, which the granular credential is
// forbidden from making.
func TestNsGrainLivedataListsOnlyTheManagedNamespace(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add core scheme: %v", err)
	}
	direct := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(nsPod("gym", "in-grain", "250m"), nsPod("other", "outside", "2")).
		Build()
	cli := nsLivedataDirectOnly{direct: direct}

	info, err := nsGrainLivedata(context.Background(), cli, "gym")
	if err != nil {
		t.Fatalf("nsGrainLivedata() error = %v", err)
	}
	if info.NamespaceCount != 0 {
		t.Errorf("NamespaceCount = %d, want 0 (cluster-wide total is not observable with a namespace credential)", info.NamespaceCount)
	}
	if info.ManagedNamespaceCount != 1 {
		t.Errorf("ManagedNamespaceCount = %d, want 1 (the managed namespace)", info.ManagedNamespaceCount)
	}
	if info.NodeCount != 0 || info.NodeReadyCount != 0 {
		t.Errorf("node counts = %d ready / %d total, want 0/0 for namespace grain", info.NodeReadyCount, info.NodeCount)
	}
	if info.UsedCPURequest != 250 {
		t.Errorf("UsedCPURequest = %d, want 250m from the managed namespace only", info.UsedCPURequest)
	}
	if info.UsedMemRequest != 128 {
		t.Errorf("UsedMemRequest = %d, want 128Mi from the managed namespace only", info.UsedMemRequest)
	}
}
