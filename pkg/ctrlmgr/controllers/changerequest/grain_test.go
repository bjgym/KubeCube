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

package changerequest

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainCRCluster     = "sit-98"
	grainCRClusterUID  = "cluster-uid-sit-98"
	grainCRMemberNS    = "gym"
	grainCRGroup       = "grain-shop-web"
	grainCRGroupUID    = "group-uid-grain"
	grainCRChangeName  = "cr-grain"
	grainCRSessionName = "sess-grain"
)

func grainCRStorage() string {
	return agentgrain.StorageNamespaceFor(grainCRClusterUID, grainCRMemberNS)
}

func grainCRGroupObject(storage string, environment appv1.Environment) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      grainCRGroup,
			Namespace: storage,
			UID:       types.UID(grainCRGroupUID),
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         grainCRCluster,
				constants.AgentMemberNamespaceAnnotation: grainCRMemberNS,
			},
		},
		Spec: appv1.ResourceGroupSpec{Cluster: grainCRCluster},
		Status: appv1.ResourceGroupStatus{
			GroupUID:    grainCRGroupUID,
			Environment: environment,
			Phase:       appv1.GroupPhaseReady,
		},
	}
}

func grainCRChangeObject(storage, groupRefNamespace string) *appv1.ChangeRequest {
	return &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      grainCRChangeName,
			Namespace: storage,
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         grainCRCluster,
				constants.AgentMemberNamespaceAnnotation: grainCRMemberNS,
			},
		},
		Spec: appv1.ChangeRequestSpec{
			GroupRef: appv1.GroupRef{
				Name:      grainCRGroup,
				UID:       grainCRGroupUID,
				Cluster:   grainCRCluster,
				Namespace: groupRefNamespace,
			},
			SessionRef: appv1.ObjectRef{Namespace: storage, Name: grainCRSessionName, UID: "session-uid-grain"},
			Summary:    "upgrade the grain deployment",
			ChangeSet: appv1.ChangeSet{
				Namespace:    "kubecube-agent-sess-grain",
				ConfigMapRef: "change-0001",
				Digest:       testDigest,
				SandboxUID:   testSandbox,
			},
			Evidence: appv1.Evidence{
				Digest:     testDigest,
				SandboxUID: testSandbox,
				DryRun:     appv1.EvidencePassed,
				Policy:     appv1.EvidencePassed,
				SmokeTest:  appv1.EvidencePassed,
				Quota: appv1.EvidenceQuota{Remaining: corev1.ResourceList{
					corev1.ResourceCPU: resource.MustParse("1"),
				}},
			},
		},
		Status: appv1.ChangeRequestStatus{
			Phase:     appv1.ChangeRequestPhasePending,
			Requester: "root",
		},
	}
}

// A change request stored beside a namespace-grain group resolves the group
// from the same synthesized pivot namespace, whether groupRef.namespace names it
// explicitly or falls back to the change request's own namespace.
func TestGrainChangeRequestResolvesGroupInStorageNamespace(t *testing.T) {
	storage := grainCRStorage()

	for name, groupRefNamespace := range map[string]string{
		"explicit storage namespace":               storage,
		"empty falls back to the change namespace": "",
	} {
		t.Run(name, func(t *testing.T) {
			r, fakeClient := newReconciler(t,
				grainCRGroupObject(storage, appv1.EnvironmentDev),
				grainCRChangeObject(storage, groupRefNamespace))

			if _, err := r.Reconcile(context.Background(), ctrl.Request{
				NamespacedName: types.NamespacedName{Namespace: storage, Name: grainCRChangeName},
			}); err != nil {
				t.Fatalf("reconciling the grain change request: %v", err)
			}

			stored := &appv1.ChangeRequest{}
			if err := fakeClient.Get(context.Background(), types.NamespacedName{
				Namespace: storage, Name: grainCRChangeName,
			}, stored); err != nil {
				t.Fatalf("reading the grain change request back: %v", err)
			}
			if stored.Status.Phase != appv1.ChangeRequestPhaseAccepted {
				t.Fatalf("phase = %q, want Accepted: the dev group was read from the storage namespace through %q",
					stored.Status.Phase, groupRefNamespace)
			}
			if condition := conditionOf(stored, GroupUnavailableCondition); condition != nil &&
				condition.Status == metav1.ConditionTrue {
				t.Errorf("group unavailable condition = %+v, want the group found in storage", condition)
			}
			if condition := conditionOf(stored, EvidenceBoundCondition); condition == nil ||
				condition.Status != metav1.ConditionTrue {
				t.Errorf("evidence bound condition = %+v, want it true", condition)
			}
		})
	}
}
