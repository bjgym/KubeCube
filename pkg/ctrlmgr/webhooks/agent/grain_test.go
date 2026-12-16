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

package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainAdmissionCluster = "sit-98"
	grainAdmissionUID     = "cluster-uid-sit-98"
	grainAdmissionNS      = "gym"
	grainAdmissionGroup   = "grain-shop-web"
	grainAdmissionGroupID = "group-uid-grain"
)

func grainAdmissionStorage() string {
	return agentgrain.StorageNamespaceFor(grainAdmissionUID, grainAdmissionNS)
}

func grainAdmissionAnnotations() map[string]string {
	return map[string]string{
		constants.AgentClusterAnnotation:         grainAdmissionCluster,
		constants.AgentMemberNamespaceAnnotation: grainAdmissionNS,
	}
}

// A namespace-grain group is stored in the derived pivot storage namespace,
// which is infrastructure rather than a tenant/project tree node: the group
// admission reads that namespace and lets the group through.
func TestValidateResourceGroupAdmitsGrainStorageNamespace(t *testing.T) {
	storage := grainAdmissionStorage()
	storageNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   storage,
		Labels: map[string]string{constants.AgentStorageLabel: "true"},
	}}
	validator := namespacedValidator(t, storageNS)

	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:        grainAdmissionGroup,
			Namespace:   storage,
			Annotations: grainAdmissionAnnotations(),
		},
		Spec: appv1.ResourceGroupSpec{
			Cluster: grainAdmissionCluster,
			Agent:   appv1.AgentPolicy{DefaultMode: appv1.SessionModeReadOnly},
		},
	}
	answer := validator.Handle(context.Background(), admissionRequest(group, storage))
	if !answer.Allowed {
		t.Fatalf("a grain group in its storage namespace = %+v, want it allowed", answer.Result)
	}
}

// A namespace-grain session's group lookup runs in the same synthesized storage
// namespace the session is stored in: the TTL check finds the group there and
// enforces its cap, and a session without sandbox TTL validates normally.
func TestValidateAgentSessionGrainGroupLookupUsesStorageNamespace(t *testing.T) {
	storage := grainAdmissionStorage()
	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:        grainAdmissionGroup,
			Namespace:   storage,
			UID:         types.UID(grainAdmissionGroupID),
			Annotations: grainAdmissionAnnotations(),
		},
		Spec: appv1.ResourceGroupSpec{
			Cluster: grainAdmissionCluster,
			Agent: appv1.AgentPolicy{
				MaxSessionTTL: &metav1.Duration{Duration: time.Hour},
			},
		},
	}
	validator := New(KindAgentSession, fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithObjects(group).
		Build(), nil)

	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "sess-grain",
			Namespace:   storage,
			Annotations: grainAdmissionAnnotations(),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "root"},
			GroupRef: appv1.GroupRef{
				Name:      grainAdmissionGroup,
				UID:       grainAdmissionGroupID,
				Cluster:   grainAdmissionCluster,
				Namespace: storage,
			},
			Mode:  appv1.SessionModeReadOnly,
			Tools: agentgrain.GrainSessionTools(),
			Sandbox: appv1.SandboxSpec{
				TTL: &metav1.Duration{Duration: 2 * time.Hour},
			},
		},
	}

	if err := ValidateAgentSession(context.Background(), validator.Client, session); err == nil ||
		!strings.Contains(err.Error(), "longer than the group allows") {
		t.Fatalf("a grain session exceeding the storage-namespace group's TTL cap = %v, want the cap enforced", err)
	}

	session.Spec.Sandbox.TTL = nil
	if err := ValidateAgentSession(context.Background(), validator.Client, session); err != nil {
		t.Fatalf("a valid grain readonly session was refused: %v", err)
	}
}
