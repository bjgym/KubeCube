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

package agentpermission

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainCluster     = "sit-98"
	grainClusterUID  = "cluster-uid-sit-98"
	grainMemberNS    = "gym"
	grainGroupName   = "grain-shop-web"
	grainGroupID     = "group-uid-grain"
	grainSessionName = "sess-grain"
)

func grainBaselineStorage() string {
	return agentgrain.StorageNamespaceFor(grainClusterUID, grainMemberNS)
}

func grainResourceGroup(storage string) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      grainGroupName,
			Namespace: storage,
			UID:       types.UID(grainGroupID),
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         grainCluster,
				constants.AgentMemberNamespaceAnnotation: grainMemberNS,
			},
		},
		Spec: appv1.ResourceGroupSpec{Cluster: grainCluster},
		Status: appv1.ResourceGroupStatus{
			GroupUID: grainGroupID,
			Members:  appv1.MemberSummary{Declared: 1},
		},
	}
}

func grainAgentSession(storage, phase string) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      grainSessionName,
			Namespace: storage,
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         grainCluster,
				constants.AgentMemberNamespaceAnnotation: grainMemberNS,
			},
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "root"},
			GroupRef: appv1.GroupRef{
				Name:      grainGroupName,
				UID:       grainGroupID,
				Cluster:   grainCluster,
				Namespace: storage,
			},
			Mode: appv1.SessionModeReadOnly,
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhase(phase)},
	}
}

func reconcileGrainBaseline(t *testing.T, r *Reconciler, storage string) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: storage, Name: BaselineName(grainGroupName)},
	}); err != nil {
		t.Fatalf("reconciling the grain baseline: %v", err)
	}
}

// A namespace-grain group's baseline is derived in the same synthesized storage
// namespace as its group and sessions, naming that stored address, and it moves
// to Revoked when the last session ends.
func TestGrainBaselineLivesInStorageNamespace(t *testing.T) {
	storage := grainBaselineStorage()
	r, fakeClient := newReconciler(t,
		grainResourceGroup(storage),
		grainAgentSession(storage, string(appv1.SessionPhasePending)))

	reconcileGrainBaseline(t, r, storage)

	baseline := &appv1.AgentPermission{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{
		Namespace: storage, Name: BaselineName(grainGroupName),
	}, baseline); err != nil {
		t.Fatalf("reading the grain baseline from the storage namespace: %v", err)
	}
	if baseline.Namespace != storage {
		t.Errorf("baseline namespace = %q, want the storage namespace %q", baseline.Namespace, storage)
	}
	ref := baseline.Spec.GroupRef
	if ref == nil || ref.Name != grainGroupName || ref.UID != grainGroupID ||
		ref.Cluster != grainCluster || ref.Namespace != storage {
		t.Errorf("baseline groupRef = %+v, want the stored grain group address", ref)
	}
	if baseline.Status.Phase != appv1.PermissionPhaseActive {
		t.Errorf("baseline phase = %q, want %q while a session needs it", baseline.Status.Phase, appv1.PermissionPhaseActive)
	}
	if baseline.Status.Resolved.Objects != 1 || baseline.Status.Resolved.Namespaces != 1 {
		t.Errorf("resolved = %+v, want the group's member count and one namespace", baseline.Status.Resolved)
	}

	// Nothing was created in the member namespace: the baseline is pivot state.
	if err := fakeClient.Get(context.Background(), types.NamespacedName{
		Namespace: grainMemberNS, Name: BaselineName(grainGroupName),
	}, &appv1.AgentPermission{}); err == nil {
		t.Error("a baseline was written into a pivot namespace named after the member namespace")
	}

	// Ending the session revokes the baseline through the same stored address.
	session := &appv1.AgentSession{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{
		Namespace: storage, Name: grainSessionName,
	}, session); err != nil {
		t.Fatalf("reading the grain session: %v", err)
	}
	session.Status.Phase = appv1.SessionPhaseRevoked
	if err := fakeClient.Status().Update(context.Background(), session); err != nil {
		t.Fatalf("revoking the grain session: %v", err)
	}

	reconcileGrainBaseline(t, r, storage)

	if err := fakeClient.Get(context.Background(), client.ObjectKeyFromObject(baseline), baseline); err != nil {
		t.Fatalf("reading the baseline after revocation: %v", err)
	}
	if baseline.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("baseline phase = %q, want %q when no session needs it", baseline.Status.Phase, appv1.PermissionPhaseRevoked)
	}
}
