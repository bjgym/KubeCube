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

package permissionrequest

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainPRCluster     = "sit-98"
	grainPRClusterUID  = "cluster-uid-sit-98"
	grainPRMemberNS    = "gym"
	grainPRGroup       = "grain-shop-web"
	grainPRGroupUID    = "group-uid-grain"
	grainPRSession     = "sess-grain"
	grainPRSessionUID  = "uid-grain"
	grainPRRequestName = "pr-grain"
)

func grainPRStorage() string {
	return agentgrain.StorageNamespaceFor(grainPRClusterUID, grainPRMemberNS)
}

func grainPRAnnotations() map[string]string {
	return map[string]string{
		constants.AgentClusterAnnotation:         grainPRCluster,
		constants.AgentMemberNamespaceAnnotation: grainPRMemberNS,
	}
}

func grainPRGroupObject(storage string, environment appv1.Environment) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:        grainPRGroup,
			Namespace:   storage,
			UID:         types.UID(grainPRGroupUID),
			Annotations: grainPRAnnotations(),
		},
		Spec: appv1.ResourceGroupSpec{Cluster: grainPRCluster},
		Status: appv1.ResourceGroupStatus{
			GroupUID:    grainPRGroupUID,
			Environment: environment,
		},
	}
}

func grainPRSessionObject(storage string, expiresIn time.Duration) *appv1.AgentSession {
	expiresAt := metav1.NewTime(time.Now().Add(expiresIn))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:        grainPRSession,
			Namespace:   storage,
			UID:         types.UID(grainPRSessionUID),
			Annotations: grainPRAnnotations(),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "root"},
			GroupRef: appv1.GroupRef{
				Name:      grainPRGroup,
				UID:       grainPRGroupUID,
				Cluster:   grainPRCluster,
				Namespace: storage,
			},
			Mode: appv1.SessionModeReadOnly,
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expiresAt},
	}
}

func grainPRRequestObject(storage string) *appv1.PermissionRequest {
	return &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              grainPRRequestName,
			Namespace:         storage,
			CreationTimestamp: metav1.Now(),
		},
		Spec: appv1.PermissionRequestSpec{
			SessionRef: appv1.ObjectRef{
				Namespace: storage, Name: grainPRSession, UID: grainPRSessionUID,
			},
			Namespaces: []string{grainPRMemberNS},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource},
			Reason:     "read the grain deployment",
			TTL:        &metav1.Duration{Duration: time.Hour},
		},
	}
}

// A permission request whose session and group live in a namespace-grain
// storage namespace is decided through that stored address: the group's
// environment is read from the storage namespace, and the authorization the
// approval produces names the session and the requested member namespace.
func TestGrainPermissionRequestDecidedInStorageNamespace(t *testing.T) {
	storage := grainPRStorage()
	r, fakeClient := testReconciler(t,
		grainPRGroupObject(storage, appv1.EnvironmentDev),
		grainPRSessionObject(storage, time.Hour),
		grainPRRequestObject(storage))

	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: storage, Name: grainPRRequestName},
	}); err != nil {
		t.Fatalf("reconciling the grain permission request: %v", err)
	}

	stored := &appv1.PermissionRequest{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{
		Namespace: storage, Name: grainPRRequestName,
	}, stored); err != nil {
		t.Fatalf("reading the grain request back: %v", err)
	}
	if stored.Status.Phase != appv1.PermissionRequestPhaseApproved {
		t.Fatalf("phase = %q, want Approved: the dev group was read from the storage namespace", stored.Status.Phase)
	}
	if stored.Status.GrantRef == nil || stored.Status.GrantRef.Name != GrantName(grainPRRequestName) ||
		stored.Status.GrantRef.Namespace != storage {
		t.Errorf("grantRef = %+v, want the grant in the storage namespace", stored.Status.GrantRef)
	}

	grant := &appv1.AgentPermission{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{
		Namespace: storage, Name: GrantName(grainPRRequestName),
	}, grant); err != nil {
		t.Fatalf("reading the grain grant: %v", err)
	}
	if grant.Namespace != storage {
		t.Errorf("grant namespace = %q, want %q", grant.Namespace, storage)
	}
	if grant.Spec.SessionRef == nil || grant.Spec.SessionRef.Namespace != storage ||
		grant.Spec.SessionRef.UID != grainPRSessionUID {
		t.Errorf("grant sessionRef = %+v, want the stored grain session", grant.Spec.SessionRef)
	}
	if len(grant.Spec.Namespaces) != 1 || grant.Spec.Namespaces[0] != grainPRMemberNS {
		t.Errorf("grant namespaces = %v, want the requested member namespace %q", grant.Spec.Namespaces, grainPRMemberNS)
	}

	// The member namespace is the logical address, not a pivot namespace: no
	// grant or request was written there.
	for _, object := range []client.Object{
		&appv1.AgentPermission{ObjectMeta: metav1.ObjectMeta{Namespace: grainPRMemberNS, Name: GrantName(grainPRRequestName)}},
		&appv1.PermissionRequest{ObjectMeta: metav1.ObjectMeta{Namespace: grainPRMemberNS, Name: grainPRRequestName}},
	} {
		if err := fakeClient.Get(context.Background(), client.ObjectKeyFromObject(object), object); err == nil {
			t.Errorf("a grain record was written into the pivot namespace %q", grainPRMemberNS)
		}
	}
}
