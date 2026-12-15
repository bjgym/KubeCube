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

package access

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// TestNamespaceGrainUserAllowed pins the pivot-side boundary a namespace-grain
// member depends on. The member credential cannot impersonate console users
// (that permission is cluster-scoped), so the member's RBAC cannot decide which
// console user may act; only platform administrators may.
func TestNamespaceGrainUserAllowed(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clusterv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add cluster scheme: %v", err)
	}
	if err := userv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add user scheme: %v", err)
	}

	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs: []client.Object{
			&userv1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "platform-admin"},
				Status:     userv1.UserStatus{PlatformAdmin: true},
			},
			&userv1.User{ObjectMeta: metav1.ObjectMeta{Name: "tenant-user"}},
		},
	})
	clients.InitCubeClientSetWithOpts(nil)

	fakeMgr, ok := multicluster.Interface().(*multicluster.FakerManagerImpl)
	if !ok {
		t.Fatalf("expected the fake multicluster manager, got %T", multicluster.Interface())
	}
	fakeMgr.Clusters["sit-98"] = &multicluster.InternalCluster{
		Name: "sit-98",
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
			Spec: clusterv1.ClusterSpec{
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: "gym",
			},
		},
	}

	cases := []struct {
		name          string
		cluster       string
		user          string
		wantNamespace bool
		wantAllowed   bool
	}{
		{name: "a platform administrator may use the grain", cluster: "sit-98", user: "platform-admin", wantNamespace: true, wantAllowed: true},
		{name: "a tenant user may not borrow the credential", cluster: "sit-98", user: "tenant-user", wantNamespace: true, wantAllowed: false},
		{name: "an unknown user may not borrow the credential", cluster: "sit-98", user: "nobody", wantNamespace: true, wantAllowed: false},
		{name: "an unknown cluster is not namespace-grain", cluster: "missing", user: "platform-admin", wantNamespace: false, wantAllowed: false},
		{name: "the pivot cluster itself is not namespace-grain", cluster: constants.LocalCluster, user: "platform-admin", wantNamespace: false, wantAllowed: false},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			isNamespace, allowed := NamespaceGrainUserAllowed(tt.cluster, tt.user)
			if isNamespace != tt.wantNamespace || allowed != tt.wantAllowed {
				t.Errorf("NamespaceGrainUserAllowed(%q, %q) = (%v, %v), want (%v, %v)",
					tt.cluster, tt.user, isNamespace, allowed, tt.wantNamespace, tt.wantAllowed)
			}
		})
	}
}
