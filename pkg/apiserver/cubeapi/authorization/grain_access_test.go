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

package authorization

import (
	"encoding/json"
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
)

func setUpGrainAccess(t *testing.T) {
	t.Helper()

	scheme := testScheme(t)
	if err := clusterv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add cluster scheme: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs: []client.Object{
			platformAdmin("root"),
			tenantMember("alice", "t1"),
		},
	})
	clients.InitCubeClientSetWithOpts(nil)

	fakeMgr, ok := multicluster.Interface().(*multicluster.FakerManagerImpl)
	if !ok {
		t.Fatalf("expected fake multicluster manager, got %T", multicluster.Interface())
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
}

// The console's scope permission read asks /authorization/resources before it
// enables any create button. A namespace-grain member cannot answer through
// member RBAC; the platform-administrator boundary answers instead. This pins
// both the verdict and the fact that the call returns without touching the
// member's RBAC cache (which hung for a grain member with no synced RBAC).
func TestResourcesGateUsesPlatformAdminBoundaryForGrain(t *testing.T) {
	setUpGrainAccess(t)
	h := &handler{}
	body := `{"cluster":"sit-98","infos":[{"resource":"deployments","operator":"write","namespace":"gym"}]}`

	for _, tt := range []struct {
		caller string
		want   bool
	}{
		{caller: "root", want: true},
		{caller: "alice", want: false},
	} {
		recorder := call(h, http.MethodPost, "/resources", tt.caller, body, h.resourcesGate)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s: status = %d (%s), want 200", tt.caller, recorder.Code, recorder.Body.String())
		}
		var got map[string]bool
		if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: decode response: %v (%s)", tt.caller, err, recorder.Body.String())
		}
		if got["deployments"] != tt.want {
			t.Errorf("%s: deployments permission = %v, want %v", tt.caller, got["deployments"], tt.want)
		}
	}
}

func TestAuthorizationEndpointUsesPlatformAdminBoundaryForGrain(t *testing.T) {
	setUpGrainAccess(t)
	h := &handler{}

	for _, tt := range []struct {
		caller string
		want   bool
	}{
		{caller: "root", want: true},
		{caller: "alice", want: false},
	} {
		body := `{"cluster":"sit-98","user":"` + tt.caller + `","verb":"get","namespace":"gym","resource":"pods","resourceRequest":true}`
		recorder := call(h, http.MethodPost, "/access", tt.caller, body, h.authorization)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s: status = %d (%s), want 200", tt.caller, recorder.Code, recorder.Body.String())
		}
		var got bool
		if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: decode response: %v (%s)", tt.caller, err, recorder.Body.String())
		}
		if got != tt.want {
			t.Errorf("%s: access = %v, want %v", tt.caller, got, tt.want)
		}
	}
}

// getPermissions is not on the console's scope path any more, but it asks the
// member RBAC for the same identity and would hang for the same reason. It
// should answer the same pivot-side verdict for a grain member.
func TestAuthItemPermissionsUsePlatformAdminBoundaryForGrain(t *testing.T) {
	setUpGrainAccess(t)

	h := &handler{platformCmData: map[string]string{"deployments.manage": "deployments"}}
	for _, tt := range []struct {
		caller string
		want   string
	}{
		{caller: "root", want: "all"},
		{caller: "alice", want: "null"},
	} {
		body := `{"cluster":"sit-98","infos":[{"authItem":"deployments.manage","namespace":"gym"}]}`
		recorder := call(h, http.MethodPost, "/permissions", tt.caller, body, h.getPermissions)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s: status = %d (%s), want 200", tt.caller, recorder.Code, recorder.Body.String())
		}
		var got map[string]string
		if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: decode response: %v (%s)", tt.caller, err, recorder.Body.String())
		}
		if got["deployments.manage"] != tt.want {
			t.Errorf("%s: deployments.manage = %q, want %q", tt.caller, got["deployments.manage"], tt.want)
		}
	}
}
