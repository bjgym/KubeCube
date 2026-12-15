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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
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

func setUpNamespaceGrainList(t *testing.T) {
	t.Helper()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		clusterv1.AddToScheme,
		userv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("building scheme: %v", err)
		}
	}

	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs: []client.Object{
			&userv1.User{
				ObjectMeta: metav1.ObjectMeta{Name: "root"},
				Status:     userv1.UserStatus{PlatformAdmin: true},
			},
			&userv1.User{ObjectMeta: metav1.ObjectMeta{Name: "alice"}},
		},
	})
	clients.InitCubeClientSetWithOpts(nil)

	fakeMgr, ok := multicluster.Interface().(*multicluster.FakerManagerImpl)
	if !ok {
		t.Fatalf("expected fake multicluster manager, got %T", multicluster.Interface())
	}
	memberClient := mcfake.NewFakeClients(&mcfake.Options{
		Scheme: scheme,
		Objs: []client.Object{
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "gym", UID: "namespace-uid-1"}},
		},
	})
	fakeMgr.Clusters["sit-98"] = &multicluster.InternalCluster{
		Name:   "sit-98",
		Client: memberClient,
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
			Spec: clusterv1.ClusterSpec{
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: "gym",
			},
		},
	}
}

func getSubNamespacesResponse(t *testing.T, user string) (int, []map[string]interface{}) {
	t.Helper()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(constants.UserName, user)
		c.Next()
	})
	NewHandler().AddApisTo(router)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/cube/clusters/subnamespaces?cluster=sit-98", nil)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET subnamespaces as %s = %d: %s", user, recorder.Code, recorder.Body.String())
	}

	var body struct {
		Total int                      `json:"total"`
		Items []map[string]interface{} `json:"items"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode subnamespaces response: %v (%s)", err, recorder.Body.String())
	}
	return body.Total, body.Items
}

// TestSubNamespacesReadsNamespaceGrainDirectly proves the console namespace
// inventory does not try a cluster-wide namespace/quota list on a
// namespace-grain member (the credential is forbidden from making that call).
// The grain's one namespace is read directly and answered as unmanaged for
// platform administrators; other users see nothing because they may not operate
// the grain.
func TestSubNamespacesReadsNamespaceGrainDirectly(t *testing.T) {
	setUpNamespaceGrainList(t)

	total, items := getSubNamespacesResponse(t, "root")
	if total != 1 || len(items) != 1 {
		t.Fatalf("platform admin inventory = %d items, want the managed namespace: %+v", total, items)
	}
	if items[0]["namespace"] != "gym" || items[0]["cluster"] != "sit-98" || items[0]["unmanaged"] != true {
		t.Errorf("inventory item = %+v, want the grain's managed namespace as unmanaged", items[0])
	}

	total, items = getSubNamespacesResponse(t, "alice")
	if total != 0 || len(items) != 0 {
		t.Errorf("tenant user inventory = %d items, want none: %+v", total, items)
	}
}
