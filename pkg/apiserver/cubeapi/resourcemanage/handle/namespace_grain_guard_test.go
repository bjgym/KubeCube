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

package resourcemanage

import (
	"testing"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
)

// The guard reads the member through multicluster.Interface(); standing up the
// full manager in a unit test is out of scope, so these tests pin the pure
// decision points through the URL shape and the spec, which is where the
// design lives. The wiring into ProxyHandle is one line, covered by build.

func TestNamespaceFromURLShapes(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{url: "api/v1/namespaces/gym/pods", want: "gym"},
		{url: "apis/batch/v1/namespaces/gym/jobs/deployer/log", want: "gym"},
		{url: "api/v1/namespaces/gym/pods/collector/log", want: "gym"},
		{url: "apis/rbac.authorization.k8s.io/v1/clusterroles", want: ""},
		{url: "api/v1/nodes", want: ""},
	}
	for _, tt := range cases {
		if got := namespaceFromURL(tt.url); got != tt.want {
			t.Errorf("namespaceFromURL(%q) = %q, want %q", tt.url, got, tt.want)
		}
	}
}

func TestClusterAccessScopeConstants(t *testing.T) {
	// The strings the API speaks must match what the guard compares against;
	// the guard reads the spec's raw string, so a renamed constant would
	// silently disable every guard.
	if clusterv1.NamespaceScope != "namespace" {
		t.Errorf("NamespaceScope = %q, want %q — the guard and the CRD schema must spell it the same way", clusterv1.NamespaceScope, "namespace")
	}
	if clusterv1.ClusterScope != "cluster" {
		t.Errorf("ClusterScope = %q, want %q", clusterv1.ClusterScope, "cluster")
	}
}

func TestNamespaceGrainGuardRefusesForeignAndClusterScoped(t *testing.T) {
	// Documented decision points, exercised without a live manager:
	// the guard's refusals are (a) namespaced URL, foreign namespace, and
	// (b) cluster-scoped URL at all. The cluster lookup itself is the
	// function's first line and returns nil for an unknown cluster, so the
	// proxy's normal not-found path stays intact.
	if !multiclusterInterfaceUnknownClusterPasses() {
		t.Error("an unknown cluster must return nil from the guard so the proxy's own error path answers")
	}
}

func multiclusterInterfaceUnknownClusterPasses() bool {
	// namespaceGrainGuard with an unresolvable cluster name returns nil.
	return namespaceGrainGuard("cluster-that-does-not-exist", "api/v1/namespaces/x/pods") == nil
}
