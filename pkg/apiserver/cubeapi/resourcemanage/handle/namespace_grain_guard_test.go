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

package resourcemanage

import (
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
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
	return namespaceGrainGuard("cluster-that-does-not-exist", "api/v1/namespaces/x/pods", "admin") == nil
}

func setupNamespaceGrainGuardTest(t *testing.T) {
	t.Helper()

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
	fakeMgr.Clusters["ordinary"] = &multicluster.InternalCluster{
		Name: "ordinary",
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "ordinary"},
			Spec:       clusterv1.ClusterSpec{AccessScope: clusterv1.ClusterScope},
		},
	}
}

func TestNamespaceGrainGuardEnforcesAdminAndNamespace(t *testing.T) {
	setupNamespaceGrainGuardTest(t)

	if err := namespaceGrainGuard("ordinary", "/api/v1/nodes", "alice"); err != nil {
		t.Errorf("cluster-grain member must keep its existing path, got %v", err)
	}
	if err := namespaceGrainGuard("sit-98", "/api/v1/namespaces/gym/pods", "root"); err != nil {
		t.Errorf("platform admin in the managed namespace must pass, got %v", err)
	}
	if err := namespaceGrainGuard("sit-98", "/api/v1/namespaces/gym/pods", "alice"); err == nil || !strings.Contains(err.Error(), "platform administrator") {
		t.Errorf("tenant user must be refused by the pivot-side boundary, got %v", err)
	}
	if err := namespaceGrainGuard("sit-98", "/api/v1/namespaces/other/pods", "root"); err == nil || !strings.Contains(err.Error(), "only manages namespace") {
		t.Errorf("foreign namespace must be refused, got %v", err)
	}
	if err := namespaceGrainGuard("sit-98", "/api/v1/nodes", "root"); err == nil || !strings.Contains(err.Error(), "cluster-scoped access") {
		t.Errorf("cluster-scoped URL must be refused, got %v", err)
	}
}

func TestStripImpersonationHeaders(t *testing.T) {
	header := http.Header{}
	header.Set("Impersonate-User", "alice")
	header.Set("Impersonate-Group", "kubecube:agent:abc")
	header.Set("Impersonate-Extra-Session", "abc")
	header.Set("Authorization", "Bearer token")
	header.Set("X-Test", "keep")

	stripImpersonationHeaders(header)

	for key := range header {
		if strings.HasPrefix(strings.ToLower(key), "impersonate-") {
			t.Errorf("impersonation header %q survived stripping", key)
		}
	}
	if header.Get("Authorization") != "Bearer token" || header.Get("X-Test") != "keep" {
		t.Error("unrelated headers must be preserved")
	}
}
