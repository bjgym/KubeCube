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

package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	onboardTenant  = "t1"
	onboardProject = "p1"
	onboardSpace   = "hand-built"
	onboardUser    = "admin"
)

// onboardScheme knows the types the onboarding handler reads: namespaces and
// quotas from core, and the tenant, project and user objects from the platform.
func onboardScheme(t *testing.T) *runtime.Scheme {
	t.Helper()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		tenantv1.AddToScheme,
		userv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("building the scheme: %v", err)
		}
	}
	return scheme
}

// startOnboardPlatform replaces the multi-cluster manager with one fake cluster
// holding the objects the onboarding handler reads. The handler resolves a
// member cluster by name, so the objects live on the local one.
func startOnboardPlatform(t *testing.T, objects ...client.Object) {
	t.Helper()

	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: onboardScheme(t), Objs: objects})
	clients.InitCubeClientSetWithOpts(nil)
}

func onboardRouter(t *testing.T) *gin.Engine {
	t.Helper()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	// The console's authentication is not under test; this stands in for it by
	// establishing the caller the handler reads from the context.
	router.Use(func(c *gin.Context) {
		c.Set(constants.UserName, onboardUser)
		c.Next()
	})
	NewHandler().AddApisTo(router)
	return router
}

func onboardBody(t *testing.T, namespace string, quota *corev1.ResourceQuota) []byte {
	t.Helper()

	body := map[string]interface{}{
		"cluster": constants.LocalCluster,
		"space": map[string]interface{}{
			"metadata": map[string]interface{}{
				"name": namespace,
				"labels": map[string]string{
					constants.TenantLabel:  onboardTenant,
					constants.ProjectLabel: onboardProject,
				},
			},
		},
	}
	if quota != nil {
		body["resourceQuota"] = quota
	}

	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encoding the request: %v", err)
	}
	return raw
}

func postOnboard(t *testing.T, router *gin.Engine, body []byte) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/cube/clusters/nsquota/onboard", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

// platformObjects are what every case needs before the handler will act: an
// administrator to call it, and a project inside a tenant to adopt into.
func platformObjects() []client.Object {
	return []client.Object{
		&userv1.User{
			ObjectMeta: metav1.ObjectMeta{Name: onboardUser},
			Status:     userv1.UserStatus{PlatformAdmin: true},
		},
		&tenantv1.Tenant{ObjectMeta: metav1.ObjectMeta{Name: onboardTenant}},
		&tenantv1.Project{
			ObjectMeta: metav1.ObjectMeta{
				Name:   onboardProject,
				Labels: map[string]string{constants.TenantLabel: onboardTenant},
			},
		},
	}
}

func unmanagedNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func memberClient() client.Client {
	return clients.Interface().Kubernetes(constants.LocalCluster).Direct()
}

// A body with no resourceQuota is a space without one, not a malformed request:
// the console offers adopting a namespace without putting it under a quota, and
// the handler has to accept the shape the console sends.
func TestOnboardWithoutAResourceQuota(t *testing.T) {
	startOnboardPlatform(t, append(platformObjects(), unmanagedNamespace(onboardSpace))...)
	router := onboardRouter(t)

	recorder := postOnboard(t, router, onboardBody(t, onboardSpace, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("onboarding %v without a quota answered %d: %s", onboardSpace, recorder.Code, recorder.Body.String())
	}

	cli := memberClient()
	ns := &corev1.Namespace{}
	if err := cli.Get(context.Background(), types.NamespacedName{Name: onboardSpace}, ns); err != nil {
		t.Fatalf("reading back the namespace: %v", err)
	}

	kind, name, ok := ownership.Of(ns)
	if !ok || kind != ownership.KindProject || name != onboardProject {
		t.Fatalf("the namespace is owned by %v/%v (owned=%v), want project/%v", kind, name, ok, onboardProject)
	}

	quotaList := &corev1.ResourceQuotaList{}
	if err := cli.List(context.Background(), quotaList, client.InNamespace(onboardSpace)); err != nil {
		t.Fatalf("listing the namespace's quotas: %v", err)
	}
	if len(quotaList.Items) != 0 {
		t.Fatalf("a quota was created for a request that carried none: %v", quotaList.Items)
	}
}

// A body that carries one still creates it.
func TestOnboardWithAResourceQuota(t *testing.T) {
	startOnboardPlatform(t, append(platformObjects(), unmanagedNamespace(onboardSpace))...)
	router := onboardRouter(t)

	quota := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Name: "c1.t1.p1.hand-built", Namespace: onboardSpace},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{corev1.ResourceRequestsCPU: resource.MustParse("1")},
		},
	}

	recorder := postOnboard(t, router, onboardBody(t, onboardSpace, quota))
	if recorder.Code != http.StatusOK {
		t.Fatalf("onboarding %v answered %d: %s", onboardSpace, recorder.Code, recorder.Body.String())
	}

	created := &corev1.ResourceQuota{}
	if err := memberClient().Get(context.Background(), types.NamespacedName{Namespace: onboardSpace, Name: quota.Name}, created); err != nil {
		t.Fatalf("the quota was not created: %v", err)
	}
}

// A quota placed in another namespace is still refused: it would leave the
// adopted namespace unadmitted and create one where nobody asked for it.
func TestOnboardRefusesAQuotaInAnotherNamespace(t *testing.T) {
	startOnboardPlatform(t, append(platformObjects(), unmanagedNamespace(onboardSpace))...)
	router := onboardRouter(t)

	quota := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Name: "c1.t1.p1.hand-built", Namespace: "somewhere-else"},
	}

	recorder := postOnboard(t, router, onboardBody(t, onboardSpace, quota))
	if recorder.Code == http.StatusOK {
		t.Fatalf("a quota outside the adopted namespace was accepted")
	}
}

// Onboarding is a platform administrator's decision, and the refusal says so in
// words rather than answering a bare "Forbidden.".
//
// The console shows the server's sentence in the dialog the operator is standing
// in, so a refusal that names neither the missing permission nor the alternative
// leaves them to guess. Creating a space stays available to the same caller,
// which is what the message points at.
func TestOnboardRequiresAPlatformAdministrator(t *testing.T) {
	member := &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: onboardUser},
		Status:     userv1.UserStatus{PlatformAdmin: false, BelongTenants: []string{onboardTenant}},
	}
	startOnboardPlatform(t, append(
		[]client.Object{member, platformObjects()[1], platformObjects()[2]},
		unmanagedNamespace(onboardSpace),
	)...)
	router := onboardRouter(t)

	recorder := postOnboard(t, router, onboardBody(t, onboardSpace, nil))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("onboarding by a tenant member answered %d, want 403: %s", recorder.Code, recorder.Body.String())
	}

	body := recorder.Body.String()
	for _, want := range []string{"platform administrator", "create a new space"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the refusal does not mention %q, so it does not say which permission is missing or what to do instead: %s", want, body)
		}
	}

	// The namespace is untouched: a refused adoption must not leave the labels
	// half-written behind it.
	ns := &corev1.Namespace{}
	if err := memberClient().Get(context.Background(), types.NamespacedName{Name: onboardSpace}, ns); err != nil {
		t.Fatalf("reading back the namespace: %v", err)
	}
	if _, _, owned := ownership.Of(ns); owned {
		t.Fatalf("a refused adoption labelled the namespace as owned")
	}
}

// namespacesWithQuota answers once per cluster and by namespace name, which is
// what the inventory needs to tell a space without a quota from a bounded one.
func TestNamespacesWithQuota(t *testing.T) {
	startOnboardPlatform(t,
		&corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "q1", Namespace: "space-a"}},
		&corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "q2", Namespace: "space-a"}},
		&corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "q3", Namespace: "space-b"}},
	)

	got, err := namespacesWithQuota(context.Background())(clients.Interface().Kubernetes(constants.LocalCluster))
	if err != nil {
		t.Fatalf("namespacesWithQuota: %v", err)
	}

	if !got["space-a"] || !got["space-b"] {
		t.Fatalf("namespaces holding a quota are reported as %v, want space-a and space-b", got)
	}
	if got["space-c"] {
		t.Fatalf("a namespace with no quota was reported as holding one")
	}
}

// isSpace separates a space from the project's own namespace: the owner names
// the project for both, so the derived level key is the only thing that tells
// them apart.
func TestIsSpace(t *testing.T) {
	for _, tt := range []struct {
		name string
		ns   *corev1.Namespace
		want bool
	}{
		{"a space", makeNs("space-a", ownership.SpaceLabels("t1", "p1")), true},
		{"a project's own namespace", makeNs("kubecube-project-p1", ownership.ProjectLabels("t1", "p1")), false},
		{"a tenant's own namespace", makeNs("kubecube-tenant-t1", ownership.TenantLabels("t1")), false},
		{"an unowned namespace", makeNs("hand-built", nil), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSpace(tt.ns); got != tt.want {
				t.Fatalf("isSpace(%v) = %v, want %v", tt.ns.Name, got, tt.want)
			}
		})
	}
}
