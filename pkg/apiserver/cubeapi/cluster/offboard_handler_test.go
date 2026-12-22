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
	"testing"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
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

// offboardScheme knows the types a release reads and writes: namespaces, quotas,
// configmaps and rolebindings from the Kubernetes API, and the platform's users,
// tenants and projects.
func offboardScheme(t *testing.T) *runtime.Scheme {
	t.Helper()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme,
		rbacv1.AddToScheme,
		tenantv1.AddToScheme,
		userv1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatalf("building the scheme: %v", err)
		}
	}
	return scheme
}

// startOffboardPlatform replaces the multi-cluster manager with one fake cluster
// holding the objects a release reads.
func startOffboardPlatform(t *testing.T, objects ...client.Object) {
	t.Helper()

	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: offboardScheme(t), Objs: objects})
	clients.InitCubeClientSetWithOpts(nil)
}

// offboardBody names the space to release. Only its name is read: the tenant and
// project come from the namespace, because a request that disagreed with the
// labels would be releasing something other than what it names.
func offboardBody(t *testing.T, namespace string) []byte {
	t.Helper()

	raw, err := json.Marshal(map[string]interface{}{
		"cluster": constants.LocalCluster,
		"space":   map[string]interface{}{"metadata": map[string]interface{}{"name": namespace}},
	})
	if err != nil {
		t.Fatalf("encoding the request: %v", err)
	}
	return raw
}

func postOffboard(t *testing.T, router *gin.Engine, body []byte) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/cube/clusters/nsquota/offboard", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

// propagatedBinding is a RoleBinding shaped the way warden writes one into a
// namespace for a project's members.
func propagatedBinding(namespace, name string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				constants.RbacLabel:         constants.TrueStr,
				constants.LabelRelationship: "relation-hash",
				constants.ProjectLabel:      onboardProject,
			},
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: constants.K8sGroupRBAC, Kind: constants.KindClusterRole, Name: "project-admin"},
		Subjects: []rbacv1.Subject{{Kind: "User", Name: "alice"}},
	}
}

// The release undoes what onboarding wrote: the labels go, the quota goes, the
// bindings warden spread go, and everything the namespace holds stays.
func TestOffboardReleasesASpace(t *testing.T) {
	space := ownedSpace(onboardSpace)
	quota := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name:      releasedSpaceQuotaName(constants.LocalCluster, space.Labels, onboardSpace),
			Namespace: onboardSpace,
		},
	}
	handwritten := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "alice-read", Namespace: onboardSpace},
		RoleRef:    rbacv1.RoleRef{APIGroup: constants.K8sGroupRBAC, Kind: constants.KindClusterRole, Name: "view"},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: "alice"}},
	}
	configMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "app-config", Namespace: onboardSpace},
		Data:       map[string]string{"mode": "production"},
	}

	startOffboardPlatform(t,
		append(platformObjects(),
			space,
			quota,
			propagatedBinding(onboardSpace, "gen-alice-project-admin-"+onboardSpace),
			handwritten,
			configMap,
		)...,
	)
	router := onboardRouter(t)

	recorder := postOffboard(t, router, offboardBody(t, onboardSpace))
	if recorder.Code != http.StatusOK {
		t.Fatalf("releasing %v answered %d: %s", onboardSpace, recorder.Code, recorder.Body.String())
	}

	cli := memberClient()
	ctx := context.Background()

	released := &corev1.Namespace{}
	if err := cli.Get(ctx, types.NamespacedName{Name: onboardSpace}, released); err != nil {
		t.Fatalf("reading back the namespace: %v", err)
	}
	if _, _, ok := ownership.Of(released); ok {
		t.Fatalf("the released namespace still has an owner: %v", released.Labels)
	}
	for _, key := range []string{ownership.TenantKey, ownership.LevelKey, constants.TenantLabel, constants.ProjectLabel} {
		if _, ok := released.Labels[key]; ok {
			t.Fatalf("the released namespace still carries %v", key)
		}
	}
	if released.Labels != nil {
		if _, ok := released.Labels["team.example.com/owner"]; !ok {
			t.Fatalf("a label the platform did not write was removed: %v", released.Labels)
		}
	}

	gone := &corev1.ResourceQuota{}
	if err := cli.Get(ctx, types.NamespacedName{Namespace: onboardSpace, Name: quota.Name}, gone); err == nil {
		t.Fatalf("the space's resourceQuota survived the release")
	}

	propagated := &rbacv1.RoleBinding{}
	err := cli.Get(ctx, types.NamespacedName{Namespace: onboardSpace, Name: "gen-alice-project-admin-" + onboardSpace}, propagated)
	if err == nil {
		t.Fatalf("the binding warden spread survived the release, so the project still reaches the namespace")
	}

	if err := cli.Get(ctx, types.NamespacedName{Namespace: onboardSpace, Name: "alice-read"}, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("a binding a person wrote by hand was removed: %v", err)
	}

	kept := &corev1.ConfigMap{}
	if err := cli.Get(ctx, types.NamespacedName{Namespace: onboardSpace, Name: "app-config"}, kept); err != nil {
		t.Fatalf("the namespace's contents did not survive the release: %v", err)
	}
	if kept.Data["mode"] != "production" {
		t.Fatalf("the configmap was altered: %v", kept.Data)
	}
}

// A space adopted without a quota is released just the same: the missing object
// is the state the release is meant to reach, not a failure.
func TestOffboardWithoutAResourceQuota(t *testing.T) {
	startOffboardPlatform(t, append(platformObjects(), ownedSpace(onboardSpace))...)
	router := onboardRouter(t)

	recorder := postOffboard(t, router, offboardBody(t, onboardSpace))
	if recorder.Code != http.StatusOK {
		t.Fatalf("releasing a space without a quota answered %d: %s", recorder.Code, recorder.Body.String())
	}
}

// An unmanaged namespace is not released: there is nothing to release, and
// answering success would tell an operator an action happened that did not.
func TestOffboardRefusesAnUnmanagedNamespace(t *testing.T) {
	startOffboardPlatform(t, append(platformObjects(), unmanagedNamespace(onboardSpace))...)
	router := onboardRouter(t)

	recorder := postOffboard(t, router, offboardBody(t, onboardSpace))
	if recorder.Code == http.StatusOK {
		t.Fatalf("an unmanaged namespace was reported as released")
	}
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("refusing an unmanaged namespace answered %d, want 400", recorder.Code)
	}
}

// A project's own namespace has a lifecycle the project page owns; 空间管理 must
// not be a second place to dissolve it.
func TestOffboardRefusesAProjectNamespace(t *testing.T) {
	projectNamespace := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: constants.ProjectNsPrefix + onboardProject,
			Labels: map[string]string{
				ownership.Label:     ownership.Project(onboardProject),
				ownership.TenantKey: onboardTenant,
				ownership.LevelKey:  string(ownership.LevelProject),
			},
		},
	}
	startOffboardPlatform(t, append(platformObjects(), projectNamespace)...)
	router := onboardRouter(t)

	recorder := postOffboard(t, router, offboardBody(t, projectNamespace.Name))
	if recorder.Code == http.StatusOK {
		t.Fatalf("a project's own namespace was released from 空间管理")
	}
}

// A namespace that is not there is the one case where the answer could be
// mistaken for success; it is refused with the namespace and the cluster named.
func TestOffboardRefusesAMissingNamespace(t *testing.T) {
	startOffboardPlatform(t, platformObjects()...)
	router := onboardRouter(t)

	recorder := postOffboard(t, router, offboardBody(t, "not-there"))
	if recorder.Code == http.StatusOK {
		t.Fatalf("a namespace that does not exist was reported as released")
	}
}

// Only a platform administrator releases a space: onboarding is refused for
// everyone else, and a release hands control of the same data back.
func TestOffboardRequiresAPlatformAdministrator(t *testing.T) {
	member := &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: onboardUser},
		Status:     userv1.UserStatus{PlatformAdmin: false, BelongTenants: []string{onboardTenant}},
	}
	startOffboardPlatform(t, append(
		[]client.Object{member, platformObjects()[1], platformObjects()[2]},
		ownedSpace(onboardSpace),
	)...)
	router := onboardRouter(t)

	recorder := postOffboard(t, router, offboardBody(t, onboardSpace))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a release by a tenant member answered %d, want 403", recorder.Code)
	}
}
