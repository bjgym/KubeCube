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
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// ownedSpace is a namespace labelled the way onboarding leaves one.
func ownedSpace(name string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				ownership.Label:          ownership.Project(onboardProject),
				ownership.TenantKey:      onboardTenant,
				ownership.LevelKey:       string(ownership.LevelSpace),
				constants.TenantLabel:    onboardTenant,
				constants.ProjectLabel:   onboardProject,
				"kubecube.io/quota":      "cluster.t1",
				"team.example.com/owner": "somebody",
			},
		},
	}
}

func labelledNamespace(name string, lb map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: lb}}
}

// Releasing a space is the inverse of onboarding, so the cases mirror the ones
// onboarding refuses plus the levels it never accepts.
func TestOffboardable(t *testing.T) {
	cases := []struct {
		name    string
		ns      *corev1.Namespace
		wantErr bool
	}{
		{
			name: "a managed space can be released",
			ns:   ownedSpace("space-a"),
		},
		{
			name:    "a namespace nobody owns is refused rather than released twice",
			ns:      labelledNamespace("hand-built", map[string]string{"team.example.com/owner": "somebody"}),
			wantErr: true,
		},
		{
			name:    "a namespace that is missing entirely is refused",
			wantErr: true,
		},
		{
			name: "a project's own namespace belongs to the project page",
			ns: labelledNamespace("kubecube-project-"+onboardProject, map[string]string{
				ownership.Label:     ownership.Project(onboardProject),
				ownership.TenantKey: onboardTenant,
				ownership.LevelKey:  string(ownership.LevelProject),
			}),
			wantErr: true,
		},
		{
			name: "a tenant's own namespace belongs to the tenant page",
			ns: labelledNamespace("kubecube-tenant-"+onboardTenant, map[string]string{
				ownership.Label:     ownership.Tenant(onboardTenant),
				ownership.TenantKey: onboardTenant,
				ownership.LevelKey:  string(ownership.LevelTenant),
			}),
			wantErr: true,
		},
		{
			name: "a sandbox is never offered by 空间管理",
			ns: labelledNamespace("agent-sandbox-1", map[string]string{
				ownership.Label:     ownership.Project(onboardProject),
				ownership.TenantKey: onboardTenant,
				ownership.LevelKey:  string(ownership.LevelSandbox),
			}),
			wantErr: true,
		},
		{
			name: "a namespace the platform needs is refused even if it looks owned",
			ns: func() *corev1.Namespace {
				ns := ownedSpace("kube-system")
				return ns
			}(),
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := offboardable(tc.ns)
			if tc.wantErr && err == nil {
				t.Fatalf("offboardable(%v) allowed a release it must refuse", tc.ns.Name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("offboardable(%v) refused a release it must allow: %v", tc.ns.Name, err)
			}
		})
	}
}

// The keys a release removes are the keys the create and onboard paths wrote,
// and nothing else: a label somebody else put on the namespace is theirs.
func TestReleasableLabels(t *testing.T) {
	provided := ownedSpace("space-a").Labels
	got := releasableLabels(provided)

	want := map[string]string{
		ownership.Label:        ownership.Project(onboardProject),
		ownership.TenantKey:    onboardTenant,
		ownership.LevelKey:     string(ownership.LevelSpace),
		constants.TenantLabel:  onboardTenant,
		constants.ProjectLabel: onboardProject,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("releasableLabels = %v, want %v", got, want)
	}

	for _, key := range []string{"kubecube.io/quota", "team.example.com/owner"} {
		if _, ok := got[key]; ok {
			t.Errorf("releasableLabels removed %v, which the platform did not write", key)
		}
	}

	// A namespace an older platform wrote carries only the owner, and releasing
	// it still has to remove what is there rather than refuse.
	partial := releasableLabels(map[string]string{ownership.Label: ownership.Project(onboardProject)})
	if len(partial) != 1 {
		t.Fatalf("releasableLabels on a partial label set = %v, want only the owner", partial)
	}
}

// The propagated bindings are what a label removal cannot undo, so the
// predicate has to accept exactly them and nothing a person wrote.
func TestIsPropagatedBinding(t *testing.T) {
	generated := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "gen-alice-project-admin-space-a",
			Namespace: "space-a",
			Labels: map[string]string{
				constants.RbacLabel:         constants.TrueStr,
				constants.LabelRelationship: "abc123",
			},
		},
	}

	cases := []struct {
		name    string
		binding *rbacv1.RoleBinding
		want    bool
	}{
		{name: "a binding warden spread is released", binding: generated, want: true},
		{
			name: "a binding a person wrote by hand is left alone",
			binding: &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
				Name:   "alice-read",
				Labels: map[string]string{constants.RbacLabel: constants.TrueStr},
			}},
		},
		{
			name: "a generated name without the platform's marks is not enough",
			binding: &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
				Name: "gen-alice-read-space-a",
			}},
		},
		{
			name: "the marks without a relationship name nobody",
			binding: &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
				Name:   "gen-alice-read-space-a",
				Labels: map[string]string{constants.RbacLabel: constants.TrueStr},
			}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPropagatedBinding(tc.binding); got != tc.want {
				t.Fatalf("isPropagatedBinding(%v) = %v, want %v", tc.binding.Name, got, tc.want)
			}
		})
	}

	if !isPropagatedBinding(generated) {
		t.Fatalf("the case every other case is measured against was refused")
	}
}

// The quota's name is derived the way the create and onboard paths derive it, so
// a release finds the object those paths wrote.
func TestReleasedSpaceQuotaName(t *testing.T) {
	ns := ownedSpace("space-a")
	got := releasedSpaceQuotaName("pivot-cluster", ns.Labels, ns.Name)
	want := "pivot-cluster.t1.p1.space-a"
	if got != want {
		t.Fatalf("releasedSpaceQuotaName = %q, want %q", got, want)
	}
}
