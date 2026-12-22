/*
Copyright 2022 KubeCube Authors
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

package belongs

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func nsWith(name string, labels map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

func makeUser(tenants, projects []string, platformAdmin bool) *userv1.User {
	u := &userv1.User{}
	u.Status.BelongTenants = tenants
	u.Status.PlatformAdmin = platformAdmin
	for _, p := range projects {
		u.Status.BelongProjectInfos = append(u.Status.BelongProjectInfos, userv1.ProjectInfo{Project: p, Tenant: "t1"})
	}
	return u
}

// A namespace is reachable through either fact it carries: the tenant it belongs
// to, or the project that owns it. Losing either half silently revokes access
// for a whole role, which is what these cases pin down.
func TestNamespaceJudgement(t *testing.T) {
	tenantMember := makeUser([]string{"t1"}, nil, false)
	projectMember := makeUser(nil, []string{"p1"}, false)
	otherTenantMember := makeUser([]string{"t2"}, nil, false)
	platformAdmin := makeUser(nil, nil, true)

	space := ownership.SpaceLabels("t1", "p1")
	projectNs := ownership.ProjectLabels("t1", "p1")
	tenantNs := ownership.TenantLabels("t1")

	tests := []struct {
		name string
		user *userv1.User
		obj  *corev1.Namespace
		want bool
	}{
		{"a platform admin reaches anything", platformAdmin, nsWith("default", nil), true},
		{"a tenant member reaches the tenant namespace", tenantMember, nsWith("kubecube-tenant-t1", tenantNs), true},
		{"a tenant member reaches a space through the tenant", tenantMember, nsWith("space-a", space), true},
		{"a project member reaches a space through the project", projectMember, nsWith("space-a", space), true},
		{"a project member reaches the project namespace", projectMember, nsWith("kubecube-project-p1", projectNs), true},
		{"a project member does not reach the tenant namespace", projectMember, nsWith("kubecube-tenant-t1", tenantNs), false},
		{"another tenant's member reaches nothing", otherTenantMember, nsWith("space-a", space), false},
		{"a namespace that carries no label is unreachable, whatever its name", tenantMember, nsWith("kubecube-tenant-t1", nil), false},
		{"a hand-built project namespace is not reachable by its name", projectMember, nsWith("kubecube-project-p1", nil), false},
		{"an unowned namespace belongs to nobody", tenantMember, nsWith("default", nil), false},
		{
			// the retired protocol fields are adoption evidence, not authority:
			// until the controller writes the ownership label, they grant nothing
			name: "the retired hnc labels decide nothing on their own",
			user: tenantMember,
			obj: nsWith("space-a", map[string]string{
				constants.HncTenantLabel:  "t1",
				constants.HncProjectLabel: "p1",
			}),
			want: false,
		},
		{
			name: "the retired hnc project label alone decides nothing either",
			user: projectMember,
			obj:  nsWith("space-a", map[string]string{constants.HncProjectLabel: "p1"}),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := namespaceJudgement(tt.user, tt.obj)
			if err != nil {
				t.Fatalf("namespaceJudgement() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("namespaceJudgement() = %v, want %v", got, tt.want)
			}
		})
	}
}
