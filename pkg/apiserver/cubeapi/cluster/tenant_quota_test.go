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
	"context"
	"testing"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	quotav1 "github.com/kubecube-io/kubecube/pkg/apis/quota/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// The member's resourcequota webhook refuses a space whose tenant has no per-cluster
// quota on the pivot, and nothing created that parent. These cases are what keeps the
// repair idempotent and keeps it from touching a quota somebody did set.
func TestEnsureTenantQuota(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := quotav1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatalf("build scheme: %v", err)
	}
	ctx := context.Background()

	t.Run("creates the parent the member's webhook looks for", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(scheme).Build()
		hard := v1.ResourceList{v1.ResourceRequestsCPU: resource.MustParse("1")}

		if err := ensureTenantQuota(ctx, c, "member-1", "t1", hard); err != nil {
			t.Fatalf("ensureTenantQuota: %v", err)
		}

		got := &quotav1.CubeResourceQuota{}
		if err := c.Get(ctx, types.NamespacedName{Name: "member-1.t1"}, got); err != nil {
			t.Fatalf("the parent quota was not created: %v", err)
		}
		if got.Spec.Target.Kind != quotav1.TenantObj || got.Spec.Target.Name != "t1" {
			t.Errorf("target is %v/%v, want Tenant/t1", got.Spec.Target.Kind, got.Spec.Target.Name)
		}
		// The webhook refuses a resource the parent does not list, so the parent has to
		// carry what the space asked for.
		if _, ok := got.Spec.Hard[v1.ResourceRequestsCPU]; !ok {
			t.Errorf("parent hard is %v, want it to carry the space's requests.cpu", got.Spec.Hard)
		}
		if got.Labels[constants.CubeQuotaLabel] != "member-1.t1" {
			t.Errorf("quota label is %q, want member-1.t1", got.Labels[constants.CubeQuotaLabel])
		}
		if got.Labels[constants.ClusterLabel] != "member-1" || got.Labels[constants.TenantLabel] != "t1" {
			t.Errorf("cluster/tenant labels are %q/%q", got.Labels[constants.ClusterLabel], got.Labels[constants.TenantLabel])
		}
	})

	t.Run("leaves an existing quota exactly as its owner set it", func(t *testing.T) {
		existing := &quotav1.CubeResourceQuota{
			ObjectMeta: metav1.ObjectMeta{Name: "member-1.t1"},
			Spec: quotav1.CubeResourceQuotaSpec{
				Target: quotav1.TargetObj{Name: "t1", Kind: quotav1.TenantObj},
				Hard:   v1.ResourceList{v1.ResourceRequestsCPU: resource.MustParse("2")},
			},
		}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()

		if err := ensureTenantQuota(ctx, c, "member-1", "t1", v1.ResourceList{v1.ResourceRequestsCPU: resource.MustParse("8")}); err != nil {
			t.Fatalf("ensureTenantQuota: %v", err)
		}

		got := &quotav1.CubeResourceQuota{}
		if err := c.Get(ctx, types.NamespacedName{Name: "member-1.t1"}, got); err != nil {
			t.Fatalf("get: %v", err)
		}
		if q, ok := got.Spec.Hard[v1.ResourceRequestsCPU]; !ok || q.String() != "2" {
			t.Errorf("hard limits are %v, want the 2 that was already there rather than the space's 8", got.Spec.Hard)
		}
	})

	t.Run("a space naming no tenant is not given a parent", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(scheme).Build()

		if err := ensureTenantQuota(ctx, c, "member-1", "", nil); err != nil {
			t.Fatalf("ensureTenantQuota: %v", err)
		}

		list := &quotav1.CubeResourceQuotaList{}
		if err := c.List(ctx, list); err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(list.Items) != 0 {
			t.Errorf("created %d quotas for a space with no tenant", len(list.Items))
		}
	})
}
