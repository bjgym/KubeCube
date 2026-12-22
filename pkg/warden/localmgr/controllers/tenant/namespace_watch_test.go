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

package controllers

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// A tenant's own namespace maps back to the tenant, which is what makes a
// deletion of that namespace reach the reconcile that records the loss.
func TestNamespaceToTenantMapsTheTenantsOwnNamespace(t *testing.T) {
	r := &TenantReconciler{}
	requests := r.namespaceToTenant(context.Background(), &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: constants.TenantNsPrefix + "digital-retail"},
	})

	if len(requests) != 1 {
		t.Fatalf("a tenant namespace mapped to %d requests, want 1", len(requests))
	}
	if requests[0].Name != "digital-retail" {
		t.Fatalf("mapped to tenant %q, want %q", requests[0].Name, "digital-retail")
	}
}

// Everything else in the cluster belongs to somebody else: enqueueing a tenant
// for it would make one deletion reconcile every tenant in the cluster.
func TestNamespaceToTenantIgnoresEveryOtherNamespace(t *testing.T) {
	r := &TenantReconciler{}

	for _, name := range []string{
		"shop-staging",                     // a space
		constants.ProjectNsPrefix + "shop", // a project's own namespace
		"kube-system",                      // the cluster's
		constants.TenantNsPrefix,           // the prefix alone names nobody
		"kubecube-agent-sess-1",            // a sandbox
	} {
		t.Run(name, func(t *testing.T) {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
			if requests := r.namespaceToTenant(context.Background(), ns); len(requests) != 0 {
				t.Fatalf("%s mapped to %v, want nothing", name, requests)
			}
		})
	}
}

// The watch must not panic on an object that is not a Namespace, which is what
// an event from another informer would look like if the mapping were reused.
func TestNamespaceToTenantIgnoresOtherKinds(t *testing.T) {
	r := &TenantReconciler{}
	if requests := r.namespaceToTenant(context.Background(), &corev1.ConfigMap{}); len(requests) != 0 {
		t.Fatalf("a non-namespace mapped to %v, want nothing", requests)
	}
}

var _ client.Object = (*corev1.Namespace)(nil)
var _ = reconcile.Request{}
