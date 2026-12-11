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
