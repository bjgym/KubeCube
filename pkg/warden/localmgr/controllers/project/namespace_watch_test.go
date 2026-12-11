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

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// A project's own namespace maps back to the project, which is what makes a
// deletion of that namespace reach the reconcile that records the loss.
func TestNamespaceToProjectMapsTheProjectsOwnNamespace(t *testing.T) {
	r := &ProjectReconciler{}
	requests := r.namespaceToProject(context.Background(), &v1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: constants.ProjectNsPrefix + "shop"},
	})

	if len(requests) != 1 {
		t.Fatalf("a project namespace mapped to %d requests, want 1", len(requests))
	}
	if requests[0].Name != "shop" {
		t.Fatalf("mapped to project %q, want %q", requests[0].Name, "shop")
	}
}

// A space has no CR of its own, so a space losing its namespace is not this
// controller's business — and enqueueing the project for it would make every
// space deletion reconcile its whole project.
func TestNamespaceToProjectIgnoresEveryOtherNamespace(t *testing.T) {
	r := &ProjectReconciler{}

	for _, name := range []string{
		"shop-staging",                      // a space
		constants.TenantNsPrefix + "retail", // a tenant's own namespace
		"kube-system",                       // the cluster's
		constants.ProjectNsPrefix,           // the prefix alone names nobody
		"kubecube-agent-sess-1",             // a sandbox
	} {
		t.Run(name, func(t *testing.T) {
			ns := &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
			if requests := r.namespaceToProject(context.Background(), ns); len(requests) != 0 {
				t.Fatalf("%s mapped to %v, want nothing", name, requests)
			}
		})
	}
}

// The watch must not panic on an object that is not a Namespace.
func TestNamespaceToProjectIgnoresOtherKinds(t *testing.T) {
	r := &ProjectReconciler{}
	if requests := r.namespaceToProject(context.Background(), &v1.ConfigMap{}); len(requests) != 0 {
		t.Fatalf("a non-namespace mapped to %v, want nothing", requests)
	}
}

var _ client.Object = (*v1.Namespace)(nil)
