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

package tree

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
)

const testTenant = "digital-retail"

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the core types: %v", err)
	}
	if err := tenantv1.AddToScheme(scheme); err != nil {
		t.Fatalf("registering the tenant types: %v", err)
	}
	return scheme
}

func tenantWith(annotations map[string]string) *tenantv1.Tenant {
	return &tenantv1.Tenant{
		TypeMeta:   metav1.TypeMeta{APIVersion: "tenant.kubecube.io/v1", Kind: "Tenant"},
		ObjectMeta: metav1.ObjectMeta{Name: testTenant, Annotations: annotations},
	}
}

func newClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(objs...).Build()
}

func namespaceExists(t *testing.T, c client.Client, name string) bool {
	t.Helper()
	ns := &corev1.Namespace{}
	err := c.Get(context.Background(), types.NamespacedName{Name: name}, ns)
	if apierrors.IsNotFound(err) {
		return false
	}
	if err != nil {
		t.Fatalf("reading namespace %s: %v", name, err)
	}
	return true
}

// A tenant nobody has built a namespace for is a tenant created a moment ago: the
// controller creates it, and records that it did so, which is what lets a later
// loss be recognised as one.
func TestFirstBuildCreatesTheNamespaceAndRecordsIt(t *testing.T) {
	tenant := tenantWith(nil)
	c := newClient(t, tenant)

	state, err := Reconcile(context.Background(), c, tenant, "kubecube-tenant-"+testTenant, ownership.TenantLabels(testTenant))
	if err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	if state != NamespacePresent {
		t.Fatalf("state after a first build = %q, want %q", state, NamespacePresent)
	}
	if !namespaceExists(t, c, "kubecube-tenant-"+testTenant) {
		t.Fatal("the namespace was not created")
	}

	read := &tenantv1.Tenant{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: testTenant}, read); err != nil {
		t.Fatalf("reading the tenant back: %v", err)
	}
	if read.Annotations[NamespaceCreatedAnnotation] == "" {
		t.Fatalf("the build was not recorded: annotations = %v", read.Annotations)
	}
}

// A namespace that exists is left alone, and a tenant an older warden built
// without recording it gets the record now — otherwise its first loss would look
// like a first build and be rebuilt silently.
func TestAnExistingNamespaceGainsTheRecordWithoutBeingRecreated(t *testing.T) {
	tenant := tenantWith(nil)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kubecube-tenant-" + testTenant}}
	c := newClient(t, tenant, ns)

	if _, err := Reconcile(context.Background(), c, tenant, "kubecube-tenant-"+testTenant, ownership.TenantLabels(testTenant)); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	read := &tenantv1.Tenant{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: testTenant}, read); err != nil {
		t.Fatalf("reading the tenant back: %v", err)
	}
	if read.Annotations[NamespaceCreatedAnnotation] == "" {
		t.Fatalf("an existing namespace's build was not recorded: annotations = %v", read.Annotations)
	}
}

// The case the whole change exists for: a namespace that was built and is now
// gone is not rebuilt. The loss is recorded instead, so the console can ask.
func TestALostNamespaceIsRecordedAndNotRebuilt(t *testing.T) {
	tenant := tenantWith(map[string]string{NamespaceCreatedAnnotation: "2026-12-01T00:00:00Z"})
	c := newClient(t, tenant)

	state, err := Reconcile(context.Background(), c, tenant, "kubecube-tenant-"+testTenant, ownership.TenantLabels(testTenant))
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if state != NamespaceDeleted {
		t.Fatalf("state for a lost namespace = %q, want %q", state, NamespaceDeleted)
	}
	if namespaceExists(t, c, "kubecube-tenant-"+testTenant) {
		t.Fatal("the lost namespace was rebuilt, which is what this change prevents")
	}

	read := &tenantv1.Tenant{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: testTenant}, read); err != nil {
		t.Fatalf("reading the tenant back: %v", err)
	}
	if read.Annotations[NamespaceDeletedAnnotation] == "" {
		t.Fatalf("the loss was not recorded: annotations = %v", read.Annotations)
	}
}

// A tenant already waiting stays waiting: a second reconcile must not rebuild it,
// and must not rewrite the discovery time that an operator reads.
func TestWaitingIsStableAcrossReconciles(t *testing.T) {
	recorded := "2026-12-10T02:00:00Z"
	tenant := tenantWith(map[string]string{
		NamespaceCreatedAnnotation: "2026-12-01T00:00:00Z",
		NamespaceDeletedAnnotation: recorded,
	})
	c := newClient(t, tenant)

	for i := 0; i < 3; i++ {
		state, err := Reconcile(context.Background(), c, tenant, "kubecube-tenant-"+testTenant, ownership.TenantLabels(testTenant))
		if err != nil {
			t.Fatalf("reconcile %d: %v", i, err)
		}
		if state != NamespaceDeleted {
			t.Fatalf("reconcile %d returned %q, want %q", i, state, NamespaceDeleted)
		}
	}

	read := &tenantv1.Tenant{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: testTenant}, read); err != nil {
		t.Fatalf("reading the tenant back: %v", err)
	}
	if got := read.Annotations[NamespaceDeletedAnnotation]; got != recorded {
		t.Fatalf("the discovery time was rewritten to %q, want %q", got, recorded)
	}
}

// Answering "rebuild it" is what clears the marker, and the next reconcile then
// builds an empty namespace — the decision is the person's, not the controller's.
func TestAnsweringRebuildBuildsAnEmptyNamespace(t *testing.T) {
	tenant := tenantWith(map[string]string{
		NamespaceCreatedAnnotation: "2026-12-01T00:00:00Z",
		NamespaceDeletedAnnotation: "2026-12-10T02:00:00Z",
	})
	c := newClient(t, tenant)

	if err := ClearDeleted(context.Background(), c, tenant); err != nil {
		t.Fatalf("clearing the marker: %v", err)
	}

	read := &tenantv1.Tenant{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: testTenant}, read); err != nil {
		t.Fatalf("reading the tenant back: %v", err)
	}
	if _, ok := read.Annotations[NamespaceDeletedAnnotation]; ok {
		t.Fatalf("the marker survived the answer: annotations = %v", read.Annotations)
	}

	state, err := Reconcile(context.Background(), c, read, "kubecube-tenant-"+testTenant, ownership.TenantLabels(testTenant))
	if err != nil {
		t.Fatalf("reconcile after the answer: %v", err)
	}
	if state != NamespacePresent {
		t.Fatalf("state after an answered rebuild = %q, want %q", state, NamespacePresent)
	}
	if !namespaceExists(t, c, "kubecube-tenant-"+testTenant) {
		t.Fatal("the rebuild did not create the namespace")
	}
}

// The state table itself, which is the rule every caller depends on.
func TestStateOf(t *testing.T) {
	for _, tt := range []struct {
		name        string
		exists      bool
		annotations map[string]string
		want        NamespaceState
	}{
		{"a namespace that is there", true, nil, NamespacePresent},
		{"a namespace that is there despite a stale marker", true, map[string]string{NamespaceDeletedAnnotation: "x"}, NamespacePresent},
		{"nothing built yet", false, nil, NamespaceNeverBuilt},
		{"built and now gone", false, map[string]string{NamespaceCreatedAnnotation: "x"}, NamespaceDeleted},
		{"already waiting", false, map[string]string{NamespaceDeletedAnnotation: "x"}, NamespaceDeleted},
		{"an empty marker says nothing", false, map[string]string{NamespaceDeletedAnnotation: ""}, NamespaceNeverBuilt},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := StateOf(tt.exists, tt.annotations); got != tt.want {
				t.Fatalf("StateOf(%v, %v) = %q, want %q", tt.exists, tt.annotations, got, tt.want)
			}
		})
	}
}
