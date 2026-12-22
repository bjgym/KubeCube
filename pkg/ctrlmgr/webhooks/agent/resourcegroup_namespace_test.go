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

package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
)

// newScheme carries the two groups the group-create admission reads: the app
// group for the group object itself and core for the namespace it would live in.
func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cannot build the scheme: %v", err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("cannot build the scheme: %v", err)
	}
	return scheme
}

// admissionRequest wraps a group in the admission request the handler decodes,
// with the namespace a create names in its route.
func admissionRequest(group *appv1.ResourceGroup, namespace string) admission.Request {
	raw, err := json.Marshal(group)
	if err != nil {
		panic(err)
	}
	return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation: admissionv1.Create,
		Namespace: namespace,
		Resource: metav1.GroupVersionResource{
			Group:    appv1.GroupVersion.Group,
			Version:  appv1.GroupVersion.Version,
			Resource: "resourcegroups",
		},
		Object: runtime.RawExtension{Raw: raw},
	}}
}

// namespacedValidator builds the admission path a group create really takes:
// the validator reads the namespace the group would live in from the client,
// and decodes the request with the same kind of decoder production registers.
func namespacedValidator(t *testing.T, namespaces ...*corev1.Namespace) *Validator {
	t.Helper()
	scheme := newScheme(t)
	builder := fake.NewClientBuilder().WithScheme(scheme)
	for _, ns := range namespaces {
		builder = builder.WithObjects(ns)
	}
	decoder := admission.NewDecoder(scheme)
	return New(KindResourceGroup, builder.Build(), decoder)
}

// A group is a workload host: its members are enumerated from the namespace it
// names, its sessions' sandboxes inherit that namespace's quota chain, and its
// member declarations label objects there. A tree node — the tenant's or the
// project's own namespace — can carry none of that, which is the same rule the
// member cluster's structural-workload webhook states for workloads. The group
// is refused there before it can sit forever at Pending.
func TestValidateResourceGroupRefusesStructuralNamespaces(t *testing.T) {
	tenant := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "kubecube-tenant-digital-retail",
		Labels: ownership.TenantLabels("digital-retail"),
	}}
	project := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "kubecube-project-online-business",
		Labels: ownership.ProjectLabels("digital-retail", "online-business"),
	}}
	space := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "online-shop",
		Labels: ownership.SpaceLabels("digital-retail", "online-business"),
	}}

	validator := namespacedValidator(t, tenant, project, space)
	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-web", Namespace: "kubecube-tenant-digital-retail"},
		Spec:       appv1.ResourceGroupSpec{Cluster: "pivot-cluster"},
	}

	refused := validator.Handle(context.Background(), admissionRequest(group, tenant.Name))
	message := ""
	if refused.Result != nil {
		message = refused.Result.Message
	}
	if refused.Allowed || !strings.Contains(message, "own namespace") {
		t.Fatalf("a group in the tenant's namespace = %+v, want it refused as a tree node", refused.Result)
	}

	inProject := *group
	inProject.Namespace = project.Name
	projectAnswer := validator.Handle(context.Background(), admissionRequest(&inProject, project.Name))
	if projectAnswer.Allowed {
		t.Fatal("a group in the project's own namespace was accepted")
	}

	inSpace := *group
	inSpace.Namespace = space.Name
	spaceAnswer := validator.Handle(context.Background(), admissionRequest(&inSpace, space.Name))
	if !spaceAnswer.Allowed {
		t.Fatalf("a group in a space was refused: %+v", spaceAnswer.Result)
	}
}

// A namespace the platform does not own as a tree node — no level label at all —
// stays usable: the level decides, never the name, and a hand-built namespace
// that carries no labels is still somewhere a group can live.
func TestValidateResourceGroupAllowsUnlabelledNamespaces(t *testing.T) {
	unlabelled := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ops-scratch"}}
	validator := namespacedValidator(t, unlabelled)
	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "scratch-group", Namespace: "ops-scratch"},
		Spec:       appv1.ResourceGroupSpec{Cluster: "pivot-cluster"},
	}
	answer := validator.Handle(context.Background(), admissionRequest(group, unlabelled.Name))
	if !answer.Allowed {
		t.Fatalf("a group in an unowned namespace = %+v, want it allowed", answer.Result)
	}
}

// A namespace the client cannot read does not refuse the group: the webhook
// runs under the same cache the other validators use, and denying on a miss
// would refuse valid work behind a cold cache.
func TestValidateResourceGroupAllowsUnknownNamespace(t *testing.T) {
	validator := namespacedValidator(t)
	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "g", Namespace: "no-such-ns"},
		Spec:       appv1.ResourceGroupSpec{Cluster: "pivot-cluster"},
	}
	answer := validator.Handle(context.Background(), admissionRequest(group, "no-such-ns"))
	if !answer.Allowed {
		t.Fatalf("a group in an unreadable namespace = %+v, want it allowed", answer.Result)
	}
}
