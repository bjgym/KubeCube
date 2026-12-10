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

package structural

import (
	"context"
	"encoding/json"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/kubecube-io/kubecube/pkg/ownership"
)

const (
	tenantNs  = "kubecube-tenant-t1"
	projectNs = "kubecube-project-p1"
	spaceNs   = "space-a"
	sandboxNs = "kubecube-agent-sess-1"
)

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatalf("building the scheme: %v", err)
		}
	}
	return scheme
}

func structuralNamespace(name string, labels map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

func newValidator(t *testing.T) *Validator {
	t.Helper()
	return NewValidator(fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(
		structuralNamespace(tenantNs, ownership.TenantLabels("t1")),
		structuralNamespace(projectNs, ownership.ProjectLabels("t1", "p1")),
		structuralNamespace(spaceNs, ownership.SpaceLabels("t1", "p1")),
		structuralNamespace(sandboxNs, ownership.SandboxLabels("t1", "p1")),
		structuralNamespace("hand-built", nil),
	).Build())
}

func deploymentRequest(t *testing.T, namespace, name string) admission.Request {
	t.Helper()
	object := &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
	}
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatalf("encoding the deployment: %v", err)
	}
	return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation: admissionv1.Create,
		Namespace: namespace,
		Name:      name,
		Kind:      metav1.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"},
		Object:    runtime.RawExtension{Raw: raw},
	}}
}

func configMapRequest(t *testing.T, namespace, name string) admission.Request {
	t.Helper()
	object := &corev1.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
	}
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatalf("encoding the configmap: %v", err)
	}
	return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation: admissionv1.Create,
		Namespace: namespace,
		Name:      name,
		Kind:      metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		Object:    runtime.RawExtension{Raw: raw},
	}}
}

// A workload placed in a tenant's or a project's own namespace is admitted
// under no quota and accounted to nobody, so it is refused there.
func TestWorkloadRefusedInStructuralNamespaces(t *testing.T) {
	validator := newValidator(t)

	for _, namespace := range []string{tenantNs, projectNs} {
		t.Run(namespace, func(t *testing.T) {
			resp := validator.Handle(context.Background(), deploymentRequest(t, namespace, "web"))
			if resp.Allowed {
				t.Fatalf("a deployment in %s was admitted", namespace)
			}
			if resp.Result == nil || resp.Result.Message == "" {
				t.Fatalf("the refusal carried no message: %+v", resp.Result)
			}
		})
	}
}

// A space is where a workload belongs, and every other namespace the platform
// does not own as a node keeps working exactly as before.
func TestWorkloadAllowedElsewhere(t *testing.T) {
	validator := newValidator(t)

	for _, namespace := range []string{spaceNs, sandboxNs, "hand-built", "does-not-exist"} {
		t.Run(namespace, func(t *testing.T) {
			if resp := validator.Handle(context.Background(), deploymentRequest(t, namespace, "web")); !resp.Allowed {
				t.Fatalf("a deployment in %s was refused: %v", namespace, resp.Result)
			}
		})
	}
}

// The rule is about workloads, not about everything: a structural namespace's
// own configuration objects have to keep working, because the platform writes
// some of them there.
func TestConfigurationAllowedInStructuralNamespaces(t *testing.T) {
	validator := newValidator(t)

	for _, namespace := range []string{tenantNs, projectNs} {
		t.Run(namespace, func(t *testing.T) {
			if resp := validator.Handle(context.Background(), configMapRequest(t, namespace, "app-config")); !resp.Allowed {
				t.Fatalf("a configmap in %s was refused: %v", namespace, resp.Result)
			}
		})
	}
}

// Deleting something already in a structural namespace is how it is cleaned up,
// and a delete carries nothing to place.
func TestDeleteAllowedInStructuralNamespaces(t *testing.T) {
	validator := newValidator(t)

	req := deploymentRequest(t, tenantNs, "web")
	req.Operation = admissionv1.Delete
	req.Object = runtime.RawExtension{}
	if resp := validator.Handle(context.Background(), req); !resp.Allowed {
		t.Fatalf("a delete in %s was refused: %v", tenantNs, resp.Result)
	}
}

// Only the level decides. The name convention is not consulted, because a user's
// space may begin with the platform's prefix and refusing that would refuse a
// legitimate space.
func TestTreeNodeOfReadsTheLevel(t *testing.T) {
	for _, tt := range []struct {
		name     string
		ns       *corev1.Namespace
		wantRole string
		wantOK   bool
	}{
		{"a tenant's own namespace", structuralNamespace("kubecube-tenant-t1", ownership.TenantLabels("t1")), "tenant", true},
		{"a project's own namespace", structuralNamespace("kubecube-project-p1", ownership.ProjectLabels("t1", "p1")), "project", true},
		{"a space", structuralNamespace("space-a", ownership.SpaceLabels("t1", "p1")), "", false},
		{"a sandbox", structuralNamespace("sandbox-uid-1", ownership.SandboxLabels("t1", "p1")), "", false},
		{"an unowned namespace", structuralNamespace("hand-built", nil), "", false},
		{"a namespace named like a project but unlabelled", structuralNamespace("kubecube-project-p1", nil), "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			role, ok := treeNodeOf(tt.ns)
			if role != tt.wantRole || ok != tt.wantOK {
				t.Fatalf("treeNodeOf(%s) = %q/%v, want %q/%v", tt.ns.Name, role, ok, tt.wantRole, tt.wantOK)
			}
		})
	}
}

// The kind set is the workloads a quota governs plus the controllers above them,
// and it deliberately leaves configuration objects out.
func TestWorkloadKinds(t *testing.T) {
	want := map[string]bool{
		"apps/Deployment": true, "apps/StatefulSet": true, "apps/DaemonSet": true,
		"apps/ReplicaSet": true, "batch/Job": true, "batch/CronJob": true,
		"/Pod": true, "/ReplicationController": true,
		"v1/ConfigMap": false, "v1/Secret": false, "v1/Service": false,
		"networking.k8s.io/NetworkPolicy":          false,
		"monitoring.coreos.com/AlertmanagerConfig": false,
		"v1/LimitRange":                            false, "v1/ResourceQuota": false,
	}
	for kind, expected := range want {
		_, got := workloadKinds[kind]
		if got != expected {
			t.Errorf("workloadKinds[%q] = %v, want %v", kind, got, expected)
		}
	}
}

var _ client.Object = (*corev1.Namespace)(nil)
