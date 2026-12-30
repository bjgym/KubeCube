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

package agentwrite

import (
	"context"
	"encoding/json"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	testNamespace   = "kubecube-agent-sess-1"
	testOtherSpace  = "demo-space1"
	testSessionUID  = "session-uid-1"
	testSandboxName = "sandbox-uid-1"
)

func newValidator(t *testing.T, objects ...client.Object) *Validator {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("cannot register the core types: %v", err)
	}
	return NewValidator(fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build())
}

func sandboxNamespace() *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: testNamespace,
		UID:  "namespace-uid",
		Labels: map[string]string{
			resourcegroup.SandboxLabel: testSessionUID,
		},
	}}
}

func plainNamespace() *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testOtherSpace}}
}

func raw(t *testing.T, object map[string]interface{}) runtime.RawExtension {
	t.Helper()
	encoded, err := json.Marshal(object)
	if err != nil {
		t.Fatalf("cannot encode the object: %v", err)
	}
	return runtime.RawExtension{Raw: encoded}
}

// configMap builds one object an agent might write.
func configMap(namespace, name string, labels map[string]string) map[string]interface{} {
	metadata := map[string]interface{}{"name": name}
	if namespace != "" {
		metadata["namespace"] = namespace
	}
	if labels != nil {
		metadata["labels"] = labels
	}
	return map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   metadata,
	}
}

func request(t *testing.T, operation admissionv1.Operation, namespace string, groups []string, oldObject, newObject map[string]interface{}) admission.Request {
	t.Helper()

	req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation: operation,
		Namespace: namespace,
		Name:      "smoke",
		Kind:      metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"},
		Resource:  metav1.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"},
		UserInfo:  authenticationv1.UserInfo{Username: "alice", Groups: groups},
	}}
	if oldObject != nil {
		req.OldObject = raw(t, oldObject)
	}
	if newObject != nil {
		req.Object = raw(t, newObject)
	}
	return req
}

func agentGroups(sessionUID string) []string {
	return []string{constants.AgentGroupPrefix + sessionUID}
}

// A request that is not an agent's is not this webhook's business: the cluster's
// ordinary traffic must go through untouched.
func TestRequestWithoutTheAgentGroupIsAllowed(t *testing.T) {
	validator := newValidator(t, plainNamespace(), sandboxNamespace())

	resp := validator.Handle(context.Background(), request(t, admissionv1.Create, testOtherSpace,
		[]string{"system:authenticated"}, nil, configMap(testOtherSpace, "smoke", nil)))
	if !resp.Allowed {
		t.Fatalf("a request with no agent group was denied: %v", resp.Result)
	}
}

// A cluster-scoped write has no namespace, so it has no sandbox.
func TestClusterScopedWriteIsDenied(t *testing.T) {
	validator := newValidator(t, sandboxNamespace())

	object := configMap("", "agent-cluster-role", nil)
	object["kind"] = "ClusterRole"
	object["apiVersion"] = "rbac.authorization.k8s.io/v1"

	resp := validator.Handle(context.Background(), request(t, admissionv1.Create, "",
		agentGroups(testSessionUID), nil, object))
	if resp.Allowed {
		t.Fatal("a cluster-scoped write by an agent session was allowed")
	}
}

// A write into a namespace that is not a sandbox at all is refused, and the
// reason says which of the two mistakes was made.
func TestWriteIntoANonSandboxNamespaceIsDenied(t *testing.T) {
	validator := newValidator(t, plainNamespace())

	resp := validator.Handle(context.Background(), request(t, admissionv1.Create, testOtherSpace,
		agentGroups(testSessionUID), nil, configMap(testOtherSpace, "smoke", nil)))
	if resp.Allowed {
		t.Fatal("a write into a non-sandbox namespace was allowed")
	}
	if resp.Result == nil || resp.Result.Message == "" {
		t.Fatal("the refusal says nothing about why")
	}
}

// Another session's sandbox is refused with the session it belongs to.
func TestWriteIntoAnotherSessionsSandboxIsDenied(t *testing.T) {
	validator := newValidator(t, sandboxNamespace())

	resp := validator.Handle(context.Background(), request(t, admissionv1.Create, testNamespace,
		agentGroups("another-session"), nil, configMap(testNamespace, "smoke", nil)))
	if resp.Allowed {
		t.Fatal("a write into another session's sandbox was allowed")
	}
	if resp.Result == nil || resp.Result.Message == "" {
		t.Fatal("the refusal does not name the session the sandbox belongs to")
	}
}

// A write inside the session's own sandbox is allowed.
func TestWriteInsideTheSessionsOwnSandboxIsAllowed(t *testing.T) {
	validator := newValidator(t, sandboxNamespace())

	resp := validator.Handle(context.Background(), request(t, admissionv1.Update, testNamespace,
		agentGroups(testSessionUID),
		configMap(testNamespace, "smoke", map[string]string{"app": "shop"}),
		configMap(testNamespace, "smoke", map[string]string{"app": "shop", "revision": "2"})))
	if !resp.Allowed {
		t.Fatalf("a write inside the session's own sandbox was denied: %v", resp.Result)
	}
}

// Declaring membership is a person's act: an agent cannot put an object into a
// group, nor take one out.
func TestChangingTheGroupLabelIsDenied(t *testing.T) {
	validator := newValidator(t, sandboxNamespace())

	resp := validator.Handle(context.Background(), request(t, admissionv1.Update, testNamespace,
		agentGroups(testSessionUID),
		configMap(testNamespace, "smoke", nil),
		configMap(testNamespace, "smoke", map[string]string{resourcegroup.Label: "group-uid-1"})))
	if resp.Allowed {
		t.Fatal("an agent declared group membership")
	}

	resp = validator.Handle(context.Background(), request(t, admissionv1.Update, testNamespace,
		agentGroups(testSessionUID),
		configMap(testNamespace, "smoke", map[string]string{resourcegroup.Label: "group-uid-1"}),
		configMap(testNamespace, "smoke", nil)))
	if resp.Allowed {
		t.Fatal("an agent removed group membership")
	}
}

// The verb a denial is about comes from the admission operation.
func TestVerbOfMapsTheOperation(t *testing.T) {
	for operation, want := range map[admissionv1.Operation]resourcegroup.Verb{
		admissionv1.Create: resourcegroup.VerbCreate,
		admissionv1.Update: resourcegroup.VerbUpdate,
		admissionv1.Delete: resourcegroup.VerbDelete,
	} {
		if got := verbOf(operation); got != want {
			t.Errorf("verbOf(%q) = %q, want %q", operation, got, want)
		}
	}
}

// A deletion is allowed inside the sandbox: the rule is about declaring
// membership, and a delete declares nothing.
func TestDeleteInsideTheSandboxIsAllowed(t *testing.T) {
	validator := newValidator(t, sandboxNamespace())

	resp := validator.Handle(context.Background(), request(t, admissionv1.Delete, testNamespace,
		agentGroups(testSessionUID), configMap(testNamespace, "smoke", nil), nil))
	if !resp.Allowed {
		t.Fatalf("a delete inside the sandbox was denied: %v", resp.Result)
	}
}

// A create into a namespace that does not exist is refused rather than
// errored: the namespace is the evidence the write is in a sandbox.
func TestWriteIntoAMissingNamespaceIsDenied(t *testing.T) {
	validator := newValidator(t)

	resp := validator.Handle(context.Background(), request(t, admissionv1.Create, "no-such-namespace",
		agentGroups(testSessionUID), nil, configMap("no-such-namespace", "smoke", nil)))
	if resp.Allowed {
		t.Fatal("a write into a missing namespace was allowed")
	}
}

func TestDirectResourceWrites(t *testing.T) {
	v := newValidator(t, plainNamespace(), sandboxNamespace())
	object := func(group string) map[string]interface{} {
		return configMap(testOtherSpace, "smoke", map[string]string{resourcegroup.Label: group})
	}
	for _, tc := range []struct {
		name, group   string
		op            admissionv1.Operation
		before, after map[string]interface{}
		allowed       bool
	}{
		{"create", "", admissionv1.Create, nil, object(""), true},
		{"bound group create", "a", admissionv1.Create, nil, object("a"), true},
		{"wrong group", "a", admissionv1.Create, nil, object("b"), false},
		{"arbitrary group", "", admissionv1.Create, nil, object("a"), false},
		{"update", "", admissionv1.Update, object("a"), object("a"), true},
		{"move", "", admissionv1.Update, object("a"), object("b"), false},
		{"remove", "a", admissionv1.Update, object("a"), object(""), false},
		{"delete", "a", admissionv1.Delete, object("a"), nil, true},
	} {
		req := request(t, tc.op, testOtherSpace, agentGroups(testSessionUID+":direct:"+tc.group), tc.before, tc.after)
		if r := v.Handle(context.Background(), req); r.Allowed != tc.allowed {
			t.Errorf("%s: allowed=%v, result=%v", tc.name, r.Allowed, r.Result)
		}
	}
	for _, ns := range []string{testNamespace, "", "missing"} {
		req := request(t, admissionv1.Create, ns, agentGroups(testSessionUID+":direct:"), nil, object(""))
		if v.Handle(context.Background(), req).Allowed {
			t.Errorf("direct write into %q allowed", ns)
		}
	}
}
