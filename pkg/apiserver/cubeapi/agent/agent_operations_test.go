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

package agent

import (
	"context"
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

func sandboxOperationSession(tools ...appv1.ToolName) *appv1.AgentSession {
	session := readySession()
	session.Spec.Mode = appv1.SessionModeSandbox
	session.Spec.Tools = tools
	return session
}

// A class-wide list grant reaches every matching Deployment in its namespace
// while an exact object grant reaches only the named one.
func TestAgentSurfaceListFiltersThroughTheOperationDecision(t *testing.T) {
	startPlatform(t, nil, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "web"}),
		unstructuredObject("apps/v1", "Deployment", testNamespace, "other", map[string]string{"app": "other"}),
	))
	resolver := permission.Set{Grants: []permission.Grant{{
		Name:       "list-web-only",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationList},
		Scope: permission.Scope{
			Namespaces: []string{testNamespace},
			Objects:    []appv1.TargetObject{{Namespace: testNamespace, APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}},
		},
	}}}
	router := newSurfaceRouter(sandboxOperationSession(appv1.ToolListResources), resolver)
	recorder := perform(router, http.MethodGet,
		agentapi.Resources()+"?namespace="+testNamespace+"&apiVersion=apps%2Fv1&kind=Deployment", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("list resources = %d: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Items []map[string]interface{} `json:"items"`
		Total int                      `json:"total"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Total != 1 || len(answer.Items) != 1 || answer.Items[0]["name"] != "web" {
		t.Fatalf("the filtered list = %+v, want only Deployment web", answer)
	}
}

// A direct apply and delete require the direct execution mode and touch only
// the target the operation grant reaches.
func TestAgentSurfaceDirectApplyAndDelete(t *testing.T) {
	startPlatform(t, nil, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "web"}),
	))
	resolver := permission.Set{Grants: []permission.Grant{{
		Name:       "deployment-admin",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationDelete},
		Execution:  appv1.ExecutionDirect,
		Scope:      permission.Scope{Namespaces: []string{testNamespace}, Kinds: []schema.GroupVersionKind{{Group: "apps", Version: "v1", Kind: "Deployment"}}},
	}}}
	session := sandboxOperationSession(appv1.ToolResourceApply, appv1.ToolResourceDelete)
	router := newSurfaceRouter(session, resolver)

	body := []byte(`{"manifest":{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","labels":{"app":"web"}},"spec":{"replicas":2}}}`)
	recorder := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/web?apiVersion=apps%2Fv1", "", body)
	if recorder.Code != http.StatusOK {
		t.Fatalf("apply = %d: %s", recorder.Code, recorder.Body.String())
	}
	deleted := perform(router, http.MethodDelete,
		agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/web?apiVersion=apps%2Fv1", "", nil)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete = %d: %s", deleted.Code, deleted.Body.String())
	}
}

// Exec needs only the exec operation on the exact Pod. Its constraints are
// enforced before the member exec path runs, and its answer never carries a
// manifest.
func TestAgentSurfaceExecConstraintsDoNotRequireGetYAML(t *testing.T) {
	pod := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]interface{}{
			"name":      "web-0",
			"namespace": testNamespace,
			"uid":       "pod-uid",
		},
		"spec": map[string]interface{}{
			"containers": []interface{}{map[string]interface{}{"name": "app", "image": "busybox"}},
		},
	}}
	startPlatform(t, nil, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(pod))
	resolver := permission.Set{Grants: []permission.Grant{{
		Name:       "exec-only",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationExec},
		Execution:  appv1.ExecutionDirect,
		Scope:      permission.Scope{Namespaces: []string{testNamespace}, Objects: []appv1.TargetObject{{Namespace: testNamespace, APIVersion: "v1", Kind: "Pod", Name: "web-0", UID: "pod-uid"}}},
		Constraints: appv1.PermissionConstraints{Exec: &appv1.ExecConstraint{
			Containers: []string{"app"},
			Commands:   []string{"echo"},
			Timeout:    &metav1.Duration{Duration: 10_000_000_000},
		}},
	}}}
	session := sandboxOperationSession(appv1.ToolPodExec)
	router := newSurfaceRouter(session, resolver)

	previous := runPodExec
	var gotNamespace, gotName, gotContainer string
	var gotCommand []string
	runPodExec = func(_ context.Context, _ *memberAccess, namespace, name, container string, command []string) (podExecResult, error) {
		gotNamespace, gotName, gotContainer, gotCommand = namespace, name, container, command
		return podExecResult{Stdout: "ok\n"}, nil
	}
	t.Cleanup(func() { runPodExec = previous })

	recorder := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Pod/web-0/exec?apiVersion=v1", "",
		[]byte(`{"container":"app","command":["echo","ok"]}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("exec = %d: %s", recorder.Code, recorder.Body.String())
	}
	if gotNamespace != testNamespace || gotName != "web-0" || gotContainer != "app" || len(gotCommand) != 2 {
		t.Fatalf("exec ran with %s/%s/%s %v", gotNamespace, gotName, gotContainer, gotCommand)
	}

	denied := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Pod/web-0/exec?apiVersion=v1", "",
		[]byte(`{"container":"app","command":["rm","-rf","/"]}`))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("a command outside the constraint = %d, want 403: %s", denied.Code, denied.Body.String())
	}
}
