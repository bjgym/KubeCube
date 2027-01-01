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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	auditdef "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

func ordinaryOperationSession(tools ...appv1.ToolName) *appv1.AgentSession {
	session := readySession()
	enabled := false
	session.Spec.Sandbox.Enabled = &enabled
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
	router := newSurfaceRouter(ordinaryOperationSession(appv1.ToolListResources), resolver)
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

// A direct delete executes when the session pre-approves the kind and the owner
// holds the live verb. A direct apply is different: comparing the live object
// with the manifest finds effects the closed operation catalogue cannot
// describe, so the shared predicate requires a change request and the write is
// refused with the pinned target on the audit chain.
func TestAgentSurfaceExplicitDenyAndDirectDelete(t *testing.T) {
	directOperationPlatform(t,
		deploymentWithReplicas("web", 2, "web-uid", "42"),
	)
	allowDirectWrites(t, "patch", "delete", "create")
	resolver := permission.Set{Grants: []permission.Grant{{
		Name:       "deployment-admin",
		UID:        "perm-allow-uid",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationDelete},
		Execution:  appv1.ExecutionDirect,
		Scope:      permission.Scope{Namespaces: []string{testNamespace}, Kinds: []schema.GroupVersionKind{{Group: "apps", Version: "v1", Kind: "Deployment"}}},
	}}}
	session := preApprovedOperationSession("Deployment")
	session.Spec.Approval.KindRules = append(session.Spec.Approval.KindRules, appv1.KindApprovalRule{Kind: "Deployment", Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationUpdate}, Action: appv1.ApprovalActionDeny})
	capture, chains := captureAuditChains()
	router := newSurfaceRouter(session, resolver, capture)

	body := []byte(`{"manifest":{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web","labels":{"app":"web"}},"spec":{"replicas":2}}}`)
	recorder := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/web?apiVersion=apps%2Fv1", "", body)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("apply = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	if len(*chains) != 1 || (*chains)[0].Target == nil || (*chains)[0].Target.Name != "web" ||
		(*chains)[0].PermissionUID != "perm-allow-uid" || (*chains)[0].PermissionGrant != "deployment-admin" {
		t.Fatalf("apply refusal chain = %+v, want the pinned target and matched grant", *chains)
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
	startPlatform(t, nil, []client.Object{
		modTestNamespaceObject(testNamespace, modTestTenant, modTestProject, appv1.EnvironmentDev),
	})
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(pod))
	allowDirectWrites(t, "create")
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
	session := preApprovedOperationSession("Pod")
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

// An exec that still needs a person may enter the approval flow, but the
// authorization decision alone is not permission to run. Without an approved
// ModificationRequest the call is refused before the member exec starts.
func TestAgentSurfaceExecManualDecisionNeedsApprovedRequest(t *testing.T) {
	directOperationPlatform(t, podWithIdentity("web-0", "pod-uid", "44"))
	allowDirectWrites(t, "create")
	resolver := stubResolver{decision: permission.Decision{
		Outcome: permission.OutcomeApprovalRequired,
		Reason:  "the resource group requires a person to approve exec",
	}}
	router := newSurfaceRouter(preApprovedOperationSession("Pod"), resolver)

	previous := runPodExec
	executed := false
	runPodExec = func(context.Context, *memberAccess, string, string, string, []string) (podExecResult, error) {
		executed = true
		return podExecResult{Stdout: "ok\n"}, nil
	}
	t.Cleanup(func() { runPodExec = previous })

	recorder := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Pod/web-0/exec?apiVersion=v1", "",
		[]byte(`{"container":"app","command":["echo","ok"]}`))
	// The fake pivot does not implement status updates. The pending request
	// must already exist, and failure to persist its status must stop exec.
	cli, err := pivot()
	if err != nil {
		t.Fatal(err)
	}
	var requests appv1.ModificationRequestList
	if err := cli.Direct().List(context.Background(), &requests); err != nil || len(requests.Items) != 1 || requests.Items[0].Spec.Operation.Tool != appv1.ToolPodExec {
		t.Fatalf("expected one exec approval request: %v, %v", requests.Items, err)
	}
	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), "modification request") {
		t.Fatalf("exec = %d: %s", recorder.Code, recorder.Body.String())
	}
	if executed {
		t.Fatal("exec ran without an approved request")
	}
}

// captureAuditChains records the audit chain each routed call attached, after
// the handler has finished and while the gin context still holds it.
func captureAuditChains() (gin.HandlerFunc, *[]auditdef.Chain) {
	chains := &[]auditdef.Chain{}
	return func(c *gin.Context) {
		c.Next()
		*chains = append(*chains, auditdef.ChainFrom(c))
	}, chains
}

func objectWithIdentity(object *unstructured.Unstructured, uid, resourceVersion string) *unstructured.Unstructured {
	object.SetUID(types.UID(uid))
	object.SetResourceVersion(resourceVersion)
	return object
}

// deploymentWithReplicas is a member Deployment the approval fixtures can
// compare against a desired manifest: a known field change is a complete
// impact, so the shared approval predicate decides it instead of the
// change-request fallback for unknown effects.
func deploymentWithReplicas(name string, replicas int64, uid, resourceVersion string) *unstructured.Unstructured {
	object := objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, name, map[string]string{"app": "web"}), uid, resourceVersion)
	if err := unstructured.SetNestedField(object.Object, replicas, "spec", "replicas"); err != nil {
		panic(err)
	}
	return object
}

// directOperationPlatform seeds the tenancy facts a direct write now reads: the
// target namespace must resolve to a real tenant or project before the shared
// approval predicate can decide anything.
func directOperationPlatform(t *testing.T, memberObjects ...*unstructured.Unstructured) {
	t.Helper()
	startPlatform(t, nil, []client.Object{
		modTestNamespaceObject(testNamespace, modTestTenant, modTestProject, appv1.EnvironmentDev),
	})
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(memberObjects...))
}

// preApprovedOperationSession is an ordinary session that states its own pre-approval
// for the named kinds. A session without such a rule has no permissive shortcut
// and falls back to the platform default.
func preApprovedOperationSession(kinds ...string) *appv1.AgentSession {
	session := ordinaryOperationSession(appv1.ToolResourceApply, appv1.ToolResourceDelete, appv1.ToolPodExec)
	rules := make([]appv1.KindApprovalRule, 0, len(kinds))
	for _, kind := range kinds {
		rules = append(rules, appv1.KindApprovalRule{Kind: kind, Action: appv1.ApprovalActionAuto})
	}
	session.Spec.Approval = &appv1.SessionApproval{KindRules: rules}
	return session
}

func allowDirectWrites(t *testing.T, verbs ...string) {
	t.Helper()
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		if user != testUser || namespace != testNamespace {
			return false
		}
		for _, allowed := range verbs {
			if verb == allowed {
				return true
			}
		}
		return false
	})
}

func podWithIdentity(name, uid, resourceVersion string) *unstructured.Unstructured {
	pod := objectWithIdentity(unstructuredObject("v1", "Pod", testNamespace, name, nil), uid, resourceVersion)
	if err := unstructured.SetNestedSlice(pod.Object, []interface{}{
		map[string]interface{}{"name": "app", "image": "busybox"},
	}, "spec", "containers"); err != nil {
		panic(err)
	}
	return pod
}

// Each direct operation carries the matched grant and pinned target.
func TestDirectOperationsAttachTheAuditChain(t *testing.T) {
	directOperationPlatform(t,
		deploymentWithReplicas("web", 2, "web-uid", "42"),
		objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, "worker", map[string]string{"app": "worker"}), "worker-uid", "43"),
		podWithIdentity("web-0", "pod-uid", "44"),
	)
	allowDirectWrites(t, "patch", "delete", "create")

	previousExec := runPodExec
	runPodExec = func(context.Context, *memberAccess, string, string, string, []string) (podExecResult, error) {
		return podExecResult{Stdout: "ok\n"}, nil
	}
	t.Cleanup(func() { runPodExec = previousExec })

	resolver := stubResolver{decision: permission.Decision{
		Allowed:  true,
		Grant:    "direct-allow",
		GrantUID: "perm-allow-uid",
	}}
	capture, chains := captureAuditChains()
	router := newSurfaceRouter(preApprovedOperationSession("Deployment", "Pod"), resolver, capture)

	applied := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/web?apiVersion=apps%2Fv1", "",
		[]byte(`{"manifest":{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"replicas":3}}}`))
	if applied.Code != http.StatusOK {
		t.Fatalf("apply = %d: %s", applied.Code, applied.Body.String())
	}
	deleted := perform(router, http.MethodDelete,
		agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/worker?apiVersion=apps%2Fv1", "", nil)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete = %d: %s", deleted.Code, deleted.Body.String())
	}
	executed := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Pod/web-0/exec?apiVersion=v1", "",
		[]byte(`{"container":"app","command":["echo","ok"]}`))
	if executed.Code != http.StatusOK {
		t.Fatalf("exec = %d: %s", executed.Code, executed.Body.String())
	}

	if len(*chains) != 3 {
		t.Fatalf("captured %d audit chains, want one per direct operation", len(*chains))
	}
	want := []struct {
		tool                            appv1.ToolName
		operation                       appv1.PermissionOperation
		apiVersion, kind, name, uid, rv string
	}{
		{appv1.ToolResourceApply, appv1.OperationApply, "apps/v1", "Deployment", "web", "web-uid", "42"},
		{appv1.ToolResourceDelete, appv1.OperationDelete, "apps/v1", "Deployment", "worker", "worker-uid", "43"},
		{appv1.ToolPodExec, appv1.OperationExec, "v1", "Pod", "web-0", "pod-uid", "44"},
	}
	for i, expected := range want {
		chain := (*chains)[i]
		if chain.Tool != string(expected.tool) {
			t.Errorf("call %d tool = %q, want %q", i, chain.Tool, expected.tool)
		}
		if chain.PermissionUID != "perm-allow-uid" || chain.PermissionGrant != "direct-allow" {
			t.Errorf("call %d permission = uid %q grant %q, want the matched grant", i, chain.PermissionUID, chain.PermissionGrant)
		}
		if chain.Target == nil {
			t.Fatalf("call %d attached no audit target", i)
		}
		if chain.Target.Cluster != testCluster || chain.Target.APIVersion != expected.apiVersion ||
			chain.Target.Kind != expected.kind || chain.Target.Namespace != testNamespace ||
			chain.Target.Name != expected.name || chain.Target.UID != expected.uid ||
			chain.Target.ResourceVersion != expected.rv {
			t.Errorf("call %d target = %+v, want the pinned %s/%s", i, chain.Target, expected.kind, expected.name)
		}
		details, ok := chain.Details.(operationAuditDetails)
		if !ok || details.Operation != string(expected.operation) {
			t.Errorf("call %d details = %#v, want the operation %q", i, chain.Details, expected.operation)
		}
	}
}

// A refused direct operation carries the refusing grant's UID and name, the
// target it was refused for and the actionable hint.
func TestDeniedDirectOperationAttachesTheAuditChain(t *testing.T) {
	startPlatform(t, nil, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "web"}), "web-uid", "42"),
	))

	resolver := stubResolver{decision: permission.Decision{
		Allowed:  false,
		Reason:   "the authorization direct-deny refuses this object",
		Grant:    "direct-deny",
		GrantUID: "perm-deny-uid",
		Hint:     true,
	}}
	capture, chains := captureAuditChains()
	router := newSurfaceRouter(ordinaryOperationSession(appv1.ToolResourceApply), resolver, capture)

	recorder := perform(router, http.MethodPost,
		agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/web?apiVersion=apps%2Fv1", "",
		[]byte(`{"manifest":{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"replicas":2}}}`))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("apply = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	if len(*chains) != 1 {
		t.Fatalf("captured %d audit chains, want one", len(*chains))
	}
	chain := (*chains)[0]
	if chain.Tool != string(appv1.ToolResourceApply) ||
		chain.PermissionUID != "perm-deny-uid" || chain.PermissionGrant != "direct-deny" {
		t.Errorf("chain = tool %q permission uid %q grant %q, want the refusing grant", chain.Tool, chain.PermissionUID, chain.PermissionGrant)
	}
	if chain.Target == nil || chain.Target.UID != "web-uid" || chain.Target.ResourceVersion != "42" ||
		chain.Target.Cluster != testCluster || chain.Target.Namespace != testNamespace || chain.Target.Name != "web" {
		t.Errorf("chain target = %+v, want the pinned refused object", chain.Target)
	}
	details, ok := chain.Details.(operationAuditDetails)
	if !ok || details.Operation != string(appv1.OperationApply) || !details.Hint {
		t.Errorf("chain details = %#v, want operation apply with the hint", chain.Details)
	}
}

// The read decision funnel attaches the matched permission and the exact object
// for an allowed read and for a refusal alike.
func TestGetResourceAttachesTheAuditChain(t *testing.T) {
	setup := func(t *testing.T) {
		t.Helper()
		startPlatform(t, nil, nil)
		withMemberMapper(t, memberMapper())
		withMemberReads(t, newFakeDynamic(
			objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "web"}), "web-uid", "42"),
		))
	}

	t.Run("allowed", func(t *testing.T) {
		setup(t)
		capture, chains := captureAuditChains()
		router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{
			Allowed:  true,
			Grant:    "read-allow",
			GrantUID: "perm-read-uid",
		}}, capture)
		recorder := perform(router, http.MethodGet,
			agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/web?apiVersion=apps%2Fv1", "", nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET deployment = %d: %s", recorder.Code, recorder.Body.String())
		}
		if len(*chains) != 1 {
			t.Fatalf("captured %d audit chains, want one", len(*chains))
		}
		chain := (*chains)[0]
		if chain.Tool != string(appv1.ToolGetResource) ||
			chain.PermissionUID != "perm-read-uid" || chain.PermissionGrant != "read-allow" {
			t.Errorf("chain = tool %q permission uid %q grant %q, want the matched read grant", chain.Tool, chain.PermissionUID, chain.PermissionGrant)
		}
		if chain.Target == nil || chain.Target.Cluster != testCluster ||
			chain.Target.APIVersion != "apps/v1" || chain.Target.Kind != "Deployment" ||
			chain.Target.Namespace != testNamespace || chain.Target.Name != "web" ||
			chain.Target.UID != "web-uid" || chain.Target.ResourceVersion != "42" {
			t.Errorf("chain target = %+v, want the exact deployment", chain.Target)
		}
		details, ok := chain.Details.(operationAuditDetails)
		if !ok || details.Operation != string(appv1.OperationGet) {
			t.Errorf("chain details = %#v, want operation get", chain.Details)
		}
	})

	t.Run("denied", func(t *testing.T) {
		setup(t)
		capture, chains := captureAuditChains()
		router := newSurfaceRouter(readySession(), stubResolver{decision: permission.Decision{
			Allowed:  false,
			Reason:   "the authorization read-deny refuses this object",
			Grant:    "read-deny",
			GrantUID: "perm-deny-uid",
			Hint:     true,
		}}, capture)
		recorder := perform(router, http.MethodGet,
			agentapi.Prefix+"/resources/"+testNamespace+"/Deployment/web?apiVersion=apps%2Fv1", "", nil)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("GET deployment = %d, want 403: %s", recorder.Code, recorder.Body.String())
		}
		if len(*chains) != 1 {
			t.Fatalf("captured %d audit chains, want one", len(*chains))
		}
		chain := (*chains)[0]
		if chain.Tool != string(appv1.ToolGetResource) ||
			chain.PermissionUID != "perm-deny-uid" || chain.PermissionGrant != "read-deny" {
			t.Errorf("chain = tool %q permission uid %q grant %q, want the refusing grant", chain.Tool, chain.PermissionUID, chain.PermissionGrant)
		}
		if chain.Target == nil || chain.Target.UID != "web-uid" || chain.Target.ResourceVersion != "42" {
			t.Errorf("chain target = %+v, want the refused object", chain.Target)
		}
		details, ok := chain.Details.(operationAuditDetails)
		if !ok || details.Operation != string(appv1.OperationGet) || !details.Hint {
			t.Errorf("chain details = %#v, want operation get with the hint", chain.Details)
		}
	})
}

// A filtered list records the grant that matched an allowed object and a coarse
// target rather than any single object's identity.
func TestListResourcesAttachesTheMatchedGrant(t *testing.T) {
	startPlatform(t, nil, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "web"}), "web-uid", "42"),
		objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, "other", map[string]string{"app": "other"}), "other-uid", "43"),
	))
	resolver := permission.Set{Grants: []permission.Grant{{
		Name:       "list-web-only",
		UID:        "list-grant-uid",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationList},
		Scope: permission.Scope{
			Namespaces: []string{testNamespace},
			Objects:    []appv1.TargetObject{{Namespace: testNamespace, APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}},
		},
	}}}
	capture, chains := captureAuditChains()
	router := newSurfaceRouter(ordinaryOperationSession(appv1.ToolListResources), resolver, capture)
	recorder := perform(router, http.MethodGet,
		agentapi.Resources()+"?namespace="+testNamespace+"&apiVersion=apps%2Fv1&kind=Deployment", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("list resources = %d: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Total int `json:"total"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Total != 1 {
		t.Fatalf("list total = %d, want only the granted object", answer.Total)
	}
	if len(*chains) != 1 {
		t.Fatalf("captured %d audit chains, want one", len(*chains))
	}
	chain := (*chains)[0]
	if chain.Tool != string(appv1.ToolListResources) ||
		chain.PermissionUID != "list-grant-uid" || chain.PermissionGrant != "list-web-only" {
		t.Errorf("chain = tool %q permission uid %q grant %q, want the grant that allowed the listed object", chain.Tool, chain.PermissionUID, chain.PermissionGrant)
	}
	if chain.Target == nil || chain.Target.Cluster != testCluster ||
		chain.Target.APIVersion != "apps/v1" || chain.Target.Kind != "Deployment" ||
		chain.Target.Namespace != testNamespace {
		t.Errorf("chain target = %+v, want the coarse list target", chain.Target)
	}
	if chain.Target.Name != "" || chain.Target.UID != "" || chain.Target.ResourceVersion != "" {
		t.Errorf("chain target = %+v, want no single object identity on a list", chain.Target)
	}
	details, ok := chain.Details.(operationAuditDetails)
	if !ok || details.Operation != string(appv1.OperationList) {
		t.Errorf("chain details = %#v, want operation list", chain.Details)
	}
}

// When no listed object was reachable, the record carries the grant that refused
// them and the same coarse target, without listing object content.
func TestListResourcesWithNoAllowedObjectRecordsTheDenyingGrant(t *testing.T) {
	startPlatform(t, nil, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "web"}), "web-uid", "42"),
		objectWithIdentity(unstructuredObject("apps/v1", "Deployment", testNamespace, "other", map[string]string{"app": "other"}), "other-uid", "43"),
	))
	resolver := permission.Set{Grants: []permission.Grant{{
		Name:       "list-deny",
		UID:        "list-deny-uid",
		Effect:     appv1.PermissionEffectDeny,
		Operations: []appv1.PermissionOperation{appv1.OperationList},
		Scope:      permission.Scope{Namespaces: []string{testNamespace}},
	}}}
	capture, chains := captureAuditChains()
	router := newSurfaceRouter(ordinaryOperationSession(appv1.ToolListResources), resolver, capture)
	recorder := perform(router, http.MethodGet,
		agentapi.Resources()+"?namespace="+testNamespace+"&apiVersion=apps%2Fv1&kind=Deployment", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("list resources = %d: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Total int `json:"total"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Total != 0 {
		t.Fatalf("list total = %d, want none reachable under the deny", answer.Total)
	}
	if len(*chains) != 1 {
		t.Fatalf("captured %d audit chains, want one", len(*chains))
	}
	chain := (*chains)[0]
	if chain.PermissionUID != "list-deny-uid" || chain.PermissionGrant != "list-deny" {
		t.Errorf("chain permission = uid %q grant %q, want the refusing grant", chain.PermissionUID, chain.PermissionGrant)
	}
	if chain.Target == nil || chain.Target.Kind != "Deployment" || chain.Target.Namespace != testNamespace || chain.Target.Name != "" {
		t.Errorf("chain target = %+v, want the coarse list target", chain.Target)
	}
}

// Exercise the same pending request, consent endpoint and member object as the
// original call. The request must never persist the manifest.
func TestResourceWriteApproval(t *testing.T) {
	for _, tc := range []struct {
		name        string
		create, del bool
		action      appv1.ApprovalAction
		consent     string
		wantWrite   bool
	}{
		{"create", true, false, appv1.ApprovalActionManual, "approve", true},
		{"update", false, false, appv1.ApprovalActionManual, "approve", true},
		{"delete", false, true, appv1.ApprovalActionManual, "approve", true},
		{"inherited", false, true, "", "reject", false},
		{"group manual", false, true, appv1.ApprovalActionAuto, "approve", true},
		{"custom", false, false, appv1.ApprovalActionManual, "approve", true},
		{"rejected", false, false, appv1.ApprovalActionManual, "reject", false},
		{"replaced", false, true, appv1.ApprovalActionManual, "replace", false},
		{"auto", false, false, appv1.ApprovalActionAuto, "", true},
		{"denied", false, false, appv1.ApprovalActionDeny, "", false},
		{"change", true, false, appv1.ApprovalActionChangeRequest, "approve", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := modTestSession()
			s.Spec.Sandbox = appv1.SandboxSpec{}
			s.Spec.Tools = []appv1.ToolName{appv1.ToolResourceApply, appv1.ToolResourceDelete}
			if tc.action != "" {
				s.Spec.Approval = &appv1.SessionApproval{DefaultAction: tc.action}
			}
			group := groupObject()
			if tc.name == "group manual" {
				group.Spec.OperationLimits = []appv1.OperationLimit{{Operation: appv1.ApprovalOperationDelete, Action: appv1.ApprovalActionManual}}
			}
			grant := &appv1.AgentPermission{ObjectMeta: metav1.ObjectMeta{Name: "writer", Namespace: testNamespace, UID: "writer-uid"}, Spec: appv1.AgentPermissionSpec{
				Cluster: testCluster, Namespaces: []string{testNamespace}, SessionRef: &appv1.ObjectRef{UID: string(s.UID), Name: s.Name, Namespace: s.Namespace},
				Operations: []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationDelete}, Execution: appv1.ExecutionDirect, Effect: appv1.PermissionEffectAllow}}
			ns := modTestNamespaceObject(testNamespace, modTestTenant, modTestProject, appv1.EnvironmentDev)
			ns.UID = "namespace-uid"
			startPlatform(t, []client.Object{s, grant, group, modTestUser(testUser, false), &appv1.ModificationRequest{ObjectMeta: metav1.ObjectMeta{Name: "register-status", Namespace: "kubecube-system"}}}, []client.Object{ns})
			mapper := meta.NewDefaultRESTMapper(nil)
			gvk := schema.GroupVersionKind{Kind: "Service", Version: "v1"}
			if tc.name == "custom" {
				gvk.Group = "example.org"
				gvk.Kind = "Widget"
			}
			mapper.Add(gvk, meta.RESTScopeNamespace)
			withMemberMapper(t, mapper)
			obj := objectWithIdentity(unstructuredObject(gvk.GroupVersion().String(), gvk.Kind, testNamespace, "web", nil), "svc-uid", "42")
			member := newFakeDynamic(obj)
			if tc.create {
				member = newFakeDynamic()
			}
			withMemberReads(t, member)
			withGroupObjects(t, []*unstructured.Unstructured{obj})
			allowDirectWrites(t, "patch", "create", "delete")
			resolver, _, _, err := buildSessionResolver(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			router := newSurfaceRouter(s, resolver)
			method := http.MethodPost
			body := []byte(`{"manifest":{"spec":{"selector":{"app":"changed"}}}}`)
			if tc.del {
				method = http.MethodDelete
				body = nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			call := httptest.NewRequest(method, agentapi.Prefix+"/resources/"+testNamespace+"/"+gvk.Kind+"/web?apiVersion="+gvk.GroupVersion().String(), bytes.NewReader(body)).WithContext(ctx)
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); router.ServeHTTP(w, call) }()
			defer func() { cancel(); <-done }()
			gvr, _ := meta.UnsafeGuessKindToResource(gvk)
			var req *appv1.ModificationRequest
			if tc.consent != "" {
				for req == nil {
					select {
					case <-done:
						t.Fatalf("returned before approval: %d %s", w.Code, w.Body)
					case <-ctx.Done():
						t.Fatal("missing modification request")
					case <-time.After(10 * time.Millisecond):
					}
					for _, v := range listModifications(t, testUser) {
						if v.Request.Status.Phase == appv1.ModificationRequestPhasePendingUser {
							req = v.Request
						}
					}
				}
				if tc.create && req.Spec.Target.UID != "namespace:namespace-uid" {
					t.Fatal("creation not pinned to namespace")
				}
				raw, err := json.Marshal(req)
				if err != nil || bytes.Contains(raw, []byte("changed")) {
					t.Fatal("raw manifest stored")
				}
				if tc.consent == "replace" {
					member.object(gvr, testNamespace, "web").SetUID("replacement")
				}
				answer := "approve"
				if tc.consent == "reject" {
					answer = "reject"
				}
				r := perform(newManualRouter(), http.MethodPost, modificationPath(req.Name, "consent"), testUser, []byte(`{"decision":"`+answer+`"}`))
				if r.Code != http.StatusOK {
					t.Fatalf("consent: %d %s", r.Code, r.Body)
				}
			}
			<-done
			want := http.StatusForbidden
			if tc.wantWrite {
				want = http.StatusOK
			}
			if w.Code != want {
				t.Fatalf("write: %d %s", w.Code, w.Body)
			}
			live := member.object(gvr, testNamespace, "web")
			if (live == nil) != (tc.del && tc.wantWrite || tc.create && !tc.wantWrite) {
				t.Fatalf("unexpected member state: %v", live)
			}
			if live != nil {
				app, _, _ := unstructured.NestedString(live.Object, "spec", "selector", "app")
				if (app == "changed") != tc.wantWrite {
					t.Fatalf("selector: %q", app)
				}
			}
			if req == nil && len(listModifications(t, testUser)) != 0 {
				t.Fatal("unexpected modification request")
			}
			if req != nil && tc.wantWrite && getModification(t, s.Namespace, req.Name).Status.Phase != appv1.ModificationRequestPhaseApplied {
				t.Fatal("request not marked applied")
			}
		})
	}
}

func TestResourcePatchTypePreservesOtherManagers(t *testing.T) {
	agent := metav1.ManagedFieldsEntry{Manager: resourceFieldManager, Operation: metav1.ManagedFieldsOperationUpdate}
	other := metav1.ManagedFieldsEntry{Manager: "other", Operation: metav1.ManagedFieldsOperationUpdate}
	for _, tc := range []struct {
		owners []metav1.ManagedFieldsEntry
		want   types.PatchType
	}{
		{nil, types.ApplyPatchType},
		{[]metav1.ManagedFieldsEntry{agent}, types.MergePatchType},
		{[]metav1.ManagedFieldsEntry{agent, other}, types.ApplyPatchType},
		{[]metav1.ManagedFieldsEntry{other}, types.ApplyPatchType},
		{[]metav1.ManagedFieldsEntry{{Manager: resourceFieldManager, Operation: metav1.ManagedFieldsOperationApply}}, types.ApplyPatchType},
	} {
		obj := &unstructured.Unstructured{}
		obj.SetManagedFields(tc.owners)
		if got := resourcePatchType(obj); got != tc.want {
			t.Fatalf("owners %+v: got %s, want %s", tc.owners, got, tc.want)
		}
	}
}
