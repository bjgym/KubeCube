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
	"fmt"
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	permscope "github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// A tenant or project session carries its cluster in spec.scope.ref.cluster and
// has no groupRef. The resource read path has to use that effective scope
// cluster rather than the legacy group reference.
func TestTenantProjectReadUsesEffectiveScopeCluster(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{
		appv1.SessionScopeKindTenant,
		appv1.SessionScopeKindProject,
	} {
		t.Run(string(kind), func(t *testing.T) {
			session := readySession()
			session.Spec.GroupRef = appv1.GroupRef{}
			session.Spec.Scope = &appv1.SessionScope{
				Kind: kind,
				Ref:  appv1.ScopeRef{Name: "scope-a", UID: "scope-uid", Cluster: testCluster},
			}
			startPlatform(t, nil, nil)
			withMemberMapper(t, memberMapper())
			withMemberReads(t, newFakeDynamic(
				unstructuredObject("apps/v1", "Deployment", testNamespace, "web", nil),
			))

			router := newSurfaceRouter(session, stubResolver{decision: permission.Decision{Allowed: true}})
			recorder := perform(router, http.MethodGet,
				agentapi.Prefix+"/resources/"+testNamespace+"/deployments/web?apiVersion=apps%2Fv1", "", nil)
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET an object of a %s session = %d, want 200: %s", kind, recorder.Code, recorder.Body.String())
			}
			if !strings.Contains(recorder.Body.String(), `"name":"web"`) {
				t.Errorf("the read answer carries no object: %s", recorder.Body.String())
			}
		})
	}
}

// The effective scope still decides the target's namespace and the target
// group's explicit policy: an ordinary resource outside every group is allowed
// by the session grant, a group-denied object is refused, and another tenant's
// namespace is refused.
func TestTenantProjectReadHonoursScopeBoundaries(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{
		appv1.SessionScopeKindTenant,
		appv1.SessionScopeKindProject,
	} {
		t.Run(string(kind), func(t *testing.T) {
			session := readySession()
			session.Spec.GroupRef = appv1.GroupRef{}
			session.Spec.Scope = &appv1.SessionScope{
				Kind: kind,
				Ref:  appv1.ScopeRef{Name: "scope-a", UID: "scope-uid", Cluster: testCluster},
			}
			session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}

			grant := appv1.AgentPermission{
				ObjectMeta: metav1.ObjectMeta{Name: "scope-read", Namespace: testNamespace, UID: types.UID("grant-scope-read")},
				Spec: appv1.AgentPermissionSpec{
					Cluster:    testCluster,
					SessionRef: &appv1.ObjectRef{Namespace: testNamespace, Name: session.Name, UID: string(session.UID)},
					Namespaces: []string{testNamespace},
					Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
					Operations: []appv1.PermissionOperation{appv1.OperationGet},
					Effect:     appv1.PermissionEffectAllow,
					Source:     appv1.PermissionSourceManual,
				},
				Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
			}
			loader := permission.Loader{
				Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
					return []appv1.AgentPermission{grant}, nil
				},
				Scope: func(context.Context, *appv1.AgentSession, permscope.Session) (permission.ScopeResolution, error) {
					return permission.ScopeResolution{Namespaces: []string{testNamespace}}, nil
				},
			}
			resolver, err := loader.Resolve(context.Background(), session)
			if err != nil {
				t.Fatalf("resolving the session: %v", err)
			}

			group := groupObject()
			group.Spec.Scope = appv1.Scope{DeniedObjects: []appv1.TargetObject{{
				Namespace: testNamespace, APIVersion: "apps/v1", Kind: "Deployment", Name: "payment",
			}}}
			startPlatform(t, []client.Object{group}, nil)
			withMemberMapper(t, memberMapper())
			withMemberReads(t, newFakeDynamic(
				unstructuredObject("apps/v1", "Deployment", testNamespace, "ordinary", nil),
				unstructuredObject("apps/v1", "Deployment", testNamespace, "payment", map[string]string{resourcegroup.Label: testGroupUID}),
				unstructuredObject("apps/v1", "Deployment", "other-space", "web", nil),
			))
			router := newSurfaceRouter(session, resolver)

			ordinary := perform(router, http.MethodGet,
				agentapi.Prefix+"/resources/"+testNamespace+"/deployments/ordinary?apiVersion=apps%2Fv1", "", nil)
			if ordinary.Code != http.StatusOK {
				t.Fatalf("GET an ordinary resource outside every group = %d, want 200: %s", ordinary.Code, ordinary.Body.String())
			}

			denied := perform(router, http.MethodGet,
				agentapi.Prefix+"/resources/"+testNamespace+"/deployments/payment?apiVersion=apps%2Fv1", "", nil)
			if denied.Code != http.StatusForbidden {
				t.Fatalf("GET a target group's denied object = %d, want 403: %s", denied.Code, denied.Body.String())
			}

			cross := perform(router, http.MethodGet,
				agentapi.Prefix+"/resources/other-space/deployments/web?apiVersion=apps%2Fv1", "", nil)
			if cross.Code != http.StatusForbidden {
				t.Fatalf("GET another tenant's namespace = %d, want 403: %s", cross.Code, cross.Body.String())
			}
			if !strings.Contains(cross.Body.String(), "outside the "+string(kind)+" scope") {
				t.Errorf("the cross-tenant refusal names no scope boundary: %s", cross.Body.String())
			}
		})
	}
}

// Tenant and project sessions use the same explicit direct authorization as a
// resource-group session: the selected tool, Kubernetes capability, live owner
// RBAC and a direct execution grant are all required for Pod exec.
func TestTenantProjectPodExecUsesExplicitDirectGrant(t *testing.T) {
	for _, test := range []struct {
		kind appv1.SessionScopeKind
		name string
	}{
		{appv1.SessionScopeKindTenant, modTestTenant},
		{appv1.SessionScopeKindProject, modTestProject},
	} {
		t.Run(string(test.kind), func(t *testing.T) {
			startPlatform(t, nil, []client.Object{
				modTestNamespaceObject(testNamespace, modTestTenant, modTestProject, appv1.EnvironmentDev),
			})
			withMemberMapper(t, memberMapper())
			withMemberReads(t, newFakeDynamic(podWithIdentity("web-0", "pod-uid", "44")))
			allowDirectWrites(t, "create")

			previous := runPodExec
			var gotNamespace, gotName, gotContainer string
			var gotCommand []string
			runPodExec = func(_ context.Context, _ *memberAccess, namespace, name, container string, command []string) (podExecResult, error) {
				gotNamespace, gotName, gotContainer, gotCommand = namespace, name, container, command
				return podExecResult{Stdout: "ok\n"}, nil
			}
			t.Cleanup(func() { runPodExec = previous })

			resolver := permission.Set{
				Scoped: true,
				Scope: permscope.Session{Kind: permscope.Kind(test.kind), Ref: permscope.Ref{
					Name: test.name, UID: "scope-uid", Cluster: testCluster,
				}},
				Namespaces:   []string{testNamespace},
				Capabilities: []permscope.Capability{permscope.CapabilityKubernetes},
				Grants: []permission.Grant{{
					Name:       "exec-direct",
					Effect:     appv1.PermissionEffectAllow,
					Operations: []appv1.PermissionOperation{appv1.OperationExec},
					Execution:  appv1.ExecutionDirect,
					Scope:      permission.Scope{Namespaces: []string{testNamespace}},
				}},
			}
			session := readySession()
			session.Spec.GroupRef = appv1.GroupRef{}
			session.Spec.Scope = &appv1.SessionScope{
				Kind: test.kind,
				Ref:  appv1.ScopeRef{Name: test.name, UID: "scope-uid", Cluster: testCluster},
			}
			session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
			session.Spec.Tools = []appv1.ToolName{appv1.ToolPodExec}
			session.Spec.Approval = &appv1.SessionApproval{
				KindRules: []appv1.KindApprovalRule{{Kind: "Pod", Action: appv1.ApprovalActionAuto}},
			}
			router := newSurfaceRouter(session, resolver)
			recorder := perform(router, http.MethodPost,
				agentapi.Prefix+"/resources/"+testNamespace+"/Pod/web-0/exec?apiVersion=v1", "",
				[]byte(`{"container":"app","command":["echo","ok"]}`))
			if recorder.Code != http.StatusOK {
				t.Fatalf("exec = %d: %s", recorder.Code, recorder.Body.String())
			}
			if gotNamespace != testNamespace || gotName != "web-0" || gotContainer != "app" || len(gotCommand) != 2 {
				t.Fatalf("exec ran with %s/%s/%s %v", gotNamespace, gotName, gotContainer, gotCommand)
			}
		})
	}
}

// A tenant-scoped modification submission that omits the target cluster takes
// the cluster from the session's effective scope, and the approval decision
// stays inside that scope.
func TestTenantScopedModificationUsesEffectiveScopeCluster(t *testing.T) {
	session := approvalTestSession()
	session.Spec.GroupRef = appv1.GroupRef{}
	session.Spec.Scope = &appv1.SessionScope{
		Kind: appv1.SessionScopeKindTenant,
		Ref:  appv1.ScopeRef{Name: modTestTenant, UID: "tenant-uid", Cluster: testCluster},
	}
	session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
	session.Spec.Approval = &appv1.SessionApproval{
		KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
	}
	tenant := &tenantv1.Tenant{ObjectMeta: metav1.ObjectMeta{Name: modTestTenant, UID: "tenant-uid"}}
	recorder, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), session, []client.Object{tenant}, nil)
	withModificationRBAC(t, func(string, string, string, string) bool { return true })
	router := newModificationAgentRouter(session)

	body := fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","replicas":3,"reason":"tenant scoped fallback","idempotencyKey":"tenant-scope-fallback"}`,
		modTestNamespace)
	submitted := submitModification(t, router, agentapi.ModificationActionScale, body)
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("tenant scoped submit without a cluster = %d: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhaseApplied) {
		t.Fatalf("tenant scoped phase = %s, want Applied", receipt.Phase)
	}
	if len(recorder.calls) != 1 {
		t.Fatalf("tenant scoped write calls = %+v, want one", recorder.calls)
	}
}
