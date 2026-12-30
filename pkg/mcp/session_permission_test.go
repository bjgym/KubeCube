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

package mcp

import (
	"encoding/json"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func environmentOperationTable(operations ...string) *appv1.SessionPermissions {
	return &appv1.SessionPermissions{Operations: &[]appv1.SessionKindPermission{{
		Group:      appv1.GroupVersion.Group,
		Kind:       "AgentEnvironment",
		Operations: operations,
	}}}
}

func TestEnvironmentSessionOperationUsesFineAndManagementNames(t *testing.T) {
	cases := map[string]string{
		EnvToolBrowserClick:    "browser_click",
		EnvToolBrowserEval:     "browser_eval",
		EnvToolFileList:        "file_list",
		EnvToolFileRead:        "file_read",
		EnvToolShellExec:       "shell_exec",
		EnvToolProcessStart:    "process_start",
		EnvToolDelete:          string(appv1.ApprovalOperationDelete),
		EnvToolReset:           string(appv1.ApprovalOperationReset),
		EnvToolMiddlewareMount: string(appv1.ApprovalOperationMountMiddleware),
	}
	for tool, want := range cases {
		if got := EnvironmentSessionOperation(nil, tool); got != want {
			t.Errorf("EnvironmentSessionOperation(%q) = %q, want %q", tool, got, want)
		}
	}
}

func TestEnvironmentCoarseOperationDoesNotOpenAFineTool(t *testing.T) {
	session := environmentTestSession()
	session.Spec.EnvironmentCapabilities = []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityBrowser}
	session.Spec.Permissions = environmentOperationTable(string(appv1.ApprovalOperationBrowser))
	for _, tool := range []string{EnvToolBrowserClick, EnvToolBrowserEval} {
		decision, err := DecideEnvironmentCall(session, environmentTestGroup(), tool, "", environmentTestTargets(), time.Now())
		if err != nil || decision.Allowed {
			t.Fatalf("%s = %+v, %v; a coarse browser switch must not open the fine tool", tool, decision, err)
		}
	}
}

func TestEnvironmentPermissionsAreFineGrainedAndObjectBound(t *testing.T) {
	now := time.Now()
	session := environmentTestSession()
	session.Spec.EnvironmentCapabilities = []appv1.EnvironmentCapability{
		appv1.EnvironmentCapabilityFileRead,
		appv1.EnvironmentCapabilityFileWrite,
		appv1.EnvironmentCapabilityBrowser,
	}
	session.Spec.Permissions = environmentOperationTable("file_read", "browser_click")
	targets := environmentTestTargets()
	group := environmentTestGroup()

	allowed, err := DecideEnvironmentCall(session, group, EnvToolFileRead, "", targets, now)
	if err != nil || !allowed.Allowed {
		t.Fatalf("file_read = %+v, %v; want allowed", allowed, err)
	}
	denied, err := DecideEnvironmentCall(session, group, EnvToolFileWrite, "", targets, now)
	if err != nil || denied.Allowed {
		t.Fatalf("file_write = %+v, %v; want refused by the type switch", denied, err)
	}
	click, err := DecideEnvironmentCall(session, group, EnvToolBrowserClick, "", targets, now)
	if err != nil || !click.Allowed {
		t.Fatalf("browser_click = %+v, %v; want allowed", click, err)
	}
	eval, err := DecideEnvironmentCall(session, group, EnvToolBrowserEval, "", targets, now)
	if err != nil || eval.Allowed {
		t.Fatalf("browser_eval = %+v, %v; want refused: browser_click must not open another fine operation", eval, err)
	}

	session.Spec.Permissions.Restrictions = []appv1.SessionObjectPermission{{
		Cluster: "cluster-a",
		Target: appv1.TargetObject{
			APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment",
			Namespace: "ns", Name: "env-1", UID: "anchor-1",
		},
		Operations: []string{"file_read"},
	}}
	restricted, err := DecideEnvironmentCall(session, group, EnvToolFileRead, "env-1", targets, now)
	if err != nil || restricted.Allowed {
		t.Fatalf("restricted file_read = %+v, %v; want refused", restricted, err)
	}
	other, err := DecideEnvironmentCall(session, group, EnvToolFileRead, "env-2", targets, now)
	if err != nil || other.Allowed {
		t.Fatalf("env-2 file_read = %+v, %v; want refused by the explicit selection", other, err)
	}
}

func TestEnvironmentAdditionSelectsAnObjectOutsideTheSelection(t *testing.T) {
	session := environmentTestSession()
	session.Spec.Permissions = &appv1.SessionPermissions{
		Operations: &[]appv1.SessionKindPermission{{
			Group: appv1.GroupVersion.Group, Kind: "AgentEnvironment", Operations: []string{"file_read"},
		}},
		Additions: []appv1.SessionObjectPermission{{
			Cluster: "cluster-a",
			Target: appv1.TargetObject{
				APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment",
				Namespace: "ns", Name: "env-2", UID: "anchor-2",
			},
			Operations: []string{"file_read"},
		}},
	}
	decision, err := DecideEnvironmentCall(session, environmentTestGroup(), EnvToolFileRead, "env-2", environmentTestTargets(), time.Now())
	if err != nil || !decision.Allowed || decision.Target.AnchorUID != "anchor-2" {
		t.Fatalf("added env-2 = %+v, %v; want it selected", decision, err)
	}
}

func TestOrdinaryScopedTokenUsesLivePermissions(t *testing.T) {
	session := environmentTestSession()
	session.Status.ExpiresAt = &metav1.Time{Time: time.Now().Add(time.Hour)}
	session.Status.TokenJTI = "jti-1"
	session.Spec.Permissions = environmentOperationTable("file_read")
	claims, err := SessionClaimsOf(session, "jti-1", time.Now())
	if err != nil {
		t.Fatalf("SessionClaimsOf: %v", err)
	}
	if claims.Permissions != nil || len(claims.Tools) != 0 || len(claims.Capabilities) != 0 || len(claims.EnvironmentCapabilities) != 0 {
		t.Fatalf("ordinary scoped claims = %+v, want no tool or permission snapshot", claims)
	}
	token, err := SignSession(testSecret, claims)
	if err != nil {
		t.Fatalf("SignSession: %v", err)
	}
	established, err := (Verifier{Secret: testSecret}).Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	session.Spec.Permissions = environmentOperationTable("file_write")
	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved.Permissions == nil || len(*resolved.Permissions.Operations) != 1 || (*resolved.Permissions.Operations)[0].Operations[0] != "file_write" {
		t.Fatalf("resolved permissions = %+v, want the live table", resolved.Permissions)
	}
	if err := resolved.authorizeCall(mustTool(t, "file_write"), nil); err != nil {
		t.Fatalf("file_write = %v, want the live permission to apply", err)
	}
	if err := resolved.authorizeCall(mustTool(t, "file_read"), nil); err == nil {
		t.Fatal("file_read = nil, want the removed permission to refuse")
	}
}

func TestMCPPermissionGateCoversGetAndList(t *testing.T) {
	session := Session{
		UID:   "session-1",
		Scope: scope.Session{Ref: scope.Ref{Cluster: "cluster-a"}},
		Permissions: &appv1.SessionPermissions{Operations: &[]appv1.SessionKindPermission{{
			Group: "", Kind: "Pod", Operations: []string{"get", "list"},
		}}},
	}
	getArgs := json.RawMessage(`{"namespace":"ns","apiVersion":"v1","kind":"Pod","name":"p1"}`)
	if err := session.authorizeCall(Tool{Name: "get_resource"}, getArgs); err != nil {
		t.Fatalf("get_resource = %v, want allowed", err)
	}
	listArgs := json.RawMessage(`{"namespace":"ns","apiVersion":"v1","kind":"Pod"}`)
	if err := session.authorizeCall(Tool{Name: "list_resources"}, listArgs); err != nil {
		t.Fatalf("list_resources = %v, want allowed", err)
	}
	otherList := json.RawMessage(`{"namespace":"ns","apiVersion":"apps/v1","kind":"Deployment"}`)
	if err := session.authorizeCall(Tool{Name: "list_resources"}, otherList); err == nil {
		t.Fatal("a Deployment list was allowed although only Pod list is enabled")
	}
	execArgs := json.RawMessage(`{"namespace":"ns","apiVersion":"v1","pod":"p1","command":["true"]}`)
	if err := session.authorizeCall(Tool{Name: "pod_exec"}, execArgs); err == nil {
		t.Fatal("pod_exec was allowed although Pod exec is disabled")
	}
}

func TestHelmSwitches(t *testing.T) {
	rows := []appv1.SessionKindPermission{{Group: "helm.sh", Kind: "HelmRelease", Operations: []string{"rollback"}}}
	s := Session{Permissions: &appv1.SessionPermissions{Operations: &rows}}
	for _, name := range []string{"helm_upgrade", "helm_rollback", "helm_uninstall", "list_chart_versions"} {
		if (s.authorizeToolPermission(Tool{Name: name}) == nil) != (name != "list_chart_versions") {
			t.Errorf("wrong matrix result for %s", name)
		}
	}
}
