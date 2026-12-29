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

package permission

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

var operationPodGVK = schema.GroupVersionKind{Version: "v1", Kind: "Pod"}

func operationTarget() Target {
	return Target{
		Namespace: "demo-space1",
		UID:       "pod-uid",
		GVK:       operationPodGVK,
		Name:      "web-0",
		Labels:    map[string]string{"app": "web"},
	}
}

// An operation grant controls each action separately. A class-wide target
// reaches every object of that kind in its namespaces; a direct mutation needs
// the direct execution mode and never becomes a read by implication.
func TestOperationGrantsAreActionScoped(t *testing.T) {
	set := Set{Grants: []Grant{{
		Name:       "class-write",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationGet, appv1.OperationList, appv1.OperationApply, appv1.OperationDelete},
		Execution:  appv1.ExecutionDirect,
		Scope:      Scope{Namespaces: []string{"demo-space1"}},
	}}}
	ctx := context.Background()

	for _, operation := range []appv1.PermissionOperation{appv1.OperationGet, appv1.OperationList, appv1.OperationApply, appv1.OperationDelete} {
		if decision := set.DecideOperation(ctx, operation, operationTarget()); !decision.Allowed {
			t.Errorf("%s was refused by a direct grant: %+v", operation, decision)
		}
	}
	if decision := set.DecideOperation(ctx, appv1.OperationExec, operationTarget()); decision.Allowed {
		t.Error("exec was allowed even though the grant does not name it")
	}
	if decision := set.DecideOperation(ctx, appv1.OperationEvents, operationTarget()); decision.Allowed {
		t.Error("events was allowed even though the grant does not name it")
	}
}

// Apply, delete and exec are direct operations: a grant with the sandbox or
// change-request execution mode must not allow the direct tool.
func TestMutatingOperationsRequireDirectExecution(t *testing.T) {
	ctx := context.Background()
	for _, execution := range []appv1.PermissionExecutionMode{"", appv1.ExecutionSandbox, appv1.ExecutionChangeRequest} {
		set := Set{Grants: []Grant{{
			Name:       "not-direct",
			Effect:     appv1.PermissionEffectAllow,
			Operations: []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationDelete, appv1.OperationExec},
			Execution:  execution,
			Scope:      Scope{Namespaces: []string{"demo-space1"}},
		}}}
		for _, operation := range []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationDelete, appv1.OperationExec} {
			if decision := set.DecideOperation(ctx, operation, operationTarget()); decision.Allowed {
				t.Errorf("execution %q allowed %s", execution, operation)
			}
		}
	}

	set := Set{Grants: []Grant{{
		Name:       "direct",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationExec},
		Execution:  appv1.ExecutionDirect,
		Scope:      Scope{Namespaces: []string{"demo-space1"}},
	}}}
	if decision := set.DecideOperation(ctx, appv1.OperationExec, operationTarget()); !decision.Allowed {
		t.Errorf("direct exec was refused: %+v", decision)
	}
}

// A deny rule wins over an allow rule for the same operation, and a legacy
// Tools-only grant keeps its exact old meaning through the operation mapping.
func TestOperationDenyAndLegacyTools(t *testing.T) {
	ctx := context.Background()
	set := Set{Grants: []Grant{
		{
			Name:       "allow-all",
			Effect:     appv1.PermissionEffectAllow,
			Operations: []appv1.PermissionOperation{appv1.OperationGet, appv1.OperationExec},
			Execution:  appv1.ExecutionDirect,
			Scope:      Scope{Namespaces: []string{"demo-space1"}},
		},
		{
			Name:       "deny-get",
			Effect:     appv1.PermissionEffectDeny,
			Operations: []appv1.PermissionOperation{appv1.OperationGet},
			Scope:      Scope{Namespaces: []string{"demo-space1"}},
		},
	}}
	if decision := set.DecideOperation(ctx, appv1.OperationGet, operationTarget()); decision.Allowed {
		t.Error("a deny did not override an allow for get")
	}
	if decision := set.DecideOperation(ctx, appv1.OperationExec, operationTarget()); !decision.Allowed {
		t.Errorf("exec should still be allowed: %+v", decision)
	}

	legacy := Set{Grants: []Grant{{
		Name:   "old-read",
		Effect: appv1.PermissionEffectAllow,
		Tools:  []appv1.ToolName{appv1.ToolGetResource},
		Scope:  Scope{Namespaces: []string{"demo-space1"}},
	}}}
	if decision := legacy.DecideOperation(ctx, appv1.OperationGet, operationTarget()); !decision.Allowed {
		t.Errorf("legacy get_resource did not allow get: %+v", decision)
	}
	if decision := legacy.DecideOperation(ctx, appv1.OperationList, operationTarget()); decision.Allowed {
		t.Error("legacy get_resource allowed list")
	}
}

// A baseline is read-only: its live membership grants reads and never exec,
// apply or delete even when the object is a member.
func TestBaselineIsReadOnlyForOperations(t *testing.T) {
	ctx := context.Background()
	set := Set{
		Grants: []Grant{{
			Name:     "baseline",
			Effect:   appv1.PermissionEffectAllow,
			Baseline: true,
			GroupUID: "group-1",
		}},
		Members: fixedMembership{members: []Target{operationTarget()}},
	}
	if decision := set.DecideOperation(ctx, appv1.OperationGet, operationTarget()); !decision.Allowed {
		t.Errorf("baseline get refused: %+v", decision)
	}
	for _, operation := range []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationDelete, appv1.OperationExec} {
		if decision := set.DecideOperation(ctx, operation, operationTarget()); decision.Allowed {
			t.Errorf("baseline allowed mutating operation %s", operation)
		}
	}
}

// A selector's UID pins one object, and an excluded kind or object never
// matches even when the positive conditions do.
func TestScopeUIDAndExclusions(t *testing.T) {
	scope := Scope{
		Namespaces: []string{"demo-space1"},
		Objects:    []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "v1", Kind: "Pod", Name: "web-0", UID: "pod-uid"}},
	}
	target := operationTarget()
	if !scope.Matches(target) {
		t.Fatal("a matching UID object did not match")
	}
	target.UID = "another-pod-uid"
	if scope.Matches(target) {
		t.Error("a recreated Pod with another UID matched a UID-pinned selector")
	}

	excluded := Scope{
		Namespaces: []string{"demo-space1"},
		ExcludeObjects: []appv1.TargetObject{{
			Namespace: "demo-space1", APIVersion: "v1", Kind: "Pod", Name: "web-0",
		}},
	}
	if excluded.Matches(operationTarget()) {
		t.Error("an excluded object matched")
	}
}

type fixedMembership struct{ members []Target }

func (m fixedMembership) Contains(_ context.Context, _ string, target Target) bool {
	for _, member := range m.members {
		if member.Namespace == target.Namespace && member.Name == target.Name && member.GVK == target.GVK {
			return true
		}
	}
	return false
}

// Group-scoped manual grants apply to every session of that group; a grant for
// another group or an expired grant does not.
func TestGrantOfAcceptsGroupScopedManualAndTTL(t *testing.T) {
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-1", Namespace: "demo-space1", UID: "session-1"},
		Spec: appv1.AgentSessionSpec{
			GroupRef: appv1.GroupRef{Name: "shop", UID: "group-1", Namespace: "demo-space1"},
			Sandbox:  appv1.SandboxSpec{Enabled: func() *bool { v := true; return &v }()},
		},
	}
	now := time.Now()
	permission := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "perm", Namespace: "demo-space1", CreationTimestamp: metav1.NewTime(now)},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    "member-a",
			GroupRef:   &appv1.GroupRef{Name: "shop", UID: "group-1", Namespace: "demo-space1"},
			Effect:     appv1.PermissionEffectAllow,
			Namespaces: []string{"demo-space1"},
			Operations: []appv1.PermissionOperation{appv1.OperationGet},
		},
	}
	if _, ok := grantOf(permission, session, now); !ok {
		t.Error("a group-scoped manual grant for this session's group was ignored")
	}
	permission.Spec.TTL = &metav1.Duration{Duration: time.Minute}
	if _, ok := grantOf(permission, session, now.Add(2*time.Minute)); ok {
		t.Error("an expired group-scoped grant still applied")
	}
	permission.Spec.GroupRef.UID = "another-group"
	if _, ok := grantOf(permission, session, now); ok {
		t.Error("a grant for another group applied")
	}
}
