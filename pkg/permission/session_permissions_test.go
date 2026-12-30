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

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	permscope "github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func sessionKindTableForTest(entries ...appv1.SessionKindPermission) *[]appv1.SessionKindPermission {
	return &entries
}

func TestSessionPermissionApplyUsesCreateOrUpdateByUID(t *testing.T) {
	ctx := context.Background()
	applyGrant := Grant{
		Name:       "apply",
		Effect:     appv1.PermissionEffectAllow,
		Scope:      Scope{Namespaces: []string{"space"}},
		Operations: []appv1.PermissionOperation{appv1.OperationApply},
		Execution:  appv1.ExecutionDirect,
	}
	gvk := schema.GroupVersionKind{Version: "v1", Kind: "Pod"}

	tests := []struct {
		name       string
		uid        string
		operations []string
		want       bool
	}{
		{name: "create with the create switch", uid: "", operations: []string{"create"}, want: true},
		{name: "create does not use update", uid: "", operations: []string{"update"}, want: false},
		{name: "update with the update switch", uid: "pod-1", operations: []string{"update"}, want: true},
		{name: "update does not use create", uid: "pod-1", operations: []string{"create"}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			set := Set{
				Grants: []Grant{applyGrant},
				Permissions: &appv1.SessionPermissions{
					Operations: sessionKindTableForTest(appv1.SessionKindPermission{
						Group: "", Kind: "Pod", Operations: test.operations,
					}),
				},
			}
			target := Target{
				Cluster:   "member-a",
				Namespace: "space",
				Name:      "web",
				UID:       test.uid,
				GVK:       gvk,
			}
			decision := set.DecideOperation(ctx, appv1.OperationApply, target)
			if decision.Allowed != test.want {
				t.Fatalf("apply decision = %+v, want Allowed=%v", decision, test.want)
			}
		})
	}
}

func TestSessionPermissionListFiltersObjectsWithRestrictedGet(t *testing.T) {
	ctx := context.Background()
	set := Set{
		Grants: []Grant{{
			Name:       "list",
			Effect:     appv1.PermissionEffectAllow,
			Scope:      Scope{Namespaces: []string{"space"}},
			Operations: []appv1.PermissionOperation{appv1.OperationList},
		}},
		Permissions: &appv1.SessionPermissions{
			Operations: sessionKindTableForTest(appv1.SessionKindPermission{
				Group: "", Kind: "Pod", Operations: []string{"list", "get"},
			}),
			Restrictions: []appv1.SessionObjectPermission{{
				Cluster: "member-a",
				Target: appv1.TargetObject{
					APIVersion: "v1", Kind: "Pod", Namespace: "space", Name: "restricted", UID: "pod-1",
				},
				Operations: []string{"get"},
			}},
		},
	}
	gvk := schema.GroupVersionKind{Version: "v1", Kind: "Pod"}
	restricted := Target{Cluster: "member-a", Namespace: "space", Name: "restricted", UID: "pod-1", GVK: gvk}
	if decision := set.DecideOperation(ctx, appv1.OperationList, restricted); decision.Allowed {
		t.Fatalf("listing an object whose get is restricted = %+v, want it filtered", decision)
	}
	visible := Target{Cluster: "member-a", Namespace: "space", Name: "visible", UID: "pod-2", GVK: gvk}
	if decision := set.DecideOperation(ctx, appv1.OperationList, visible); !decision.Allowed {
		t.Fatalf("listing an ordinary object = %+v, want it allowed", decision)
	}
}

func TestSessionPermissionListDoesNotRevealObjectsWithoutGetSwitch(t *testing.T) {
	ctx := context.Background()
	set := Set{
		Grants: []Grant{{
			Name:       "list",
			Effect:     appv1.PermissionEffectAllow,
			Scope:      Scope{Namespaces: []string{"space"}},
			Operations: []appv1.PermissionOperation{appv1.OperationList},
		}},
		Permissions: &appv1.SessionPermissions{
			Operations: sessionKindTableForTest(appv1.SessionKindPermission{
				Group: "", Kind: "Pod", Operations: []string{"list"},
			}),
		},
	}
	gvk := schema.GroupVersionKind{Version: "v1", Kind: "Pod"}
	object := Target{Cluster: "member-a", Namespace: "space", Name: "web", UID: "pod-1", GVK: gvk}
	if decision := set.DecideOperation(ctx, appv1.OperationList, object); decision.Allowed {
		t.Fatalf("listing an object whose type does not allow get = %+v, want it filtered", decision)
	}
	collection := Target{Cluster: "member-a", Namespace: "space", GVK: gvk}
	if decision := set.DecideOperation(ctx, appv1.OperationList, collection); !decision.Allowed {
		t.Fatalf("listing the type without a concrete object = %+v, want the type-level check to allow it", decision)
	}
}

func TestSessionPermissionTypeSwitchRefusesGrantedOperation(t *testing.T) {
	ctx := context.Background()
	grant := Grant{
		Name:       "exec",
		Effect:     appv1.PermissionEffectAllow,
		Scope:      Scope{Namespaces: []string{"space"}},
		Operations: []appv1.PermissionOperation{appv1.OperationExec},
		Execution:  appv1.ExecutionDirect,
	}
	set := Set{
		Grants: []Grant{grant},
		Permissions: &appv1.SessionPermissions{
			Operations: sessionKindTableForTest(appv1.SessionKindPermission{
				Group: "", Kind: "Pod", Operations: []string{"get"},
			}),
		},
	}
	target := Target{
		Cluster: "member-a", Namespace: "space", Name: "web", UID: "pod-1",
		GVK: schema.GroupVersionKind{Version: "v1", Kind: "Pod"},
	}
	if decision := set.DecideOperation(ctx, appv1.OperationExec, target); decision.Allowed {
		t.Fatalf("a granted operation whose session switch is off = %+v, want it refused", decision)
	}
	set.Permissions = nil
	if decision := set.DecideOperation(ctx, appv1.OperationExec, target); !decision.Allowed {
		t.Fatalf("the same operation on a legacy session = %+v, want it allowed", decision)
	}
}

func TestSessionPermissionAdditionNeedsVerifiableDelegableBasis(t *testing.T) {
	ctx := context.Background()
	permissions := &appv1.SessionPermissions{
		Operations: sessionKindTableForTest(appv1.SessionKindPermission{
			Group: "", Kind: "Pod", Operations: []string{"logs"},
		}),
		Additions: []appv1.SessionObjectPermission{{
			Cluster: "member-a",
			Target: appv1.TargetObject{
				APIVersion: "v1", Kind: "Pod", Namespace: "proj-a", Name: "web", UID: "pod-1",
			},
			Operations: []string{"logs"},
		}},
		Restrictions: []appv1.SessionObjectPermission{{
			Cluster: "member-a",
			Target: appv1.TargetObject{
				APIVersion: "v1", Kind: "Pod", Namespace: "proj-a", Name: "web", UID: "pod-1",
			},
			Operations: []string{"get"},
		}},
	}
	target := Target{
		Cluster: "member-a", Namespace: "proj-a", Name: "web", UID: "pod-1",
		GVK: schema.GroupVersionKind{Version: "v1", Kind: "Pod"},
	}
	base := Set{
		Scoped: true,
		Scope: permscope.Session{
			Kind: permscope.KindResourceGroup,
			Ref: permscope.Ref{
				Name: "shop", UID: "group-uid", Cluster: "member-a", Namespace: "space",
			},
		},
		Namespaces:   []string{"proj-a"},
		Capabilities: []permscope.Capability{permscope.CapabilityKubernetes},
		Permissions:  permissions,
	}

	if decision := base.DecideOperation(ctx, appv1.OperationLogs, target); decision.Allowed ||
		decision.Reason == "" {
		t.Fatalf("an addition without a live authority = %+v, want a refusal with a reason", decision)
	}

	allowed := base
	allowed.Live = LiveAuthorizerFunc(func(context.Context, appv1.PermissionOperation, Target) (bool, string) {
		return true, ""
	})
	if decision := allowed.DecideOperation(ctx, appv1.OperationLogs, target); !decision.Allowed {
		t.Fatalf("an addition confirmed by live authority = %+v, want it allowed", decision)
	}

	denied := base
	denied.Live = LiveAuthorizerFunc(func(context.Context, appv1.PermissionOperation, Target) (bool, string) {
		return false, "the owner cannot delegate it"
	})
	if decision := denied.DecideOperation(ctx, appv1.OperationLogs, target); decision.Allowed {
		t.Fatalf("an addition refused by live authority = %+v, want it refused", decision)
	}

	noBoundary := allowed
	noBoundary.Namespaces = nil
	if decision := noBoundary.DecideOperation(ctx, appv1.OperationLogs, target); decision.Allowed {
		t.Fatalf("an outside-group addition without the project namespace boundary = %+v, want it refused", decision)
	}

	recreated := target
	recreated.UID = "pod-2"
	if decision := allowed.DecideOperation(ctx, appv1.OperationLogs, recreated); decision.Allowed ||
		decision.Outcome != OutcomePermissionRequired {
		t.Fatalf("an addition for the old UID on a recreated object = %+v, want only the legacy permission-required answer", decision)
	}

	for name, permission := range map[string]*appv1.SessionPermissions{
		"missing type switch": func() *appv1.SessionPermissions {
			copy := *permissions
			empty := []appv1.SessionKindPermission{}
			copy.Operations = &empty
			return &copy
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			set := allowed
			set.Permissions = permission
			if decision := set.DecideOperation(ctx, appv1.OperationLogs, target); decision.Allowed {
				t.Fatalf("the addition under a closed type switch = %+v, want it refused", decision)
			}
		})
	}

	restricted := base
	restricted.Live = LiveAuthorizerFunc(func(context.Context, appv1.PermissionOperation, Target) (bool, string) {
		return true, ""
	})
	restricted.Permissions = &appv1.SessionPermissions{
		Operations: sessionKindTableForTest(appv1.SessionKindPermission{
			Group: "", Kind: "Pod", Operations: []string{"logs"},
		}),
		Additions: permissions.Additions,
		Restrictions: []appv1.SessionObjectPermission{{
			Cluster: "member-a",
			Target: appv1.TargetObject{
				APIVersion: "v1", Kind: "Pod", Namespace: "proj-a", Name: "web", UID: "pod-1",
			},
			Operations: []string{"logs"},
		}},
	}
	if decision := restricted.DecideOperation(ctx, appv1.OperationLogs, target); decision.Allowed {
		t.Fatalf("a restriction beside an addition = %+v, want the restriction to win", decision)
	}
}

func TestSessionPermissionApplyToolDiscoveryUsesCreateOrUpdate(t *testing.T) {
	set := Set{
		Permissions: &appv1.SessionPermissions{
			Operations: sessionKindTableForTest(appv1.SessionKindPermission{
				Group: "", Kind: "Pod", Operations: []string{"create"},
			}),
		},
	}
	if decision := set.PolicyAllowsTool(appv1.ToolResourceApply); !decision.Allowed {
		t.Fatalf("apply tool with a create switch = %+v, want it discoverable", decision)
	}
	set.Permissions = &appv1.SessionPermissions{
		Operations: sessionKindTableForTest(appv1.SessionKindPermission{
			Group: "", Kind: "Pod", Operations: []string{"get"},
		}),
	}
	if decision := set.PolicyAllowsTool(appv1.ToolResourceApply); decision.Allowed {
		t.Fatalf("apply tool with neither create nor update = %+v, want it hidden", decision)
	}
}

func TestMatrixResourceWrites(t *testing.T) {
	ctx := context.Background()
	target := Target{Cluster: "pivot", Namespace: "space", GVK: schema.GroupVersionKind{Version: "v1", Kind: "Service"}, Name: "web", UID: "uid"}
	s := Set{Scoped: true, Scope: permscope.Session{Kind: permscope.KindProject, Ref: permscope.Ref{Cluster: "pivot", Name: "shop", UID: "group", Namespace: "space"}}, Namespaces: []string{"space"}, Capabilities: []permscope.Capability{permscope.CapabilityKubernetes}}
	check := func(op appv1.PermissionOperation, allow bool) {
		t.Helper()
		if d := s.DecideOperation(ctx, op, target); d.Allowed != allow {
			t.Fatalf("%s: got %+v; want allowed=%t", op, d, allow)
		}
	}
	check(appv1.OperationDelete, false)
	s.Permissions = &appv1.SessionPermissions{Operations: sessionKindTableForTest(appv1.SessionKindPermission{Kind: "Service", Operations: []string{"create", "update", "delete"}})}
	for _, k := range []permscope.Kind{permscope.KindTenant, permscope.KindProject} {
		s.Scope.Kind = k
		check(appv1.OperationApply, true)
		check(appv1.OperationDelete, true)
		target.Namespace = "outside"
		check(appv1.OperationDelete, false)
		target.Namespace = "space"
	}
	s.Grants = []Grant{{Effect: appv1.PermissionEffectDeny, Scope: Scope{Namespaces: []string{"space"}}, Operations: []appv1.PermissionOperation{appv1.OperationDelete}}}
	check(appv1.OperationDelete, false)
	s.Grants = nil
	s.Scope.Kind = permscope.KindResourceGroup
	check(appv1.OperationDelete, false)
	s.Members = fixedMembership{members: []Target{target}}
	check(appv1.OperationDelete, true)
	target.UID = ""
	check(appv1.OperationApply, false)
	target.Labels = map[string]string{"kubecube.io/resource-group": "group"}
	check(appv1.OperationApply, true)
	s.OperationLimits = []appv1.OperationLimit{{Operation: "create", Action: appv1.ApprovalActionManual}}
	if d := s.DecideOperation(ctx, appv1.OperationApply, target); d.Outcome != OutcomeApprovalRequired {
		t.Fatalf("group ceiling missing: %+v", d)
	}
}
