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

package scope

import (
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func sessionKindTable(entries ...appv1.SessionKindPermission) *[]appv1.SessionKindPermission {
	return &entries
}

func podObjectRule(uid string, operations ...string) appv1.SessionObjectPermission {
	return appv1.SessionObjectPermission{
		Cluster: "member-a",
		Target: appv1.TargetObject{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  "space",
			Name:       "web",
			UID:        uid,
		},
		Operations: operations,
	}
}

func TestSessionOperationAllowedNilKeepsLegacyBehavior(t *testing.T) {
	allowed, added := SessionOperationAllowed(nil, "member-a", "", "Pod", "space", "web", "pod-1", "exec")
	if !allowed || added {
		t.Fatalf("nil permissions = (%v, %v), want (true, false)", allowed, added)
	}
}

func TestSessionOperationAllowedOperationSwitch(t *testing.T) {
	p := &appv1.SessionPermissions{
		Operations: sessionKindTable(
			appv1.SessionKindPermission{Group: "", Kind: "Pod", Operations: []string{"get", "logs"}},
			appv1.SessionKindPermission{Group: "apps", Kind: "Deployment", Operations: []string{"get"}},
		),
	}

	tests := []struct {
		name      string
		group     string
		kind      string
		operation string
		want      bool
	}{
		{"listed operation", "", "Pod", "logs", true},
		{"unlisted operation", "", "Pod", "exec", false},
		{"only the matching group", "", "Deployment", "get", false},
		{"another group with the same kind", "apps", "Pod", "logs", false},
		{"the other group", "apps", "Deployment", "get", true},
		{"empty operation", "", "Pod", "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			allowed, added := SessionOperationAllowed(p, "member-a", test.group, test.kind, "space", "web", "pod-1", test.operation)
			if allowed != test.want || added {
				t.Fatalf("SessionOperationAllowed = (%v, %v), want (%v, false)", allowed, added, test.want)
			}
		})
	}
}

func TestSessionOperationAllowedExplicitEmptyTableDeniesAll(t *testing.T) {
	empty := []appv1.SessionKindPermission{}
	p := &appv1.SessionPermissions{Operations: &empty}
	allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "get")
	if allowed || added {
		t.Fatalf("explicit empty table = (%v, %v), want (false, false)", allowed, added)
	}
}

func TestSessionOperationAllowedRestrictionWinsOverAddition(t *testing.T) {
	p := &appv1.SessionPermissions{
		Operations: sessionKindTable(
			appv1.SessionKindPermission{Group: "", Kind: "Pod", Operations: []string{"logs", "get", "exec"}},
		),
		Additions:    []appv1.SessionObjectPermission{podObjectRule("pod-1", "logs")},
		Restrictions: []appv1.SessionObjectPermission{podObjectRule("pod-1", "logs", "get")},
	}

	if allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "logs"); allowed || added {
		t.Fatalf("a restricted addition = (%v, %v), want (false, false)", allowed, added)
	}
	if allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "get"); allowed || added {
		t.Fatalf("a restricted listed operation = (%v, %v), want (false, false)", allowed, added)
	}
	if allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "exec"); !allowed || added {
		t.Fatalf("an unrestricted operation = (%v, %v), want (true, false)", allowed, added)
	}
}

func TestSessionOperationAllowedAdditionRequiresExactObject(t *testing.T) {
	p := &appv1.SessionPermissions{
		Operations: sessionKindTable(
			appv1.SessionKindPermission{Group: "", Kind: "Pod", Operations: []string{"logs"}},
		),
		Additions: []appv1.SessionObjectPermission{podObjectRule("pod-1", "logs")},
	}

	tests := []struct {
		name      string
		cluster   string
		kind      string
		namespace string
		nameValue string
		uid       string
		operation string
		wantAdded bool
		wantAllow bool
	}{
		{"exact object", "member-a", "Pod", "space", "web", "pod-1", "logs", true, true},
		{"recreated object with a new UID", "member-a", "Pod", "space", "web", "pod-2", "logs", false, true},
		{"another cluster", "member-b", "Pod", "space", "web", "pod-1", "logs", false, true},
		{"another namespace", "member-a", "Pod", "other", "web", "pod-1", "logs", false, true},
		{"another name", "member-a", "Pod", "space", "api", "pod-1", "logs", false, true},
		{"another kind", "member-a", "Service", "space", "web", "pod-1", "logs", false, false},
		{"another operation", "member-a", "Pod", "space", "web", "pod-1", "get", false, false},
		{"no read UID", "member-a", "Pod", "space", "web", "", "logs", false, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			allowed, added := SessionOperationAllowed(p, test.cluster, "", test.kind, test.namespace,
				test.nameValue, test.uid, test.operation)
			if allowed != test.wantAllow || added != test.wantAdded {
				t.Fatalf("SessionOperationAllowed = (%v, %v), want (%v, %v)", allowed, added, test.wantAllow, test.wantAdded)
			}
		})
	}
}

func TestSessionOperationAllowedNilTableStillHonoursRestrictions(t *testing.T) {
	p := &appv1.SessionPermissions{
		Restrictions: []appv1.SessionObjectPermission{podObjectRule("pod-1", "exec")},
	}
	if allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "exec"); allowed || added {
		t.Fatalf("a restriction without a type table = (%v, %v), want (false, false)", allowed, added)
	}
	if allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "get"); !allowed || added {
		t.Fatalf("an unrestricted operation without a type table = (%v, %v), want (true, false)", allowed, added)
	}
}

func TestFactsOfCopiesSessionPermissions(t *testing.T) {
	session := &appv1.AgentSession{}
	session.Spec.GroupRef = appv1.GroupRef{Name: "web", UID: "group-uid", Cluster: "member-a", Namespace: "space"}
	session.Spec.Permissions = &appv1.SessionPermissions{
		Operations: sessionKindTable(
			appv1.SessionKindPermission{Group: "", Kind: "Pod", Operations: []string{"get"}},
		),
		Additions: []appv1.SessionObjectPermission{podObjectRule("pod-1", "logs")},
	}

	facts, err := FactsOf(session)
	if err != nil {
		t.Fatalf("FactsOf: %v", err)
	}
	if !facts.Scoped || facts.Permissions == nil {
		t.Fatalf("FactsOf = %+v, want scoped facts carrying the permissions", facts)
	}
	if (*facts.Permissions.Operations)[0].Operations[0] != "get" {
		t.Fatalf("copied operations = %+v", *facts.Permissions.Operations)
	}
	(*session.Spec.Permissions.Operations)[0].Operations[0] = "exec"
	session.Spec.Permissions.Additions[0].Operations[0] = "delete"
	if (*facts.Permissions.Operations)[0].Operations[0] != "get" ||
		facts.Permissions.Additions[0].Operations[0] != "logs" {
		t.Fatal("FactsOf kept a slice shared with the session")
	}

	var omitted appv1.AgentSession
	if facts, err := FactsOf(&omitted); err != nil || facts.Permissions != nil {
		t.Fatalf("omitted permissions = (%+v, %v), want nil", facts.Permissions, err)
	}

	empty := []appv1.SessionKindPermission{}
	explicit := &appv1.AgentSession{}
	explicit.Spec.Permissions = &appv1.SessionPermissions{Operations: &empty}
	facts, err = FactsOf(explicit)
	if err != nil {
		t.Fatalf("FactsOf explicit empty: %v", err)
	}
	if facts.Permissions == nil || facts.Permissions.Operations == nil || len(*facts.Permissions.Operations) != 0 {
		t.Fatalf("explicit empty operations = %+v, want a present empty table", facts.Permissions)
	}
}

// A rule that names no UID or a rule with no operation set can neither add nor
// restrict: the admission path refuses such records, and the decision side
// must not reinterpret them as covering every object.
func TestSessionOperationAllowedIgnoresIncompleteObjectRules(t *testing.T) {
	p := &appv1.SessionPermissions{
		Operations: sessionKindTable(
			appv1.SessionKindPermission{Group: "", Kind: "Pod", Operations: []string{"get", "logs"}},
		),
		Additions: []appv1.SessionObjectPermission{
			{Cluster: "member-a", Target: appv1.TargetObject{APIVersion: "v1", Kind: "Pod", Namespace: "space", Name: "web"}, Operations: []string{"logs"}},
			{Cluster: "member-a", Target: appv1.TargetObject{APIVersion: "v1", Kind: "Pod", Namespace: "space", Name: "web", UID: "pod-1"}},
		},
		Restrictions: []appv1.SessionObjectPermission{
			{Cluster: "member-a", Target: appv1.TargetObject{APIVersion: "v1", Kind: "Pod", Namespace: "space", Name: "web"}, Operations: []string{"get"}},
		},
	}
	if allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "logs"); !allowed || added {
		t.Fatalf("incomplete additions = (%v, %v), want (true, false)", allowed, added)
	}
	if allowed, added := SessionOperationAllowed(p, "member-a", "", "Pod", "space", "web", "pod-1", "get"); !allowed || added {
		t.Fatalf("a restriction without a UID = (%v, %v), want (true, false)", allowed, added)
	}
}
