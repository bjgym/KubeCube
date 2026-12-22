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
)

func allowGrant(name string, scope Scope, tools ...appv1.ToolName) Grant {
	return Grant{Name: name, Effect: appv1.PermissionEffectAllow, Scope: scope, Tools: tools}
}

// A wider authorization covers a narrower one: the list reduces to what a person
// would actually read, and the narrower one is still enforced.
func TestAbsorbFindsAStrictParent(t *testing.T) {
	wide := allowGrant("wide", Scope{Namespaces: []string{"demo-space1"}}, appv1.ToolGetResource, appv1.ToolGetLogs)
	narrow := allowGrant("narrow",
		Scope{Namespaces: []string{"demo-space1"}, Objects: []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}},
		appv1.ToolGetResource)

	active, absorbed := Absorb([]Grant{wide, narrow})

	if len(active) != 1 || active[0].Name != "wide" {
		t.Fatalf("active = %v, want only the wider authorization", names(active))
	}
	if len(absorbed) != 1 || absorbed[0].CoveredBy != "wide" {
		t.Fatalf("absorbed = %+v, want the narrower one covered by the wider one", absorbed)
	}

	// The relation is display only: the decision still reads both.
	set := Set{Grants: []Grant{wide, narrow}}
	want := target("demo-space1", "web", deploymentGVR, nil, nil)
	if decision := set.Decide(context.Background(), appv1.ToolGetResource, want); !decision.Allowed {
		t.Error("the absorbed authorization stopped being enforced")
	}
}

// Two authorizations that overlap without covering each other are both active:
// merging them into a wider one would grant what neither of them does.
func TestAbsorbLeavesPartialOverlapAlone(t *testing.T) {
	left := allowGrant("left", Scope{Namespaces: []string{"demo-space1"}}, appv1.ToolGetResource)
	right := allowGrant("right", Scope{Namespaces: []string{"demo-space2"}}, appv1.ToolGetResource)

	active, absorbed := Absorb([]Grant{left, right})

	if len(active) != 2 || len(absorbed) != 0 {
		t.Fatalf("active = %v absorbed = %+v, want two independent authorizations", names(active), absorbed)
	}
}

// A Deny is a rule somebody wrote to take something away. Reporting it as
// covered by a wider Allow would hide the only rule that refused.
func TestAbsorbNeverCoversADeny(t *testing.T) {
	wide := allowGrant("wide", Scope{Namespaces: []string{"demo-space1"}}, appv1.ToolGetResource)
	deny := Grant{
		Name:   "deny",
		Effect: appv1.PermissionEffectDeny,
		Scope:  Scope{Namespaces: []string{"demo-space1"}},
		Tools:  []appv1.ToolName{appv1.ToolGetResource},
	}

	active, absorbed := Absorb([]Grant{wide, deny})

	if len(absorbed) != 0 {
		t.Fatalf("absorbed = %+v, want a deny never absorbed", absorbed)
	}
	if len(active) != 2 {
		t.Fatalf("active = %v, want both the allow and the deny", names(active))
	}
}

// A baseline is the widest authorization a session has and is not an object a
// person administers, so it neither absorbs nor is absorbed.
func TestAbsorbIgnoresBaselines(t *testing.T) {
	baseline := Grant{Name: "baseline", Effect: appv1.PermissionEffectAllow, Baseline: true, GroupUID: "group-uid"}
	manual := allowGrant("manual",
		Scope{Namespaces: []string{"demo-space1"}, Objects: []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}},
		appv1.ToolGetResource)

	active, absorbed := Absorb([]Grant{baseline, manual})

	if len(absorbed) != 0 {
		t.Fatalf("absorbed = %+v, want the manual one left alone beside the baseline", absorbed)
	}
	if len(active) != 2 {
		t.Fatalf("active = %v, want both", names(active))
	}
}

// In a chain of three, the middle authorization is reported against its own
// parent: a person removing the widest one then learns the middle still covers
// the narrowest, which is the truth a flattened chain would hide.
func TestAbsorbReportsOneLayer(t *testing.T) {
	widest := allowGrant("widest", Scope{Namespaces: []string{"demo-space1"}}, appv1.ToolGetResource)
	middle := allowGrant("middle",
		Scope{Namespaces: []string{"demo-space1"}, Kinds: []schema.GroupVersionKind{deploymentGVR}},
		appv1.ToolGetResource)
	narrowest := allowGrant("narrowest",
		Scope{Namespaces: []string{"demo-space1"}, Kinds: []schema.GroupVersionKind{deploymentGVR}, Objects: []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}},
		appv1.ToolGetResource)

	active, absorbed := Absorb([]Grant{widest, middle, narrowest})

	if len(active) != 1 || active[0].Name != "widest" {
		t.Fatalf("active = %v, want only the widest left", names(active))
	}
	if len(absorbed) != 2 {
		t.Fatalf("absorbed = %+v, want two links", absorbed)
	}
	byName := map[string]string{}
	for _, item := range absorbed {
		byName[item.Grant.Name] = item.CoveredBy
	}
	if byName["middle"] != "widest" {
		t.Errorf("middle is covered by %q, want the widest", byName["middle"])
	}
	if byName["narrowest"] != "middle" {
		t.Errorf("narrowest is covered by %q, want the middle: the relation is one layer deep", byName["narrowest"])
	}
}

// Removing the parent puts the child back in the active list: the relation is
// recomputed from whatever is in force, not stored on the child.
func TestAbsorbRecomputedAfterTheParentGoes(t *testing.T) {
	wide := allowGrant("wide", Scope{Namespaces: []string{"demo-space1"}}, appv1.ToolGetResource)
	narrow := allowGrant("narrow",
		Scope{Namespaces: []string{"demo-space1"}, Objects: []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}},
		appv1.ToolGetResource)

	if _, absorbed := Absorb([]Grant{wide, narrow}); len(absorbed) != 1 {
		t.Fatalf("absorbed = %d, want the child covered", len(absorbed))
	}

	active, absorbed := Absorb([]Grant{narrow})
	if len(absorbed) != 0 || len(active) != 1 || active[0].Name != "narrow" {
		t.Fatalf("after the parent went, active = %v absorbed = %+v, want the child alone", names(active), absorbed)
	}
}

// The auto-approval rule asks this: "does the session already hold this?" A
// request it does hold is one no reviewer has to see.
func TestCoveredBy(t *testing.T) {
	grants := []Grant{allowGrant("wide", Scope{Namespaces: []string{"demo-space1"}}, appv1.ToolGetResource)}
	want := target("demo-space1", "web", deploymentGVR, nil, nil)

	if name, ok := CoveredBy(grants, appv1.ToolGetResource, want); !ok || name != "wide" {
		t.Fatalf("CoveredBy = %q,%v, want the existing authorization", name, ok)
	}
	if _, ok := CoveredBy(grants, appv1.ToolGetLogs, want); ok {
		t.Error("CoveredBy matched a tool the authorization does not grant")
	}
	if _, ok := CoveredBy(grants, appv1.ToolGetResource, target("demo-space2", "web", deploymentGVR, nil, nil)); ok {
		t.Error("CoveredBy matched another namespace")
	}
}

func names(grants []Grant) []string {
	out := make([]string, 0, len(grants))
	for _, grant := range grants {
		out = append(out, grant.Name)
	}
	return out
}
