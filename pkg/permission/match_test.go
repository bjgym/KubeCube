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

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

var (
	deploymentGVR = schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}
	configMapGVR  = schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"}
)

func target(namespace, name string, gvk schema.GroupVersionKind, labels, annotations map[string]string) Target {
	return Target{Namespace: namespace, GVK: gvk, Name: name, Labels: labels, Annotations: annotations}
}

func TestScopeMatches(t *testing.T) {
	scope := Scope{
		Namespaces:       []string{"demo-space1"},
		Kinds:            []schema.GroupVersionKind{deploymentGVR},
		MatchLabels:      map[string]string{"app": "shop-web"},
		MatchAnnotations: map[string]string{"team": "shop"},
		Objects:          []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}},
	}

	tests := []struct {
		name   string
		target Target
		want   bool
	}{
		{
			name:   "the object the authorization was written for",
			target: target("demo-space1", "web", deploymentGVR, map[string]string{"app": "shop-web"}, map[string]string{"team": "shop"}),
			want:   true,
		},
		{
			name:   "another namespace",
			target: target("demo-space2", "web", deploymentGVR, map[string]string{"app": "shop-web"}, map[string]string{"team": "shop"}),
		},
		{
			name:   "another kind",
			target: target("demo-space1", "web", configMapGVR, map[string]string{"app": "shop-web"}, map[string]string{"team": "shop"}),
		},
		{
			name:   "the label is gone",
			target: target("demo-space1", "web", deploymentGVR, map[string]string{"app": "other"}, map[string]string{"team": "shop"}),
		},
		{
			name:   "the annotation is gone",
			target: target("demo-space1", "web", deploymentGVR, map[string]string{"app": "shop-web"}, nil),
		},
		{
			name:   "a second object of the same shape",
			target: target("demo-space1", "web-2", deploymentGVR, map[string]string{"app": "shop-web"}, map[string]string{"team": "shop"}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := scope.Matches(tt.target); got != tt.want {
				t.Errorf("Matches = %v, want %v", got, tt.want)
			}
		})
	}
}

// An authorization that states no namespace would otherwise reach every
// namespace in the cluster, which is the shape of a half-written object rather
// than a decision somebody made.
func TestAScopeWithoutNamespacesMatchesNothing(t *testing.T) {
	scope := Scope{Kinds: []schema.GroupVersionKind{deploymentGVR}}
	if scope.Matches(target("demo-space1", "web", deploymentGVR, nil, nil)) {
		t.Error("a scope with no namespaces matched an object, so a missing field would reach the whole cluster")
	}
}

// A Secret's content is never reachable, whatever the authorization says: the
// sandbox can be reproduced without handing over the credentials it used.
func TestNoScopeReachesASecret(t *testing.T) {
	scope := Scope{
		Namespaces: []string{"demo-space1"},
		Kinds:      []schema.GroupVersionKind{{Group: "", Version: "v1", Kind: "Secret"}},
	}
	secret := Target{Namespace: "demo-space1", Name: "credentials", GVK: scope.Kinds[0], Secret: true}
	if scope.Matches(secret) {
		t.Error("Matches(secret) = true, want a Secret's content to be unreachable")
	}
}

func TestCovers(t *testing.T) {
	wide := Scope{Namespaces: []string{"demo-space1", "demo-space2"}}
	narrow := Scope{Namespaces: []string{"demo-space1"}}
	other := Scope{Namespaces: []string{"demo-space3"}}

	if !wide.Covers(narrow) {
		t.Error("the wider namespace set does not cover the narrower one")
	}
	if narrow.Covers(wide) {
		t.Error("the narrower namespace set covers the wider one")
	}
	if wide.Covers(other) {
		t.Error("a namespace set covers one it does not reach")
	}

	byKind := Scope{Namespaces: []string{"demo-space1"}, Kinds: []schema.GroupVersionKind{deploymentGVR}}
	// A scope that pins no kind reaches every kind, so a kind-limited one does
	// not cover it.
	if byKind.Covers(narrow) {
		t.Error("a kind-limited authorization is reported as covering one that reaches every kind")
	}
	byObject := Scope{
		Namespaces: []string{"demo-space1"},
		Objects:    []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}},
	}
	// An authorization with no object list reaches every object its other
	// conditions reach, so it covers one that pins a single object; naming one
	// object does not reach the others.
	unpinned := Scope{Namespaces: []string{"demo-space1"}}
	if !unpinned.Covers(byObject) {
		t.Error("an authorization that pins no object does not cover one that pins one")
	}
	if byObject.Covers(unpinned) {
		t.Error("an authorization that pins one object is reported as covering every object of its namespace")
	}
	// The kind side is conservative in the other direction: an authorization that
	// pins kinds does not cover one that reaches every kind, because the latter
	// reaches objects of kinds the former never looked at.
	if byKind.Covers(byObject) {
		t.Error("a kind-limited authorization is reported as covering one that reaches every kind")
	}
}

// A deny that matches is a refusal wherever it sits: ranking denies by
// specificity would produce a rule an authorization author cannot reason about.
func TestDenyBeatsAllowAtEverySpecificity(t *testing.T) {
	ctx := context.Background()

	set := Set{
		Grants: []Grant{
			{
				Name:   "wide-allow",
				Effect: appv1.PermissionEffectAllow,
				Scope:  Scope{Namespaces: []string{"demo-space1"}},
				Tools:  []appv1.ToolName{appv1.ToolGetResource},
			},
			{
				Name:   "narrow-deny",
				Effect: appv1.PermissionEffectDeny,
				Tools:  []appv1.ToolName{appv1.ToolGetResource},
				Scope: Scope{
					Namespaces: []string{"demo-space1"},
					Objects:    []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}},
				},
			},
		},
	}

	decision := set.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil))
	if decision.Allowed {
		t.Fatalf("Decide = %+v, want the deny to refuse", decision)
	}
	if decision.Grant != "narrow-deny" {
		t.Errorf("Decision.Grant = %q, want the authorization that refused", decision.Grant)
	}

	allowed := set.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "other", deploymentGVR, nil, nil))
	if !allowed.Allowed {
		t.Fatalf("Decide = %+v, want the object the deny does not name to be allowed", allowed)
	}
}

type staticMembership map[string]bool

func (m staticMembership) Contains(_ context.Context, _ string, target Target) bool {
	return m[target.Namespace+"/"+target.Name]
}

// A baseline is evaluated against live membership rather than against a stored
// list, so a member that lost its label stops being reachable on the next
// request rather than at the next reconcile.
func TestBaselineFollowsMembership(t *testing.T) {
	ctx := context.Background()

	set := Set{
		Grants: []Grant{{Name: "baseline", Effect: appv1.PermissionEffectAllow, Baseline: true, GroupUID: "group-uid"}},
		Members: staticMembership{
			"demo-space1/web": true,
		},
	}

	if decision := set.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil)); !decision.Allowed {
		t.Errorf("Decide(member) = %+v, want it allowed by the group", decision)
	}
	if decision := set.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "stranger", deploymentGVR, nil, nil)); decision.Allowed {
		t.Errorf("Decide(stranger) = %+v, want it refused because the group does not hold it", decision)
	}
}

// A baseline whose membership cannot be read is not a baseline that allows
// everything: the visible failure has to be a refusal, not a widening.
func TestBaselineWithoutMembershipRefuses(t *testing.T) {
	set := Set{Grants: []Grant{{Name: "baseline", Effect: appv1.PermissionEffectAllow, Baseline: true, GroupUID: "group-uid"}}}
	if decision := set.Decide(context.Background(), appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil)); decision.Allowed {
		t.Error("a baseline with no membership allowed an object")
	}
}

// The refusal a caller can act on says so, because asking for more scope is the
// only useful next step and a model cannot infer it from a bare "forbidden".
func TestAnOutOfScopeObjectCarriesAHint(t *testing.T) {
	set := Set{}
	decision := set.Decide(context.Background(), appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil))
	if decision.Allowed {
		t.Fatal("an empty set allowed an object")
	}
	if !decision.Hint {
		t.Error("the refusal carries no hint, so a caller cannot tell it may ask for this scope")
	}
}

// The session-control tools are not decided by an authorization, so a grant that
// names one is a grant that would never be consulted.
func TestSessionToolsAreNotDecidedByGrants(t *testing.T) {
	set := Set{Grants: []Grant{{Name: "grant", Effect: appv1.PermissionEffectAllow, Tools: []appv1.ToolName{appv1.ToolRequestPermission}, Scope: Scope{Namespaces: []string{"demo-space1"}}}}}
	decision := set.Decide(context.Background(), appv1.ToolRequestPermission, target("demo-space1", "web", deploymentGVR, nil, nil))
	if decision.Allowed {
		t.Error("a grant answered for a session-control tool")
	}
}

// A grant that has run out stops applying even when it is still listed, because
// the list and the clock are read by different people.
func TestAnExpiredGrantDoesNotApply(t *testing.T) {
	set := Set{Grants: []Grant{{
		Name:      "expired",
		Effect:    appv1.PermissionEffectAllow,
		Tools:     []appv1.ToolName{appv1.ToolGetResource},
		Scope:     Scope{Namespaces: []string{"demo-space1"}},
		ExpiresAt: time.Now().Add(-time.Minute),
	}}}

	if decision := set.Decide(context.Background(), appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil)); decision.Allowed {
		t.Error("an expired authorization allowed an object")
	}
}

// A resolver that was never installed refuses: nil would be a panic in a
// handler, and a panic is not a decision.
func TestAMissingResolverRefuses(t *testing.T) {
	decision := ResolverFrom(context.Background()).Decide(context.Background(), appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil))
	if decision.Allowed {
		t.Error("a context without a resolver allowed an object")
	}
}
