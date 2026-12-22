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

package permission

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// A decision names the authorization it came from by name and by UID: the name
// is what a person reads, and the UID is what distinguishes the object from a
// later one that reuses the name.
func TestDecisionCarriesTheMatchingGrantUID(t *testing.T) {
	ctx := context.Background()
	set := Set{
		Grants: []Grant{
			{
				Name:       "allow-deployments",
				UID:        "allow-uid",
				Effect:     appv1.PermissionEffectAllow,
				Operations: []appv1.PermissionOperation{appv1.OperationGet},
				Scope:      Scope{Namespaces: []string{"demo-space1"}, Kinds: []schema.GroupVersionKind{deploymentGVR}},
			},
			{
				Name:       "deny-web",
				UID:        "deny-uid",
				Effect:     appv1.PermissionEffectDeny,
				Operations: []appv1.PermissionOperation{appv1.OperationGet},
				Scope: Scope{
					Namespaces: []string{"demo-space1"},
					Objects:    []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}},
				},
			},
			{
				Name:     "baseline",
				UID:      "baseline-uid",
				Effect:   appv1.PermissionEffectAllow,
				Baseline: true,
				GroupUID: "group-uid",
			},
		},
		Members: staticMembership{
			"demo-space1/config": true,
		},
	}

	denied := set.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil))
	if denied.Allowed {
		t.Fatalf("the matching deny allowed the object: %+v", denied)
	}
	if denied.Grant != "deny-web" || denied.GrantUID != "deny-uid" {
		t.Errorf("denied decision = grant %q uid %q, want the matching deny and its uid", denied.Grant, denied.GrantUID)
	}

	allowed := set.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "api", deploymentGVR, nil, nil))
	if !allowed.Allowed {
		t.Fatalf("the matching allow did not allow the object: %+v", allowed)
	}
	if allowed.Grant != "allow-deployments" || allowed.GrantUID != "allow-uid" {
		t.Errorf("allowed decision = grant %q uid %q, want the matching allow and its uid", allowed.Grant, allowed.GrantUID)
	}

	baseline := set.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "config", configMapGVR, nil, nil))
	if !baseline.Allowed {
		t.Fatalf("the baseline did not allow a group member: %+v", baseline)
	}
	if baseline.Grant != "baseline" || baseline.GrantUID != "baseline-uid" {
		t.Errorf("baseline decision = grant %q uid %q, want the baseline and its uid", baseline.Grant, baseline.GrantUID)
	}

	unmatched := Set{}.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil))
	if unmatched.GrantUID != "" {
		t.Errorf("an unmatched refusal carries a grant uid: %q", unmatched.GrantUID)
	}
}

// The loader builds each grant from the AgentPermission object, so the UID it
// reads is the object's own; a baseline and a manual authorization both carry
// theirs, and both reach the decision that names them.
func TestLoaderPopulatesGrantUID(t *testing.T) {
	ctx := context.Background()
	session := loaderSession()

	authorizations := func(context.Context, string) ([]appv1.AgentPermission, error) {
		return []appv1.AgentPermission{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: "demo-space1", UID: "baseline-uid"},
				Spec: appv1.AgentPermissionSpec{
					Cluster:  "member-a",
					GroupRef: &appv1.GroupRef{Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"},
					Effect:   appv1.PermissionEffectAllow,
					Source:   appv1.PermissionSourceBaseline,
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "manual-allow", Namespace: "demo-space1", UID: "manual-allow-uid"},
				Spec: appv1.AgentPermissionSpec{
					Cluster:    "member-a",
					GroupRef:   &appv1.GroupRef{Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"},
					SessionRef: &appv1.ObjectRef{Namespace: "demo-space1", Name: "sess-1", UID: "uid-1"},
					Namespaces: []string{"demo-space1"},
					Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
					Operations: []appv1.PermissionOperation{appv1.OperationGet},
					Effect:     appv1.PermissionEffectAllow,
					Source:     appv1.PermissionSourceManual,
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "manual-deny", Namespace: "demo-space1", UID: "manual-deny-uid"},
				Spec: appv1.AgentPermissionSpec{
					Cluster:    "member-a",
					GroupRef:   &appv1.GroupRef{Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"},
					SessionRef: &appv1.ObjectRef{Namespace: "demo-space1", Name: "sess-1", UID: "uid-1"},
					Namespaces: []string{"demo-space1"},
					Target: appv1.PermissionTarget{Objects: []appv1.TargetObject{{
						Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "blocked",
					}}},
					Operations: []appv1.PermissionOperation{appv1.OperationGet},
					Effect:     appv1.PermissionEffectDeny,
					Source:     appv1.PermissionSourceManual,
				},
			},
		}, nil
	}

	objects := []*unstructured.Unstructured{
		environmentAnchor(map[string]string{resourcegroup.Label: "group-uid"}),
		unstructuredOf("apps/v1", "Deployment", "web", "uid-web", nil, anchorOwner()),
		unstructuredOf("v1", "ConfigMap", "config", "uid-config", nil, anchorOwner()),
	}
	loader := Loader{
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return objects, nil
		},
		Authorizations: authorizations,
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	set, ok := resolver.(Set)
	if !ok {
		t.Fatalf("Resolve returned %T, want a Set", resolver)
	}
	wantByUID := map[string]string{
		"baseline-shop-web": "baseline-uid",
		"manual-allow":      "manual-allow-uid",
		"manual-deny":       "manual-deny-uid",
	}
	if len(set.Grants) != len(wantByUID) {
		t.Fatalf("Resolve built %d grants, want %d", len(set.Grants), len(wantByUID))
	}
	for _, grant := range set.Grants {
		if want, found := wantByUID[grant.Name]; !found || grant.UID != want {
			t.Errorf("grant %q carries uid %q, want %q", grant.Name, grant.UID, want)
		}
	}

	baseline := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "config", configMapGVR, nil, nil))
	if !baseline.Allowed || baseline.Grant != "baseline-shop-web" || baseline.GrantUID != "baseline-uid" {
		t.Errorf("baseline decision = %+v, want the baseline grant and its uid", baseline)
	}

	allowed := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "api", deploymentGVR, nil, nil))
	if !allowed.Allowed || allowed.Grant != "manual-allow" || allowed.GrantUID != "manual-allow-uid" {
		t.Errorf("manual allow decision = %+v, want the manual grant and its uid", allowed)
	}

	denied := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "blocked", deploymentGVR, nil, nil))
	if denied.Allowed || denied.Grant != "manual-deny" || denied.GrantUID != "manual-deny-uid" {
		t.Errorf("deny decision = %+v, want the deny grant and its uid", denied)
	}

	items, err := authorizations(ctx, session.Namespace)
	if err != nil {
		t.Fatalf("reading the authorization fixtures: %v", err)
	}
	grant, ok := GrantOf(&items[0], session, time.Now())
	if !ok || grant.UID != "baseline-uid" {
		t.Errorf("GrantOf baseline = %+v (ok=%v), want uid %q", grant, ok, "baseline-uid")
	}
}
