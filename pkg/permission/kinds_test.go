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
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestKindPolicyRefusesByAllowAndDenyLists(t *testing.T) {
	policy := KindPolicyOf(appv1.Scope{
		AllowedKinds: []string{"apps/Deployment", "v1/ConfigMap"},
		DeniedKinds:  []string{"v1/ConfigMap"},
	})
	if policy.Refuses(deploymentGVR) {
		t.Error("an allowed Deployment kind should not be refused")
	}
	if !policy.Refuses(configMapGVR) {
		t.Error("deny should win when ConfigMap is both allowed and denied")
	}
	if !policy.Refuses(schema.GroupVersionKind{Group: "v1", Version: "v1", Kind: "Secret"}) {
		t.Error("a kind outside a non-empty allow list should be refused")
	}

	// deny wins over allow
	both := KindPolicyOf(appv1.Scope{AllowedKinds: []string{"v1/ConfigMap"}, DeniedKinds: []string{"v1/ConfigMap"}})
	if !both.Refuses(configMapGVR) {
		t.Error("a kind in both lists must be refused: deny wins")
	}

	// an empty allow list allows what is not denied
	denied := KindPolicyOf(appv1.Scope{DeniedKinds: []string{"apps/Deployment"}})
	if !denied.Refuses(deploymentGVR) || denied.Refuses(configMapGVR) {
		t.Error("an empty allow list should allow kinds outside the deny list only")
	}

	// zero value allows all
	if (KindPolicy{}).Refuses(deploymentGVR) {
		t.Error("a zero KindPolicy must allow every kind")
	}
}

// The loader reads the group's scope into the set's kind policy, and the
// decision applies it to explicit grants and baselines alike. The environment
// anchor is structural and exempt.
func TestKindPolicyBoundsDecisionsIncludingExplicitGrants(t *testing.T) {
	ctx := context.Background()
	session := loaderSession()
	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-web", Namespace: "demo-space1", UID: "group-uid"},
		Spec:       appv1.ResourceGroupSpec{Cluster: "member-a", Scope: appv1.Scope{DeniedKinds: []string{"apps/Deployment"}}},
	}

	authorizations := func(context.Context, string) ([]appv1.AgentPermission, error) {
		return []appv1.AgentPermission{{
			ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: "demo-space1", UID: "uid-baseline"},
			Spec: appv1.AgentPermissionSpec{
				Cluster:  "member-a",
				GroupRef: &appv1.GroupRef{Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"},
				Effect:   appv1.PermissionEffectAllow,
				Source:   appv1.PermissionSourceBaseline,
			},
		}, {
			ObjectMeta: metav1.ObjectMeta{Name: "perm-allow-deploy", Namespace: "demo-space1", UID: "uid-allow"},
			Spec: appv1.AgentPermissionSpec{
				Cluster:    "member-a",
				SessionRef: &appv1.ObjectRef{Namespace: "demo-space1", Name: "sess-1", UID: "uid-1"},
				Namespaces: []string{"demo-space1"},
				Target:     appv1.PermissionTarget{Objects: []appv1.TargetObject{{Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}},
				Operations: []appv1.PermissionOperation{appv1.OperationGet},
				Effect:     appv1.PermissionEffectAllow,
				Source:     appv1.PermissionSourceManual,
			},
		}}, nil
	}

	loader := Loader{
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return []*unstructured.Unstructured{
				environmentAnchor(map[string]string{"kubecube.io/resource-group": "group-uid"}),
				unstructuredOf("apps/v1", "Deployment", "web", "uid-deploy", nil, anchorOwner()),
			}, nil
		},
		Authorizations: authorizations,
		Group: func(context.Context, *appv1.AgentSession) (*appv1.ResourceGroup, error) {
			return group, nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil)); decision.Allowed {
		t.Errorf("disallowed kind = %+v, want it refused by the group's kind policy", decision)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "config", configMapGVR, nil, nil)); decision.Allowed {
		t.Errorf("ConfigMap is outside the deny list but not allowed by the group's policy: the explicit grant does not name it, so it must be refused")
	}
	anchorGVR := schema.GroupVersionKind{Group: "app.kubecube.io", Version: "v1", Kind: "AgentEnvironment"}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "env-1", anchorGVR, nil, nil)); !decision.Allowed {
		t.Errorf("anchor decision = %+v, want the structural anchor to remain readable", decision)
	}
}

func TestLoaderRejectsReplacedGroup(t *testing.T) {
	ctx := context.Background()
	session := loaderSession()
	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-web", Namespace: "demo-space1", UID: "other-group"},
	}
	loader := Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) { return nil, nil },
		Group: func(context.Context, *appv1.AgentSession) (*appv1.ResourceGroup, error) {
			return group, nil
		},
	}
	if _, err := loader.Resolve(ctx, session); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("Resolve with a replaced group = %v, want a replacement error", err)
	}
}
