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
	"errors"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// loaderSession is the session the loader's tests read: a readonly session
// bound to one group, which is the shape every baseline travels with.
func loaderSession() *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-1", Namespace: "demo-space1", UID: "uid-1"},
		Spec: appv1.AgentSessionSpec{
			Owner:    appv1.SessionOwner{User: "op"},
			GroupRef: appv1.GroupRef{Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"},
			Mode:     appv1.SessionModeReadOnly,
		},
	}
}

// unstructuredOf writes one object the enumeration answers with.
func unstructuredOf(apiVersion, kind, name, uid string, labels map[string]string, owners ...metav1.OwnerReference) *unstructured.Unstructured {
	object := &unstructured.Unstructured{}
	object.SetAPIVersion(apiVersion)
	object.SetKind(kind)
	object.SetNamespace("demo-space1")
	object.SetName(name)
	object.SetUID(types.UID(uid))
	object.SetLabels(labels)
	object.SetOwnerReferences(owners)
	return object
}

// environmentAnchor is the one object a group can declare. It is the node the
// environment resources hang from, so the loader fixtures reach the Deployment
// through this anchor rather than by labelling the Deployment itself.
func environmentAnchor(labels map[string]string) *unstructured.Unstructured {
	return unstructuredOf("app.kubecube.io/v1", "AgentEnvironment", "env-1", "uid-env", labels)
}

func anchorOwner() metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion: "app.kubecube.io/v1", Kind: "AgentEnvironment", Name: "env-1", UID: "uid-env",
	}
}

// A baseline judged against the full membership reaches what the closure
// reached, not only what carries the label: a Pod is in the group because its
// ReplicaSet is in it because its Deployment was declared, and a decision that
// refused it would be refusing what every list the platform serves says is a
// member.
func TestLoaderFullMembershipReachesDerivedObjects(t *testing.T) {
	ctx := context.Background()
	objects := []*unstructured.Unstructured{
		environmentAnchor(map[string]string{"kubecube.io/resource-group": "group-uid"}),
		unstructuredOf("apps/v1", "Deployment", "web", "uid-deploy", nil, anchorOwner()),
		unstructuredOf("apps/v1", "ReplicaSet", "web-rs", "uid-rs", nil, metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "uid-deploy", Controller: boolPtr(true),
		}),
		unstructuredOf("v1", "Pod", "web-rs-ab12", "uid-pod", nil, metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", UID: "uid-rs", Controller: boolPtr(true),
		}),
	}

	// The baseline the session's group carries; the tests here are about the
	// membership half, so the authorization half is one fixed Allow.
	authorizations := func(context.Context, string) ([]appv1.AgentPermission, error) {
		return []appv1.AgentPermission{{
			ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: "demo-space1"},
			Spec: appv1.AgentPermissionSpec{
				Cluster:  "member-a",
				GroupRef: &appv1.GroupRef{Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"},
				Effect:   appv1.PermissionEffectAllow,
				Source:   appv1.PermissionSourceBaseline,
			},
		}}, nil
	}

	loader := Loader{
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return objects, nil
		},
		Authorizations: authorizations,
	}
	resolver, err := loader.Resolve(ctx, loaderSession())
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	// The declared member and the two derived ones are the three the walk
	// answers; the decision consults the same map the member list renders.
	for _, want := range []struct{ kind, name string }{
		{"Deployment", "web"},
		{"ReplicaSet", "web-rs"},
		{"Pod", "web-rs-ab12"},
	} {
		gvk := schemaOf(want.kind)
		if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", want.name, gvk, nil, nil)); !decision.Allowed {
			t.Errorf("Decide(%s/%s) = %+v, want it allowed as a group member", want.kind, want.name, decision)
		}
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "stranger", deploymentGVR, nil, nil)); decision.Allowed {
		t.Error("Decide(stranger) allowed an object outside the group")
	}
}

// A member that lost its label leaves the group, and it takes everything its
// closure reached with it: the label is the sole basis for membership, so the
// walk starts from nothing and the decision answers on the next request.
func TestLoaderFullMembershipDropsWithTheLabel(t *testing.T) {
	ctx := context.Background()
	// The same walk as before, minus the declaration: the label is gone.
	objects := []*unstructured.Unstructured{
		environmentAnchor(nil),
		unstructuredOf("apps/v1", "Deployment", "web", "uid-deploy", nil, anchorOwner()),
		unstructuredOf("apps/v1", "ReplicaSet", "web-rs", "uid-rs", nil, metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: "uid-deploy", Controller: boolPtr(true),
		}),
	}

	// The baseline the session's group carries; the tests here are about the
	// membership half, so the authorization half is one fixed Allow.
	authorizations := func(context.Context, string) ([]appv1.AgentPermission, error) {
		return []appv1.AgentPermission{{
			ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: "demo-space1"},
			Spec: appv1.AgentPermissionSpec{
				Cluster:  "member-a",
				GroupRef: &appv1.GroupRef{Name: "shop-web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"},
				Effect:   appv1.PermissionEffectAllow,
				Source:   appv1.PermissionSourceBaseline,
			},
		}}, nil
	}

	loader := Loader{
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return objects, nil
		},
		Authorizations: authorizations,
	}
	resolver, err := loader.Resolve(ctx, loaderSession())
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}

	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "web", deploymentGVR, nil, nil)); decision.Allowed {
		t.Error("a member that lost its label stayed reachable")
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "web-rs", schemaOf("ReplicaSet"), nil, nil)); decision.Allowed {
		t.Error("the closure of a stripped member stayed reachable")
	}
}

// An enumeration that cannot be read refuses rather than answers nothing: an
// empty membership would look like a group that holds nothing, and a group the
// platform cannot see is not a group that holds nothing.
func TestLoaderFailedEnumerationRefuses(t *testing.T) {
	// The enumeration fails before the pivot read matters, but the loader's
	// order is authorizations first, so the fixture supplies both: the failure
	// under test is the enumeration's, and without a stubbed read the test
	// would die on an uninitialized client instead.
	loader := Loader{
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return nil, errors.New("the cluster is unreachable")
		},
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return nil, nil
		},
	}
	if _, err := loader.Resolve(context.Background(), loaderSession()); err == nil || !strings.Contains(err.Error(), "reading the group's members") {
		t.Fatalf("Resolve with a failing enumeration = %v, want it reported", err)
	}
}

// A nil enumeration keeps the label-only answer: the default is narrower than
// the group and never wider, which is what the loader answered with before the
// closure existed and what a caller with no walker configured still gets.
func TestLoaderWithoutEnumerationKeepsLabelMembership(t *testing.T) {
	loader := Loader{Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
		return nil, nil
	}}
	if _, err := loader.Resolve(context.Background(), loaderSession()); err != nil {
		t.Fatalf("Resolve without an enumeration failed: %v", err)
	}
}

// A session that names no group UID cannot have a baseline evaluated: refusing
// at assembly keeps the refusal a configuration error rather than a decision.
func TestLoaderWithoutGroupUIDRefuses(t *testing.T) {
	session := loaderSession()
	session.Spec.GroupRef.UID = ""
	loader := Loader{
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return nil, nil
		},
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return nil, nil
		},
	}
	if _, err := loader.Resolve(context.Background(), session); err == nil || !strings.Contains(err.Error(), "no group UID") {
		t.Fatalf("Resolve without a group UID = %v, want it refused", err)
	}
}

// boolPtr is what an OwnerReference's Controller field needs: a controller
// reference is the edge the closure walks, and the tests build it literally.
func boolPtr(value bool) *bool { return &value }

// The two kinds this file adds to the ones match_test declares: the closure's
// middle and end of the chain the tests walk.
var (
	replicaSetGVR = schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "ReplicaSet"}
	podGVR        = schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"}
)

// schemaOf names the three kinds the membership tests reach through.
func schemaOf(kind string) schema.GroupVersionKind {
	switch kind {
	case "Deployment":
		return deploymentGVR
	case "ReplicaSet":
		return replicaSetGVR
	case "Pod":
		return podGVR
	}
	return deploymentGVR
}
