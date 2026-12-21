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

package install

import (
	"context"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// The onboarding credential is one per cluster: the member's warden needs the
// chart's warden role for its ongoing sync, and it needs to read and patch its
// own Cluster object so the scoped credential can be recorded there. A single
// shared account would let every member patch every other member's Cluster.
func TestOnboardingObjectsAreScopedToOneCluster(t *testing.T) {
	sa, role, ownBinding, wardenBinding := onboardingObjects("member-a", "kubecube-system")

	if sa.Name != onboardingIdentityName("member-a") || sa.Namespace != "kubecube-system" {
		t.Errorf("ServiceAccount = %v/%v, want the deterministic identity in kubecube-system", sa.Namespace, sa.Name)
	}
	if role.Name != sa.Name {
		t.Errorf("ClusterRole name = %q, want the ServiceAccount's name %q", role.Name, sa.Name)
	}
	if len(role.Rules) != 1 {
		t.Fatalf("ClusterRole has %d rules, want exactly the one per-cluster rule", len(role.Rules))
	}
	rule := role.Rules[0]
	if len(rule.ResourceNames) != 1 || rule.ResourceNames[0] != "member-a" {
		t.Errorf("ClusterRole resourceNames = %v, want only this cluster", rule.ResourceNames)
	}
	if len(rule.Verbs) != 2 || rule.Verbs[0] != "get" || rule.Verbs[1] != "patch" {
		t.Errorf("ClusterRole verbs = %v, want get and patch", rule.Verbs)
	}
	if ownBinding.RoleRef.Name != role.Name {
		t.Errorf("own binding roleRef = %q, want %q", ownBinding.RoleRef.Name, role.Name)
	}
	if wardenBinding.RoleRef.Name != wardenRoleName {
		t.Errorf("warden binding roleRef = %q, want %q", wardenBinding.RoleRef.Name, wardenRoleName)
	}
	for _, binding := range []*rbacv1.ClusterRoleBinding{ownBinding, wardenBinding} {
		if len(binding.Subjects) != 1 || binding.Subjects[0].Name != sa.Name ||
			binding.Subjects[0].Namespace != "kubecube-system" {
			t.Errorf("binding %q does not name %v/kubecube-system: %v", binding.Name, sa.Name, binding.Subjects)
		}
	}

	// Another cluster gets another identity and another ClusterRole name.
	other := onboardingIdentityName("member-b")
	if other == sa.Name {
		t.Errorf("two cluster names share onboarding identity %q", other)
	}
}

// The chart owns warden-role. A missing role must fail the mint with a clear
// reason before the operator runs the install and ends up with a member whose
// warden cannot read anything.
func TestEnsureOnboardingIdentityNeedsWardenRole(t *testing.T) {
	cs := fake.NewSimpleClientset()
	if _, err := ensureOnboardingIdentity(context.Background(), cs, "kubecube-system", "member-a"); err == nil || !strings.Contains(err.Error(), wardenRoleName) {
		t.Fatalf("ensureOnboardingIdentity without %v = %v, want an error naming the role", wardenRoleName, err)
	}
}

func TestEnsureOnboardingIdentityIsIdempotent(t *testing.T) {
	cs := fake.NewSimpleClientset(&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: wardenRoleName}})
	ctx := context.Background()

	name, err := ensureOnboardingIdentity(ctx, cs, "kubecube-system", "member-a")
	if err != nil {
		t.Fatalf("first ensure: %v", err)
	}
	if _, err := ensureOnboardingIdentity(ctx, cs, "kubecube-system", "member-a"); err != nil {
		t.Fatalf("second ensure: %v", err)
	}

	if _, err := cs.CoreV1().ServiceAccounts("kubecube-system").Get(ctx, name, metav1.GetOptions{}); err != nil {
		t.Errorf("the ServiceAccount was not created: %v", err)
	}
	role, err := cs.RbacV1().ClusterRoles().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Errorf("the ClusterRole was not created: %v", err)
	} else if len(role.Rules) != 1 || role.Rules[0].ResourceNames[0] != "member-a" {
		t.Errorf("ClusterRole rules = %+v, want the per-cluster rule", role.Rules)
	}
	bindings, err := cs.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list bindings: %v", err)
	}
	if len(bindings.Items) != 2 {
		t.Errorf("got %d ClusterRoleBindings, want the warden binding and the per-cluster binding", len(bindings.Items))
	}
	// The names are what a re-run finds; keep a sanity check that they do not
	// exceed the object-name limit for a cluster name that is long.
	longName := strings.Repeat("a", 200)
	if got := onboardingIdentityName(longName); len(got) > 63 {
		t.Errorf("onboarding identity name length = %d, want at most 63", len(got))
	}
}
