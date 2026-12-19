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

package modification

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func duration(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }

func policy(name string, scope appv1.ModificationPolicyScope, key string) appv1.ModificationApprovalPolicy {
	spec := appv1.ModificationApprovalPolicySpec{Scope: scope}
	switch scope {
	case appv1.ModificationPolicyScopeOwner:
		spec.Owner = key
	case appv1.ModificationPolicyScopeTenant:
		spec.Tenant = key
	case appv1.ModificationPolicyScopeProject:
		spec.Project = key
	}
	return appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubecube-system"},
		Spec:       spec,
	}
}

func TestValidatePolicyRejectsMalformedScopes(t *testing.T) {
	cases := []struct {
		name   string
		spec   appv1.ModificationApprovalPolicySpec
		accept bool
	}{
		{"owner", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeOwner, Owner: "alice"}, true},
		{"tenant", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant, Tenant: "t1"}, true},
		{"project", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject, Project: "p1"}, true},
		{"platform", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform}, true},
		{"owner with tenant", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeOwner, Owner: "alice", Tenant: "t1"}, false},
		{"tenant missing key", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant}, false},
		{"platform with key", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, Owner: "alice"}, false},
		{"unknown scope", appv1.ModificationApprovalPolicySpec{Scope: "cluster", Tenant: "t1"}, false},
		{"bad action", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, DefaultAction: "Approve"}, false},
		{"timeout too short", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, DecisionTimeout: duration(30 * time.Second)}, false},
		{"timeout too long", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, DecisionTimeout: duration(25 * time.Hour)}, false},
		{"timeout in bounds", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, DecisionTimeout: duration(10 * time.Minute)}, true},
		{"non-request tool", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, AllowedTools: []appv1.ToolName{appv1.ToolResourceApply}}, false},
		{"duplicate tool", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestScaleWorkload}}, false},
		{"request tools", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &appv1.ModificationApprovalPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "kubecube-system"}, Spec: tc.spec}
			err := ValidatePolicy(p)
			if tc.accept && err != nil {
				t.Fatalf("ValidatePolicy: %v", err)
			}
			if !tc.accept && err == nil {
				t.Fatal("ValidatePolicy accepted malformed policy")
			}
		})
	}
}

func TestPoliciesCombineRestrictively(t *testing.T) {
	owner := policy("a-owner", appv1.ModificationPolicyScopeOwner, "alice")
	owner.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestRestartWorkload}
	owner.Spec.DecisionTimeout = duration(10 * time.Minute)

	tenant := policy("b-tenant", appv1.ModificationPolicyScopeTenant, "t1")
	tenant.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
	tenant.Spec.DecisionTimeout = duration(5 * time.Minute)
	tenant.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject

	project := policy("c-project", appv1.ModificationPolicyScopeProject, "p1")
	project.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	project.Spec.DecisionTimeout = duration(20 * time.Minute)

	platform := policy("d-platform", appv1.ModificationPolicyScopePlatform, "")
	platform.Spec.DecisionTimeout = duration(8 * time.Minute)

	unrelated := policy("e-unrelated", appv1.ModificationPolicyScopeTenant, "other")

	policies := []appv1.ModificationApprovalPolicy{unrelated, platform, project, tenant, owner}
	resolution := ResolvePolicies(policies, PolicyMatch{Owner: "alice", Tenant: "t1", Project: "p1"})

	if !resolution.Reject || resolution.RejectedBy == nil || resolution.RejectedBy.Name != tenant.Name {
		t.Fatalf("Reject = %v by %+v, want tenant policy", resolution.Reject, resolution.RejectedBy)
	}
	if len(resolution.Policies) != 4 {
		t.Fatalf("matched policies = %+v, want 4", resolution.Policies)
	}
	if resolution.ShortestPolicy != 5*time.Minute {
		t.Fatalf("shortest timeout = %s, want 5m", resolution.ShortestPolicy)
	}
	if !AllowedTool(appv1.ToolRequestScaleWorkload, resolution) {
		t.Error("scale should be allowed by the intersection")
	}
	for _, denied := range []appv1.ToolName{appv1.ToolRequestSetContainerImage, appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload} {
		if AllowedTool(denied, resolution) {
			t.Errorf("%s should be denied by the intersection", denied)
		}
	}

	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	if got := EffectiveDeadline(now, duration(2*time.Minute), resolution); !got.Equal(now.Add(2 * time.Minute)) {
		t.Errorf("requested shorter deadline = %s, want 2m", got.Sub(now))
	}
	if got := EffectiveDeadline(now, duration(60*time.Minute), resolution); !got.Equal(now.Add(5 * time.Minute)) {
		t.Errorf("longer requested deadline = %s, want policy 5m", got.Sub(now))
	}
	if got := EffectiveDeadline(now, nil, PolicyResolution{}); !got.Equal(now.Add(DefaultDecisionTimeout)) {
		t.Errorf("default deadline = %s, want %s", got.Sub(now), DefaultDecisionTimeout)
	}
}

func TestOwnerPolicyDoesNotCoverAnotherOwner(t *testing.T) {
	p := policy("owner", appv1.ModificationPolicyScopeOwner, "alice")
	resolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{p}, PolicyMatch{Owner: "bob", Tenant: "t1"})
	if len(resolution.Policies) != 0 || resolution.Reject || resolution.ShortestPolicy != 0 {
		t.Fatalf("unexpected resolution for bob: %+v", resolution)
	}
	if !AllowedTool(appv1.ToolRequestScaleWorkload, resolution) {
		t.Fatal("no policy must leave the catalogue allowed")
	}
}

func TestPolicyNameIsDeterministicPerScope(t *testing.T) {
	a := PolicyName(appv1.ModificationPolicyScopeOwner, "alice")
	b := PolicyName(appv1.ModificationPolicyScopeOwner, "alice")
	c := PolicyName(appv1.ModificationPolicyScopeTenant, "alice")
	if a != b {
		t.Fatalf("policy name is not deterministic: %s != %s", a, b)
	}
	if a == c {
		t.Fatalf("owner and tenant policy names collide: %s", a)
	}
}
