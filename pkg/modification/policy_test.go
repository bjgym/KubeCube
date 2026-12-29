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

package modification

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func duration(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }

// guardrail builds an administrator guardrail for one scope key. It never
// carries default-approved members: only a session's embedded policy can.
func guardrail(name string, scope appv1.ModificationPolicyScope, key string) appv1.ModificationApprovalPolicy {
	spec := appv1.ModificationApprovalPolicySpec{Scope: scope}
	switch scope {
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
		{"tenant", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant, Tenant: "t1"}, true},
		{"project", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject, Project: "p1"}, true},
		{"platform", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform}, true},
		{"tenant with project", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant, Tenant: "t1", Project: "p1"}, false},
		{"project with tenant", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject, Project: "p1", Tenant: "t1"}, false},
		{"platform with tenant", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, Tenant: "t1"}, false},
		{"platform with project", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, Project: "p1"}, false},
		{"tenant missing key", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant}, false},
		{"project missing key", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject}, false},
		{"session scope is not a guardrail", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScope("session"), Tenant: "t1"}, false},
		{"session scope with no identity", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScope("session")}, false},
		{"owner scope is gone", appv1.ModificationApprovalPolicySpec{Scope: "owner", Tenant: "t1"}, false},
		{"unknown scope", appv1.ModificationApprovalPolicySpec{Scope: "cluster", Tenant: "t1"}, false},
		{"empty scope", appv1.ModificationApprovalPolicySpec{Tenant: "t1"}, false},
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
	if err := ValidatePolicy(nil); err == nil {
		t.Fatal("ValidatePolicy accepted a nil policy")
	}
}

func TestGuardrailMatches(t *testing.T) {
	tenant := guardrail("tenant", appv1.ModificationPolicyScopeTenant, "t1")
	project := guardrail("project", appv1.ModificationPolicyScopeProject, "p1")
	platform := guardrail("platform", appv1.ModificationPolicyScopePlatform, "")

	cases := []struct {
		name   string
		policy *appv1.ModificationApprovalPolicy
		match  PolicyMatch
		want   bool
	}{
		{"tenant matches its tenant", &tenant, PolicyMatch{Owner: "bob", SessionUID: "s", Tenant: "t1", Project: "p9"}, true},
		{"tenant ignores another tenant", &tenant, PolicyMatch{Owner: "alice", Tenant: "t2", Project: "p1"}, false},
		{"tenant needs a tenant context", &tenant, PolicyMatch{Owner: "alice", Project: "p1"}, false},
		{"project matches its project", &project, PolicyMatch{Owner: "bob", SessionUID: "s", Tenant: "t9", Project: "p1"}, true},
		{"project ignores another project", &project, PolicyMatch{Owner: "alice", Tenant: "t1", Project: "p2"}, false},
		{"project needs a project context", &project, PolicyMatch{Owner: "alice", Tenant: "t1"}, false},
		{"platform matches any context", &platform, PolicyMatch{Owner: "bob", SessionUID: "s", Tenant: "t1", Project: "p1"}, true},
		{"platform matches an empty context", &platform, PolicyMatch{}, true},
		{"nil policy", nil, PolicyMatch{Tenant: "t1", Project: "p1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Matches(tc.policy, tc.match); got != tc.want {
				t.Fatalf("Matches = %v, want %v", got, tc.want)
			}
		})
	}

	// A stale session-scoped policy object is not a guardrail and never matches,
	// even for the session and owner it names.
	stale := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-session-old", Namespace: "kubecube-system"},
		Spec:       appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScope("session"), Tenant: "t1"},
	}
	if Matches(stale, PolicyMatch{Owner: "alice", SessionUID: "s", Tenant: "t1"}) {
		t.Fatal("a session-scoped policy object matched as a guardrail")
	}
}

func TestResolvePoliciesIntersectsMatchesAndShortensTimeout(t *testing.T) {
	// A tenant guardrail that permits two tools and rejects by default, a project
	// guardrail that permits one overlapping tool, and a platform guardrail whose
	// short window bounds the rest.
	tenant := guardrail("b-tenant", appv1.ModificationPolicyScopeTenant, "t1")
	tenant.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
	tenant.Spec.DecisionTimeout = duration(10 * time.Minute)
	tenant.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject

	project := guardrail("c-project", appv1.ModificationPolicyScopeProject, "p1")
	project.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	project.Spec.DecisionTimeout = duration(20 * time.Minute)

	platform := guardrail("d-platform", appv1.ModificationPolicyScopePlatform, "")
	platform.Spec.DecisionTimeout = duration(3 * time.Minute)

	unrelated := guardrail("a-unrelated", appv1.ModificationPolicyScopeTenant, "t2")
	unrelated.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestRestartWorkload}

	guardrails := []appv1.ModificationApprovalPolicy{unrelated, tenant, project, platform}
	resolution := ResolvePolicies(guardrails, PolicyMatch{Owner: "alice", Tenant: "t1", Project: "p1"})

	// Only the matching guardrails are recorded, and the unrelated tenant is not.
	if len(resolution.Policies) != 3 {
		t.Fatalf("matched policies = %+v, want the tenant, project and platform guardrails", resolution.Policies)
	}
	for _, ref := range resolution.Policies {
		if ref.Name == unrelated.Name {
			t.Fatalf("a non-matching guardrail was applied: %+v", resolution.Policies)
		}
	}
	// The intersection is the tool both restricted guardrails permit.
	if !AllowedTool(appv1.ToolRequestScaleWorkload, resolution) {
		t.Error("the intersection dropped the tool both guardrails permit")
	}
	if AllowedTool(appv1.ToolRequestDeleteWorkload, resolution) {
		t.Error("the intersection kept a tool only one guardrail permits")
	}
	if AllowedTool(appv1.ToolRequestRestartWorkload, resolution) {
		t.Error("the intersection kept a tool no matching guardrail permits")
	}
	// Reject wins over every other default.
	if !resolution.Reject || resolution.RejectedBy == nil || resolution.RejectedBy.Name != tenant.Name {
		t.Fatalf("reject = %v by %+v, want the tenant guardrail", resolution.Reject, resolution.RejectedBy)
	}
	// The shortest window bounds the deadline, and an explicit session window
	// replaces the inherited one in either direction.
	if resolution.ShortestPolicy != 3*time.Minute {
		t.Fatalf("shortest policy = %v, want the platform's 3m", resolution.ShortestPolicy)
	}
	now := time.Now()
	if got := EffectiveDeadline(now, nil, resolution); got.Sub(now) != 3*time.Minute {
		t.Fatalf("inherited deadline = %v, want the 3m guardrail", got.Sub(now))
	}
	explicit := 10 * time.Minute
	if got := EffectiveDeadline(now, duration(explicit), resolution); got.Sub(now) != explicit {
		t.Fatalf("explicit session deadline = %v, want the session's 10m", got.Sub(now))
	}
}

func TestSessionDecisionTimeoutOverridesAndValidates(t *testing.T) {
	if got := SessionDecisionTimeout(nil); got != nil {
		t.Fatalf("nil session timeout = %v, want none", got)
	}
	session := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{Approval: &appv1.SessionApproval{}}}
	if got := SessionDecisionTimeout(session); got != nil {
		t.Fatalf("session without an explicit timeout = %v, want inheritance", got)
	}
	explicit := duration(30 * time.Minute)
	session.Spec.Approval.DecisionTimeout = explicit
	if got := SessionDecisionTimeout(session); got == nil || got.Duration != explicit.Duration {
		t.Fatalf("session timeout = %v, want the explicit 30m", got)
	}

	cases := []struct {
		name    string
		timeout *metav1.Duration
		accept  bool
	}{
		{"absent", nil, true},
		{"too short", duration(30 * time.Second), false},
		{"minimum", duration(time.Minute), true},
		{"maximum", duration(24 * time.Hour), true},
		{"too long", duration(25 * time.Hour), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDecisionTimeout(tc.timeout)
			if tc.accept && err != nil {
				t.Fatalf("ValidateDecisionTimeout: %v", err)
			}
			if !tc.accept && err == nil {
				t.Fatal("ValidateDecisionTimeout accepted an out-of-range window")
			}
		})
	}
}

func TestPolicyKeyAndNameForGuardrails(t *testing.T) {
	tenant := guardrail("tenant", appv1.ModificationPolicyScopeTenant, "t1")
	if got := PolicyKey(&tenant); got != "t1" {
		t.Fatalf("tenant PolicyKey = %q", got)
	}
	project := guardrail("project", appv1.ModificationPolicyScopeProject, "p1")
	if got := PolicyKey(&project); got != "p1" {
		t.Fatalf("project PolicyKey = %q", got)
	}
	platform := guardrail("platform", appv1.ModificationPolicyScopePlatform, "")
	if got := PolicyKey(&platform); got != "" {
		t.Fatalf("platform PolicyKey = %q, want empty", got)
	}
	if got := PolicyKey(nil); got != "" {
		t.Fatalf("nil PolicyKey = %q, want empty", got)
	}
	// Rules no longer key a session: the session identity is the reference.
	stale := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "map-session-old", Namespace: "kubecube-system"},
		Spec:       appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScope("session"), Tenant: "t1"},
	}
	if got := PolicyKey(stale); got != "" {
		t.Fatalf("session-scoped PolicyKey = %q, want empty", got)
	}

	name := PolicyName(appv1.ModificationPolicyScopeTenant, "t1")
	if again := PolicyName(appv1.ModificationPolicyScopeTenant, "t1"); name != again {
		t.Fatalf("policy name is not deterministic: %s != %s", name, again)
	}
	if !strings.HasPrefix(name, "map-tenant-") {
		t.Fatalf("tenant policy name = %q, want the map-tenant- prefix", name)
	}
	if other := PolicyName(appv1.ModificationPolicyScopeTenant, "t2"); other == name {
		t.Fatalf("different tenants collided on policy name %s", name)
	}
	if projectName := PolicyName(appv1.ModificationPolicyScopeProject, "t1"); projectName == name {
		t.Fatalf("tenant and project policy names collide: %s", name)
	}
	if platformName := PolicyName(appv1.ModificationPolicyScopePlatform, ""); !strings.HasPrefix(platformName, "map-platform-") {
		t.Fatalf("platform policy name = %q, want the map-platform- prefix", platformName)
	}
}

func TestRefOfAndRefKey(t *testing.T) {
	policy := guardrail("map-platform-abc", appv1.ModificationPolicyScopePlatform, "")
	policy.UID = "policy-uid-1"
	if got := RefOf(policy); got != (appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-platform-abc", UID: "policy-uid-1"}) {
		t.Fatalf("RefOf = %+v, want the guardrail identity", got)
	}
	if got := RefKey(RefOf(policy)); got != "kubecube-system/map-platform-abc/policy-uid-1" {
		t.Fatalf("RefKey = %q", got)
	}
}

func TestInheritedOperationAndSessionOverride(t *testing.T) {
	p := guardrail("defaults", "platform", "")
	p.Spec.DefaultAction = "Reject"
	p.Spec.KindRules = []appv1.KindApprovalRule{{Kind: "Deployment", Operations: []appv1.ApprovalOperation{"scale"}, Action: "Auto"}}
	r := ResolvePolicies([]appv1.ModificationApprovalPolicy{p}, PolicyMatch{})
	target := ApprovalTarget{Kind: "Deployment"}
	if r.InheritedAction(target, "scale") != "Auto" || r.InheritedAction(target, "delete") != "Deny" {
		t.Fatal("operation rules did not override administrator default")
	}
	c := ApprovalConstraints{Default: r.InheritedAction(target, "scale"), Session: &appv1.SessionApproval{DefaultAction: "Manual"}}
	if DecideApproval(c, target, "scale").Action != "Manual" {
		t.Fatal("session override lost")
	}
	p.Spec.KindRules[0].Kind = ""
	if ValidatePolicy(&p) == nil {
		t.Fatal("accepted missing kind")
	}
}
