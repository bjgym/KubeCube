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
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func duration(d time.Duration) *metav1.Duration { return &metav1.Duration{Duration: d} }

func sessionRef(uid string) *appv1.ObjectRef {
	return &appv1.ObjectRef{Namespace: "kubecube-system", Name: "sess-" + uid, UID: uid}
}

func policy(name string, scope appv1.ModificationPolicyScope, key string) appv1.ModificationApprovalPolicy {
	spec := appv1.ModificationApprovalPolicySpec{Scope: scope}
	switch scope {
	case appv1.ModificationPolicyScopeSession:
		spec.Owner = "alice"
		spec.SessionRef = sessionRef(key)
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

func sessionSpec(uid string) appv1.ModificationApprovalPolicySpec {
	return appv1.ModificationApprovalPolicySpec{
		Scope:      appv1.ModificationPolicyScopeSession,
		Owner:      "alice",
		SessionRef: sessionRef(uid),
	}
}

func sessionMember(uid string, tools ...appv1.ToolName) appv1.ModificationDefaultApproval {
	return appv1.ModificationDefaultApproval{
		Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: uid, Tools: tools,
	}
}

func TestValidatePolicyRejectsMalformedScopes(t *testing.T) {
	cases := []struct {
		name   string
		spec   appv1.ModificationApprovalPolicySpec
		accept bool
	}{
		{"session", sessionSpec("session-uid-1"), true},
		{"tenant", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant, Tenant: "t1"}, true},
		{"project", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject, Project: "p1"}, true},
		{"platform", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform}, true},
		{"session missing sessionRef", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeSession, Owner: "alice"}, false},
		{"session missing owner", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeSession, SessionRef: sessionRef("session-uid-1")}, false},
		{"session missing sessionRef UID", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeSession, Owner: "alice", SessionRef: &appv1.ObjectRef{Namespace: "kubecube-system", Name: "sess-1"}}, false},
		{"session with tenant", func() appv1.ModificationApprovalPolicySpec {
			spec := sessionSpec("session-uid-1")
			spec.Tenant = "t1"
			return spec
		}(), false},
		{"session with project", func() appv1.ModificationApprovalPolicySpec {
			spec := sessionSpec("session-uid-1")
			spec.Project = "p1"
			return spec
		}(), false},
		{"owner scope is gone", appv1.ModificationApprovalPolicySpec{Scope: "owner", Owner: "alice"}, false},
		{"tenant with sessionRef", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant, Tenant: "t1", SessionRef: sessionRef("session-uid-1")}, false},
		{"project with sessionRef", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject, Project: "p1", SessionRef: sessionRef("session-uid-1")}, false},
		{"platform with sessionRef", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopePlatform, SessionRef: sessionRef("session-uid-1")}, false},
		{"tenant with owner", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant, Tenant: "t1", Owner: "alice"}, false},
		{"project with owner", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject, Project: "p1", Owner: "alice"}, false},
		{"tenant missing key", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeTenant}, false},
		{"project missing key", appv1.ModificationApprovalPolicySpec{Scope: appv1.ModificationPolicyScopeProject}, false},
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

func TestValidatePolicyDefaultApprovedMembers(t *testing.T) {
	withMembers := func(members ...appv1.ModificationDefaultApproval) appv1.ModificationApprovalPolicySpec {
		spec := sessionSpec("session-uid-1")
		spec.DefaultApprovedMembers = members
		return spec
	}
	manyMembers := func(count int) []appv1.ModificationDefaultApproval {
		members := make([]appv1.ModificationDefaultApproval, 0, count)
		for i := 0; i < count; i++ {
			members = append(members, appv1.ModificationDefaultApproval{
				Cluster: "member-a", Namespace: "shop", Kind: "Deployment",
				Name: fmt.Sprintf("web-%d", i), UID: fmt.Sprintf("uid-%d", i),
				Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			})
		}
		return members
	}

	cases := []struct {
		name   string
		spec   appv1.ModificationApprovalPolicySpec
		accept bool
	}{
		{"session member", withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload)), true},
		{"statefulset scale", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "StatefulSet", Name: "db", UID: "db-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}), true},
		{"daemonset restart and delete", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "DaemonSet", Name: "agent", UID: "agent-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload},
		}), true},
		{"member missing cluster", withMembers(appv1.ModificationDefaultApproval{
			Namespace: "shop", Kind: "Deployment", Name: "web", UID: "target-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}), false},
		{"member missing namespace", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Kind: "Deployment", Name: "web", UID: "target-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}), false},
		{"member missing kind", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Name: "web", UID: "target-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}), false},
		{"member missing name", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "Deployment", UID: "target-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}), false},
		{"member missing UID", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}), false},
		{"member unsupported kind", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "Pod", Name: "web", UID: "target-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestRestartWorkload},
		}), false},
		{"member empty tools", withMembers(sessionMember("target-uid")), false},
		{"member non-request tool", withMembers(sessionMember("target-uid", appv1.ToolResourceApply)), false},
		{"member duplicate tool", withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload, appv1.ToolRequestScaleWorkload)), false},
		{"daemonset cannot scale", withMembers(appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "DaemonSet", Name: "agent", UID: "agent-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}), false},
		{"member tool outside allowedTools", func() appv1.ModificationApprovalPolicySpec {
			spec := withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload))
			spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestRestartWorkload}
			return spec
		}(), false},
		{"member tool subset of allowedTools", func() appv1.ModificationApprovalPolicySpec {
			spec := withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload))
			spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
			return spec
		}(), true},
		{"duplicate member", withMembers(
			sessionMember("target-uid", appv1.ToolRequestScaleWorkload),
			sessionMember("target-uid", appv1.ToolRequestDeleteWorkload),
		), false},
		{"32 members", withMembers(manyMembers(MaxDefaultApprovedMembers)...), true},
		{"33 members", withMembers(manyMembers(MaxDefaultApprovedMembers + 1)...), false},
		{"reject action with members", func() appv1.ModificationApprovalPolicySpec {
			spec := withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload))
			spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject
			return spec
		}(), false},
		{"reject action without members", func() appv1.ModificationApprovalPolicySpec {
			spec := sessionSpec("session-uid-1")
			spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject
			return spec
		}(), true},
		{"tenant cannot default-approve", func() appv1.ModificationApprovalPolicySpec {
			spec := appv1.ModificationApprovalPolicySpec{
				Scope:                  appv1.ModificationPolicyScopeTenant,
				Tenant:                 "t1",
				DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("target-uid", appv1.ToolRequestScaleWorkload)},
			}
			return spec
		}(), false},
		{"project cannot default-approve", func() appv1.ModificationApprovalPolicySpec {
			spec := appv1.ModificationApprovalPolicySpec{
				Scope:                  appv1.ModificationPolicyScopeProject,
				Project:                "p1",
				DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("target-uid", appv1.ToolRequestScaleWorkload)},
			}
			return spec
		}(), false},
		{"platform cannot default-approve", func() appv1.ModificationApprovalPolicySpec {
			spec := appv1.ModificationApprovalPolicySpec{
				Scope:                  appv1.ModificationPolicyScopePlatform,
				DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("target-uid", appv1.ToolRequestScaleWorkload)},
			}
			return spec
		}(), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &appv1.ModificationApprovalPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "kubecube-system"}, Spec: tc.spec}
			err := ValidatePolicy(p)
			if tc.accept && err != nil {
				t.Fatalf("ValidatePolicy: %v", err)
			}
			if !tc.accept && err == nil {
				t.Fatal("ValidatePolicy accepted malformed default-approved members")
			}
		})
	}
}

func TestPoliciesCombineRestrictively(t *testing.T) {
	session := policy("a-session", appv1.ModificationPolicyScopeSession, "session-uid-1")
	session.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestRestartWorkload}
	session.Spec.DecisionTimeout = duration(10 * time.Minute)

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

	policies := []appv1.ModificationApprovalPolicy{unrelated, platform, project, tenant, session}
	resolution := ResolvePolicies(policies, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1", Tenant: "t1", Project: "p1"})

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

func TestSessionPolicyDoesNotCoverAnotherSessionOrOwner(t *testing.T) {
	p := policy("session", appv1.ModificationPolicyScopeSession, "session-uid-1")
	cases := []struct {
		name  string
		match PolicyMatch
		want  bool
	}{
		{"exact session and owner", PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"}, true},
		{"another session", PolicyMatch{Owner: "alice", SessionUID: "session-uid-2"}, false},
		{"another owner of the same uid", PolicyMatch{Owner: "bob", SessionUID: "session-uid-1"}, false},
		{"no session", PolicyMatch{Owner: "alice", Tenant: "t1"}, false},
		{"no owner", PolicyMatch{SessionUID: "session-uid-1", Tenant: "t1"}, false},
		{"tenant context alone", PolicyMatch{Tenant: "t1", Project: "p1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Matches(&p, tc.match); got != tc.want {
				t.Fatalf("Matches = %v, want %v", got, tc.want)
			}
			resolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{p}, tc.match)
			if got := len(resolution.Policies) == 1; got != tc.want {
				t.Fatalf("ResolvePolicies matched = %v, want %v", got, tc.want)
			}
		})
	}
	if Matches(nil, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"}) {
		t.Fatal("a nil policy must not match")
	}

	// Non-session scopes keep matching on their own identity, never on the
	// session or owner context.
	tenant := policy("tenant", appv1.ModificationPolicyScopeTenant, "t1")
	if !Matches(&tenant, PolicyMatch{Owner: "bob", SessionUID: "session-uid-9", Tenant: "t1"}) {
		t.Fatal("a tenant policy must match its tenant regardless of session or owner")
	}
	project := policy("project", appv1.ModificationPolicyScopeProject, "p1")
	if !Matches(&project, PolicyMatch{Owner: "bob", SessionUID: "session-uid-9", Project: "p1"}) {
		t.Fatal("a project policy must match its project regardless of session or owner")
	}
	platform := policy("platform", appv1.ModificationPolicyScopePlatform, "")
	if !Matches(&platform, PolicyMatch{Owner: "bob", SessionUID: "session-uid-9", Tenant: "t1"}) {
		t.Fatal("a platform policy must match any context")
	}
}

func TestResolvePoliciesCollectsSessionDefaultApprovals(t *testing.T) {
	session := policy("map-z-session", appv1.ModificationPolicyScopeSession, "session-uid-1")
	session.Spec.DefaultApprovedMembers = []appv1.ModificationDefaultApproval{
		sessionMember("uid-web", appv1.ToolRequestScaleWorkload),
		{Cluster: "member-a", Namespace: "shop", Kind: "DaemonSet", Name: "agent", UID: "uid-agent",
			Tools: []appv1.ToolName{appv1.ToolRequestDeleteWorkload}},
	}

	platform := policy("map-a-platform", appv1.ModificationPolicyScopePlatform, "")
	platform.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
	platform.Spec.DecisionTimeout = duration(5 * time.Minute)

	// A matched session policy that fails validation (its member has no UID) is
	// ignored entirely rather than partially applied.
	invalid := policy("map-0-invalid", appv1.ModificationPolicyScopeSession, "session-uid-1")
	invalid.Spec.DefaultApprovedMembers = []appv1.ModificationDefaultApproval{
		{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", Tools: []appv1.ToolName{appv1.ToolRequestDeleteWorkload}},
	}
	unrelated := policy("map-y-unrelated", appv1.ModificationPolicyScopeSession, "session-uid-2")
	unrelated.Spec.DefaultApprovedMembers = []appv1.ModificationDefaultApproval{sessionMember("uid-other", appv1.ToolRequestScaleWorkload)}

	resolution := ResolvePolicies(
		[]appv1.ModificationApprovalPolicy{session, invalid, platform, unrelated},
		PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"},
	)

	if resolution.Reject {
		t.Fatalf("unexpected reject by %+v", resolution.RejectedBy)
	}
	if len(resolution.Policies) != 2 || resolution.Policies[0].Name != platform.Name || resolution.Policies[1].Name != session.Name {
		t.Fatalf("matched policies = %+v, want platform then session sorted by name", resolution.Policies)
	}
	if resolution.Policies[1].UID != string(session.UID) || resolution.Policies[1].Namespace != session.Namespace {
		t.Fatalf("session policy ref = %+v, want its namespace and UID", resolution.Policies[1])
	}
	if resolution.ShortestPolicy != 5*time.Minute {
		t.Fatalf("shortest timeout = %s, want 5m", resolution.ShortestPolicy)
	}
	if !AllowedTool(appv1.ToolRequestScaleWorkload, resolution) || !AllowedTool(appv1.ToolRequestDeleteWorkload, resolution) {
		t.Fatalf("allowed tools = %v, want scale and delete", resolution.AllowedTools)
	}
	if AllowedTool(appv1.ToolRequestRestartWorkload, resolution) {
		t.Fatal("restart must be denied by the platform policy's allowedTools")
	}

	// Only the valid session policy contributes standing grants, and each grant
	// names the policy it came from.
	if len(resolution.DefaultApprovals) != 2 {
		t.Fatalf("default approvals = %+v, want two members", resolution.DefaultApprovals)
	}
	for _, grant := range resolution.DefaultApprovals {
		if grant.Policy.Name != session.Name || grant.Policy.UID != string(session.UID) {
			t.Fatalf("grant policy = %+v, want the session policy", grant.Policy)
		}
	}

	web := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-web"}
	grant, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, web, resolution)
	if !ok || grant.Policy.Name != session.Name || grant.Member.Name != "web" || grant.Member.UID != "uid-web" {
		t.Fatalf("scale/web grant = %+v (%v)", grant, ok)
	}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestDeleteWorkload, web, resolution); ok {
		t.Fatal("the web grant does not cover delete")
	}
	agent := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "DaemonSet", Name: "agent", UID: "uid-agent"}
	if grant, ok := DefaultApprovalFor(appv1.ToolRequestDeleteWorkload, agent, resolution); !ok || grant.Member.Name != "agent" {
		t.Fatalf("delete/agent grant = %+v (%v)", grant, ok)
	}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestDeleteWorkload, appv1.ModificationTarget{
		Cluster: "member-b", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-web",
	}, resolution); ok {
		t.Fatal("a grant must not cover another cluster")
	}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, appv1.ModificationTarget{
		Cluster: "member-a", Namespace: "other", Kind: "Deployment", Name: "web", UID: "uid-web",
	}, resolution); ok {
		t.Fatal("a grant must not cover another namespace")
	}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, appv1.ModificationTarget{
		Cluster: "member-a", Namespace: "shop", Kind: "StatefulSet", Name: "web", UID: "uid-web",
	}, resolution); ok {
		t.Fatal("a grant must not cover another kind")
	}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, appv1.ModificationTarget{
		Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "api", UID: "uid-web",
	}, resolution); ok {
		t.Fatal("a grant must not cover another name")
	}

	// The resolver reports the grant even when AllowedTools would refuse the
	// tool; the caller must check AllowedTool/Reject before treating it as
	// effective.
	narrow := policy("map-platform-narrow", appv1.ModificationPolicyScopePlatform, "")
	narrow.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestRestartWorkload}
	narrowed := ResolvePolicies([]appv1.ModificationApprovalPolicy{session, narrow}, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if AllowedTool(appv1.ToolRequestScaleWorkload, narrowed) {
		t.Fatal("scale should be denied by the narrower platform policy")
	}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, web, narrowed); !ok {
		t.Fatal("the resolver still reports the standing grant; the caller gates it on AllowedTool")
	}
}

func TestResolvePoliciesRejectWinsOverSessionDefaultApprovals(t *testing.T) {
	session := policy("map-a-session", appv1.ModificationPolicyScopeSession, "session-uid-1")
	session.Spec.DefaultApprovedMembers = []appv1.ModificationDefaultApproval{
		sessionMember("uid-web", appv1.ToolRequestScaleWorkload),
	}
	tenant := policy("map-b-tenant", appv1.ModificationPolicyScopeTenant, "t1")
	tenant.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject

	resolution := ResolvePolicies(
		[]appv1.ModificationApprovalPolicy{session, tenant},
		PolicyMatch{Owner: "alice", SessionUID: "session-uid-1", Tenant: "t1"},
	)
	if !resolution.Reject || resolution.RejectedBy == nil || resolution.RejectedBy.Name != tenant.Name {
		t.Fatalf("reject = %v by %+v, want the tenant guardrail", resolution.Reject, resolution.RejectedBy)
	}
	if len(resolution.Policies) != 2 {
		t.Fatalf("matched policies = %+v, want both the session policy and the rejecting guardrail", resolution.Policies)
	}
	if !AllowedTool(appv1.ToolRequestScaleWorkload, resolution) {
		t.Fatal("no allowedTools were set; the catalogue permits scale")
	}
	// The standalone grant is still reported, but the effective decision is
	// Reject: the submit path checks resolution.Reject before it looks at a
	// default approval.
	web := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-web"}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, web, resolution); !ok {
		t.Fatal("the standalone grant should still be discoverable in the resolution")
	}
	if !resolution.Reject {
		t.Fatal("a rejecting guardrail must keep winning over a standing grant")
	}

	// A session policy may itself choose Reject (without standing grants); it
	// then rejects the requests it governs.
	selfReject := policy("map-c-self-reject", appv1.ModificationPolicyScopeSession, "session-uid-1")
	selfReject.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject
	sessionResolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{selfReject}, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if !sessionResolution.Reject || sessionResolution.RejectedBy == nil || sessionResolution.RejectedBy.Name != selfReject.Name {
		t.Fatalf("session self-reject = %v by %+v, want the session policy", sessionResolution.Reject, sessionResolution.RejectedBy)
	}
	if len(sessionResolution.DefaultApprovals) != 0 {
		t.Fatalf("rejecting session policy default approvals = %+v, want none", sessionResolution.DefaultApprovals)
	}
}

func TestDefaultApprovalForFirstMatchAndPinnedUID(t *testing.T) {
	first := ResolvedDefaultApproval{
		Policy: appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-a", UID: "policy-a"},
		Member: sessionMember("uid-1", appv1.ToolRequestScaleWorkload),
	}
	second := ResolvedDefaultApproval{
		Policy: appv1.ObjectRef{Namespace: "kubecube-system", Name: "map-b", UID: "policy-b"},
		Member: appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-1",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		},
	}
	resolution := PolicyResolution{DefaultApprovals: []ResolvedDefaultApproval{first, second}}
	target := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-1"}

	grant, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, target, resolution)
	if !ok || grant.Policy.Name != "map-a" {
		t.Fatalf("first matching grant for scale = %+v (%v), want map-a", grant, ok)
	}
	grant, ok = DefaultApprovalFor(appv1.ToolRequestDeleteWorkload, target, resolution)
	if !ok || grant.Policy.Name != "map-b" {
		t.Fatalf("first matching grant for delete = %+v (%v), want map-b", grant, ok)
	}

	// The matcher deliberately ignores the target UID: the caller must compare
	// the pinned UID against the grant before executing.
	staleTarget := target
	staleTarget.UID = "uid-2"
	if grant, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, staleTarget, resolution); !ok || grant.Member.UID != "uid-1" {
		t.Fatalf("matcher should return the identity match so the caller can detect the stale UID, got %+v (%v)", grant, ok)
	}

	if grant, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, target, PolicyResolution{}); ok || grant != nil {
		t.Fatalf("empty resolution = %+v (%v), want no match", grant, ok)
	}
}

func TestPolicyKeyAndNameForSessionScope(t *testing.T) {
	session := policy("session", appv1.ModificationPolicyScopeSession, "session-uid-1")
	if got := PolicyKey(&session); got != "session-uid-1" {
		t.Fatalf("session PolicyKey = %q, want the session UID", got)
	}
	noRef := session
	noRef.Spec.SessionRef = nil
	if got := PolicyKey(&noRef); got != "" {
		t.Fatalf("session PolicyKey without a sessionRef = %q, want empty", got)
	}
	tenant := policy("tenant", appv1.ModificationPolicyScopeTenant, "t1")
	if got := PolicyKey(&tenant); got != "t1" {
		t.Fatalf("tenant PolicyKey = %q", got)
	}
	project := policy("project", appv1.ModificationPolicyScopeProject, "p1")
	if got := PolicyKey(&project); got != "p1" {
		t.Fatalf("project PolicyKey = %q", got)
	}
	platform := policy("platform", appv1.ModificationPolicyScopePlatform, "")
	if got := PolicyKey(&platform); got != "" {
		t.Fatalf("platform PolicyKey = %q, want empty", got)
	}
	if got := PolicyKey(nil); got != "" {
		t.Fatalf("nil PolicyKey = %q, want empty", got)
	}

	name := PolicyName(appv1.ModificationPolicyScopeSession, "session-uid-1")
	if again := PolicyName(appv1.ModificationPolicyScopeSession, "session-uid-1"); name != again {
		t.Fatalf("policy name is not deterministic: %s != %s", name, again)
	}
	if !strings.HasPrefix(name, "map-session-") {
		t.Fatalf("session policy name = %q, want the map-session- prefix", name)
	}
	if other := PolicyName(appv1.ModificationPolicyScopeSession, "session-uid-2"); other == name {
		t.Fatalf("different sessions collided on policy name %s", name)
	}
	if tenantName := PolicyName(appv1.ModificationPolicyScopeTenant, "session-uid-1"); tenantName == name {
		t.Fatalf("session and tenant policy names collide: %s", name)
	}
	if projectName := PolicyName(appv1.ModificationPolicyScopeProject, "session-uid-1"); projectName != PolicyName(appv1.ModificationPolicyScopeProject, "session-uid-1") {
		t.Fatalf("project policy name is not deterministic: %s", projectName)
	}
}
