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

func sessionRef(uid string) appv1.ObjectRef {
	return appv1.ObjectRef{Namespace: "shop", Name: "sess-" + uid, UID: uid}
}

// embeddedSessionPolicy is the SessionPolicy the resolver receives for the
// session named by its reference.
func embeddedSessionPolicy(uid, owner string, approval *appv1.SessionModificationApproval) *SessionPolicy {
	return &SessionPolicy{Ref: sessionRef(uid), Owner: owner, Approval: approval}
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

func TestValidateSessionApprovalRejectsMalformedPolicies(t *testing.T) {
	withMembers := func(members ...appv1.ModificationDefaultApproval) *appv1.SessionModificationApproval {
		return &appv1.SessionModificationApproval{DefaultApprovedMembers: members}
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
		policy *appv1.SessionModificationApproval
		accept bool
	}{
		{"nil", nil, true},
		{"empty", &appv1.SessionModificationApproval{}, true},
		{"manual with time", &appv1.SessionModificationApproval{DefaultAction: appv1.ModificationPolicyDefaultActionManual, DecisionTimeout: duration(5 * time.Minute)}, true},
		{"reject without members", &appv1.SessionModificationApproval{DefaultAction: appv1.ModificationPolicyDefaultActionReject}, true},
		{"reject with members", &appv1.SessionModificationApproval{
			DefaultAction:          appv1.ModificationPolicyDefaultActionReject,
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("target-uid", appv1.ToolRequestScaleWorkload)},
		}, false},
		{"reject with auto-approved kind", &appv1.SessionModificationApproval{
			DefaultAction:     appv1.ModificationPolicyDefaultActionReject,
			AutoApprovedKinds: []string{"Deployment"},
		}, false},
		{"auto-approved deployment", &appv1.SessionModificationApproval{AutoApprovedKinds: []string{"Deployment"}}, true},
		{"auto-approved daemonset", &appv1.SessionModificationApproval{AutoApprovedKinds: []string{"DaemonSet"}}, true},
		{"auto-approved unsupported kind", &appv1.SessionModificationApproval{AutoApprovedKinds: []string{"Pod"}}, false},
		{"auto-approved kind duplicated", &appv1.SessionModificationApproval{AutoApprovedKinds: []string{"Deployment", "Deployment"}}, false},
		{"auto-approved daemonset with only scale allowed", &appv1.SessionModificationApproval{
			AllowedTools:      []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			AutoApprovedKinds: []string{"DaemonSet"},
		}, false},
		{"auto-approved deployment with a compatible allowed tool", &appv1.SessionModificationApproval{
			AllowedTools:      []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			AutoApprovedKinds: []string{"Deployment"},
		}, true},
		{"auto-approved kind with a same-kind member", &appv1.SessionModificationApproval{
			AutoApprovedKinds:      []string{"Deployment"},
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("target-uid", appv1.ToolRequestScaleWorkload)},
		}, false},
		{"auto-approved kind with another-kind member", &appv1.SessionModificationApproval{
			AutoApprovedKinds: []string{"Deployment"},
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
				Cluster: "member-a", Namespace: "shop", Kind: "StatefulSet", Name: "db", UID: "db-uid",
				Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			}},
		}, true},
		{"unknown action", &appv1.SessionModificationApproval{DefaultAction: "Approve"}, false},
		{"timeout too short", &appv1.SessionModificationApproval{DecisionTimeout: duration(30 * time.Second)}, false},
		{"timeout too long", &appv1.SessionModificationApproval{DecisionTimeout: duration(25 * time.Hour)}, false},
		{"non-request allowed tool", &appv1.SessionModificationApproval{AllowedTools: []appv1.ToolName{appv1.ToolResourceApply}}, false},
		{"duplicate allowed tool", &appv1.SessionModificationApproval{AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestScaleWorkload}}, false},
		{"deployment member", withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload)), true},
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
		{"member tool outside allowedTools", func() *appv1.SessionModificationApproval {
			policy := withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload))
			policy.AllowedTools = []appv1.ToolName{appv1.ToolRequestRestartWorkload}
			return policy
		}(), false},
		{"member tool subset of allowedTools", func() *appv1.SessionModificationApproval {
			policy := withMembers(sessionMember("target-uid", appv1.ToolRequestScaleWorkload))
			policy.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
			return policy
		}(), true},
		{"duplicate member", withMembers(
			sessionMember("target-uid", appv1.ToolRequestScaleWorkload),
			sessionMember("target-uid", appv1.ToolRequestDeleteWorkload),
		), false},
		{"32 members", withMembers(manyMembers(MaxDefaultApprovedMembers)...), true},
		{"33 members", withMembers(manyMembers(MaxDefaultApprovedMembers + 1)...), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSessionApproval(tc.policy)
			if tc.accept && err != nil {
				t.Fatalf("ValidateSessionApproval: %v", err)
			}
			if !tc.accept && err == nil {
				t.Fatal("ValidateSessionApproval accepted malformed policy")
			}
		})
	}
}

func TestValidateSessionApprovalRequestToleratesOnlyBlankUID(t *testing.T) {
	withoutUID := func() *appv1.SessionModificationApproval {
		return &appv1.SessionModificationApproval{
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
				Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web",
				Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			}},
		}
	}
	if err := ValidateSessionApproval(withoutUID()); err == nil {
		t.Fatal("the stored session policy accepted a default-approved member without a UID")
	}
	if err := ValidateSessionApprovalRequest(withoutUID()); err != nil {
		t.Fatalf("ValidateSessionApprovalRequest refused a member whose UID the API fills from the live object: %v", err)
	}

	// A blank UID tolerates nothing else: the member still has to name its
	// cluster, namespace, kind, name and tools, and the static rules still hold.
	cases := []struct {
		name   string
		mutate func(*appv1.SessionModificationApproval)
		accept bool
	}{
		{"missing cluster", func(p *appv1.SessionModificationApproval) { p.DefaultApprovedMembers[0].Cluster = "" }, false},
		{"missing namespace", func(p *appv1.SessionModificationApproval) { p.DefaultApprovedMembers[0].Namespace = "" }, false},
		{"missing kind", func(p *appv1.SessionModificationApproval) { p.DefaultApprovedMembers[0].Kind = "" }, false},
		{"missing name", func(p *appv1.SessionModificationApproval) { p.DefaultApprovedMembers[0].Name = "" }, false},
		{"empty tools", func(p *appv1.SessionModificationApproval) { p.DefaultApprovedMembers[0].Tools = nil }, false},
		{"non-request tool", func(p *appv1.SessionModificationApproval) {
			p.DefaultApprovedMembers[0].Tools = []appv1.ToolName{appv1.ToolResourceApply}
		}, false},
		{"daemonset scale", func(p *appv1.SessionModificationApproval) { p.DefaultApprovedMembers[0].Kind = "DaemonSet" }, false},
		{"reject with members", func(p *appv1.SessionModificationApproval) {
			p.DefaultAction = appv1.ModificationPolicyDefaultActionReject
		}, false},
		{"auto-approved kind overlapping the blank-UID member", func(p *appv1.SessionModificationApproval) {
			p.AutoApprovedKinds = []string{"Deployment"}
		}, false},
		{"auto-approved unsupported kind", func(p *appv1.SessionModificationApproval) {
			p.AutoApprovedKinds = []string{"Pod"}
		}, false},
		{"duplicate members with blank UID", func(p *appv1.SessionModificationApproval) {
			p.DefaultApprovedMembers = append(p.DefaultApprovedMembers, p.DefaultApprovedMembers[0])
		}, false},
		{"bad timeout", func(p *appv1.SessionModificationApproval) { p.DecisionTimeout = duration(48 * time.Hour) }, false},
		{"member outside allowedTools", func(p *appv1.SessionModificationApproval) {
			p.AllowedTools = []appv1.ToolName{appv1.ToolRequestDeleteWorkload}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := withoutUID()
			tc.mutate(policy)
			err := ValidateSessionApprovalRequest(policy)
			if tc.accept && err != nil {
				t.Fatalf("ValidateSessionApprovalRequest: %v", err)
			}
			if !tc.accept && err == nil {
				t.Fatal("ValidateSessionApprovalRequest accepted a malformed policy")
			}
			if !tc.accept && ValidateSessionApproval(policy) == nil {
				t.Fatal("the full validation accepted a policy the request validation refused")
			}
		})
	}
}

func TestSessionApprovalIsEmpty(t *testing.T) {
	cases := []struct {
		name   string
		policy *appv1.SessionModificationApproval
		empty  bool
	}{
		{"nil", nil, true},
		{"zero value", &appv1.SessionModificationApproval{}, true},
		{"manual", &appv1.SessionModificationApproval{DefaultAction: appv1.ModificationPolicyDefaultActionManual}, true},
		{"empty allowed tools", &appv1.SessionModificationApproval{AllowedTools: []appv1.ToolName{}}, true},
		{"empty members", &appv1.SessionModificationApproval{DefaultApprovedMembers: []appv1.ModificationDefaultApproval{}}, true},
		{"timeout", &appv1.SessionModificationApproval{DecisionTimeout: duration(5 * time.Minute)}, false},
		{"allowed tool", &appv1.SessionModificationApproval{AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload}}, false},
		{"member", &appv1.SessionModificationApproval{DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("uid-1", appv1.ToolRequestScaleWorkload)}}, false},
		{"reject", &appv1.SessionModificationApproval{DefaultAction: appv1.ModificationPolicyDefaultActionReject}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SessionApprovalIsEmpty(tc.policy); got != tc.empty {
				t.Fatalf("SessionApprovalIsEmpty = %v, want %v", got, tc.empty)
			}
		})
	}
}

func TestSessionPolicyOfReadsTheSessionIdentity(t *testing.T) {
	if got := SessionPolicyOf(nil); got != nil {
		t.Fatalf("SessionPolicyOf(nil) = %+v, want nil", got)
	}
	empty := &appv1.AgentSession{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "sess-1", UID: "session-uid-1"}}
	if got := SessionPolicyOf(empty); got != nil {
		t.Fatalf("SessionPolicyOf(session without embedded policy) = %+v, want nil", got)
	}

	approval := &appv1.SessionModificationApproval{
		DefaultAction:          appv1.ModificationPolicyDefaultActionManual,
		AllowedTools:           []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("uid-web", appv1.ToolRequestScaleWorkload)},
	}
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "sess-1", UID: "session-uid-1"},
		Spec: appv1.AgentSessionSpec{
			Owner:                appv1.SessionOwner{User: "alice"},
			ModificationApproval: approval,
		},
	}
	policy := SessionPolicyOf(session)
	if policy == nil {
		t.Fatal("SessionPolicyOf returned nil for a session carrying an embedded policy")
	}
	if policy.Ref != (appv1.ObjectRef{Namespace: "shop", Name: "sess-1", UID: "session-uid-1"}) {
		t.Fatalf("policy reference = %+v, want the session's own identity", policy.Ref)
	}
	if policy.Owner != "alice" {
		t.Fatalf("policy owner = %q, want the session owner", policy.Owner)
	}
	if policy.Approval != approval {
		t.Fatalf("policy approval = %p, want the embedded policy pointer %p", policy.Approval, approval)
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

func TestResolvePoliciesCombinesSessionAndGuardrails(t *testing.T) {
	session := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload},
		DecisionTimeout: duration(10 * time.Minute),
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{
			sessionMember("uid-web", appv1.ToolRequestScaleWorkload),
			{Cluster: "member-a", Namespace: "shop", Kind: "DaemonSet", Name: "agent", UID: "uid-agent",
				Tools: []appv1.ToolName{appv1.ToolRequestDeleteWorkload}},
		},
	})

	tenant := guardrail("b-tenant", appv1.ModificationPolicyScopeTenant, "t1")
	tenant.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
	tenant.Spec.DecisionTimeout = duration(5 * time.Minute)
	tenant.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject

	project := guardrail("c-project", appv1.ModificationPolicyScopeProject, "p1")
	project.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	project.Spec.DecisionTimeout = duration(20 * time.Minute)

	platform := guardrail("d-platform", appv1.ModificationPolicyScopePlatform, "")
	platform.Spec.DecisionTimeout = duration(8 * time.Minute)

	unrelated := guardrail("e-unrelated", appv1.ModificationPolicyScopeTenant, "other")

	guardrails := []appv1.ModificationApprovalPolicy{unrelated, platform, project, tenant}
	resolution := ResolvePolicies(guardrails, session, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1", Tenant: "t1", Project: "p1"})

	if !resolution.Reject || resolution.RejectedBy == nil || resolution.RejectedBy.Name != tenant.Name {
		t.Fatalf("Reject = %v by %+v, want the tenant guardrail", resolution.Reject, resolution.RejectedBy)
	}
	if len(resolution.Policies) != 4 {
		t.Fatalf("matched policies = %+v, want the session policy and three guardrails", resolution.Policies)
	}
	if resolution.Policies[0] != session.Ref {
		t.Fatalf("first recorded policy = %+v, want the session identity %+v", resolution.Policies[0], session.Ref)
	}
	for i, want := range []string{tenant.Name, project.Name, platform.Name} {
		if resolution.Policies[i+1].Name != want {
			t.Fatalf("guardrail %d = %+v, want %s sorted by name", i, resolution.Policies[i+1], want)
		}
	}
	if resolution.ShortestPolicy != 5*time.Minute {
		t.Fatalf("shortest timeout = %s, want 5m", resolution.ShortestPolicy)
	}
	if len(resolution.DefaultApprovals) != 2 {
		t.Fatalf("default approvals = %+v, want the session policy's two grants", resolution.DefaultApprovals)
	}
	for _, grant := range resolution.DefaultApprovals {
		if grant.Policy != session.Ref {
			t.Fatalf("grant policy = %+v, want the session identity %+v", grant.Policy, session.Ref)
		}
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

	// Without the session policy the same guardrails still apply, and the
	// session identity is not recorded.
	guarded := ResolvePolicies(guardrails, nil, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1", Tenant: "t1", Project: "p1"})
	if len(guarded.Policies) != 3 || guarded.Policies[0].Name != tenant.Name {
		t.Fatalf("guardrail-only policies = %+v, want the three guardrails", guarded.Policies)
	}
	if len(guarded.DefaultApprovals) != 0 {
		t.Fatalf("guardrail-only default approvals = %+v, want none", guarded.DefaultApprovals)
	}
}

func TestResolvePoliciesSessionPolicyOnlyCoversItsSessionAndOwner(t *testing.T) {
	approval := &appv1.SessionModificationApproval{
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("uid-web", appv1.ToolRequestScaleWorkload)},
	}
	session := embeddedSessionPolicy("session-uid-1", "alice", approval)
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
			resolution := ResolvePolicies(nil, session, tc.match)
			if got := len(resolution.Policies) == 1; got != tc.want {
				t.Fatalf("ResolvePolicies recorded the session policy = %v (policies %+v), want %v", got, resolution.Policies, tc.want)
			}
			if got := len(resolution.DefaultApprovals) == 1; got != tc.want {
				t.Fatalf("ResolvePolicies collected the session grants = %v, want %v", got, tc.want)
			}
		})
	}

	// A nil session or nil approval contributes nothing.
	if resolution := ResolvePolicies(nil, nil, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"}); len(resolution.Policies) != 0 || len(resolution.DefaultApprovals) != 0 {
		t.Fatalf("nil session contributed %+v", resolution)
	}
	if resolution := ResolvePolicies(nil, embeddedSessionPolicy("session-uid-1", "alice", nil), PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"}); len(resolution.Policies) != 0 {
		t.Fatalf("session without an embedded policy contributed %+v", resolution)
	}

	// A guardrail still matches independently of the session policy.
	tenant := guardrail("tenant", appv1.ModificationPolicyScopeTenant, "t1")
	tenant.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject
	resolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{tenant}, session, PolicyMatch{Owner: "bob", SessionUID: "session-uid-2", Tenant: "t1"})
	if !resolution.Reject || resolution.RejectedBy == nil || resolution.RejectedBy.Name != tenant.Name {
		t.Fatalf("guardrail for another session = %+v, want the tenant rejection", resolution)
	}
	if len(resolution.Policies) != 1 || resolution.Policies[0].Name != tenant.Name {
		t.Fatalf("guardrail for another session recorded %+v, want only the tenant guardrail", resolution.Policies)
	}
}

func TestResolvePoliciesIgnoresAnInvalidSessionPolicy(t *testing.T) {
	// A requested policy with a member missing its UID (or any other static
	// violation) is ignored entirely rather than partially applied; guardrails
	// still apply.
	invalid := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}},
	})
	platform := guardrail("platform", appv1.ModificationPolicyScopePlatform, "")
	platform.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}

	resolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{platform}, invalid, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if len(resolution.Policies) != 1 || resolution.Policies[0].Name != platform.Name {
		t.Fatalf("policies = %+v, want only the valid platform guardrail", resolution.Policies)
	}
	if len(resolution.DefaultApprovals) != 0 {
		t.Fatalf("invalid session policy contributed grants: %+v", resolution.DefaultApprovals)
	}
	if !AllowedTool(appv1.ToolRequestScaleWorkload, resolution) || AllowedTool(appv1.ToolRequestDeleteWorkload, resolution) {
		t.Fatalf("guardrail allowed tools = %v, want only scale", resolution.AllowedTools)
	}

	// A self-rejecting session policy with default-approved members is invalid,
	// so it neither grants nor rejects.
	contradictory := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		DefaultAction:          appv1.ModificationPolicyDefaultActionReject,
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("uid-web", appv1.ToolRequestScaleWorkload)},
	})
	resolution = ResolvePolicies(nil, contradictory, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if resolution.Reject || len(resolution.Policies) != 0 || len(resolution.DefaultApprovals) != 0 {
		t.Fatalf("contradictory session policy contributed %+v", resolution)
	}
}

func TestResolvePoliciesSessionPolicyWithoutGrantsRestricts(t *testing.T) {
	// A session policy may restrict the covered tools and deadline without
	// listing any default-approved member; it then grants nothing but still
	// narrows the resolution and is recorded as the first policy.
	session := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		DecisionTimeout: duration(10 * time.Minute),
	})
	platform := guardrail("platform", appv1.ModificationPolicyScopePlatform, "")
	platform.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}

	resolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{platform}, session,
		PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if len(resolution.Policies) != 2 || resolution.Policies[0] != session.Ref || resolution.Policies[1].Name != platform.Name {
		t.Fatalf("policies = %+v, want the session identity first and then the guardrail", resolution.Policies)
	}
	if len(resolution.DefaultApprovals) != 0 {
		t.Fatalf("a session policy without default-approved members granted %+v", resolution.DefaultApprovals)
	}
	if !AllowedTool(appv1.ToolRequestScaleWorkload, resolution) || AllowedTool(appv1.ToolRequestDeleteWorkload, resolution) {
		t.Fatalf("allowed tools = %v, want only scale", resolution.AllowedTools)
	}
	if resolution.ShortestPolicy != 10*time.Minute {
		t.Fatalf("shortest timeout = %s, want the session's 10m", resolution.ShortestPolicy)
	}
	if resolution.Reject {
		t.Fatal("a restricting session policy must not reject the request")
	}
}

func TestResolvePoliciesGuardrailsCannotGrant(t *testing.T) {
	session := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{
			sessionMember("uid-web", appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload),
		},
	})
	allowAll := guardrail("platform-allow", appv1.ModificationPolicyScopePlatform, "")
	allowAll.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}

	// The guardrail names the same tools but carries no standing grants; only the
	// session's embedded policy grants them.
	resolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{allowAll}, session, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if len(resolution.DefaultApprovals) != 1 || resolution.DefaultApprovals[0].Policy != session.Ref {
		t.Fatalf("default approvals = %+v, want only the session policy's grant", resolution.DefaultApprovals)
	}

	// A narrower guardrail restricts the allowed tool and the grant stays
	// discoverable for the caller to gate on AllowedTool/Reject.
	narrow := guardrail("platform-narrow", appv1.ModificationPolicyScopePlatform, "")
	narrow.Spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	narrowed := ResolvePolicies([]appv1.ModificationApprovalPolicy{narrow}, session, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if !AllowedTool(appv1.ToolRequestScaleWorkload, narrowed) || AllowedTool(appv1.ToolRequestDeleteWorkload, narrowed) {
		t.Fatalf("narrowed allowed tools = %v, want only scale", narrowed.AllowedTools)
	}
	web := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-web"}
	if grant, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, web, narrowed); !ok || grant.Policy != session.Ref {
		t.Fatalf("narrowed grant = %+v (%v), want the session grant", grant, ok)
	}
	if _, ok := DefaultApprovalFor(appv1.ToolRequestDeleteWorkload, web, narrowed); !ok {
		t.Fatal("the resolver still reports the standing delete grant")
	}
}

func TestResolvePoliciesRejectWinsOverSessionDefaultApprovals(t *testing.T) {
	session := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{sessionMember("uid-web", appv1.ToolRequestScaleWorkload)},
	})
	tenant := guardrail("map-b-tenant", appv1.ModificationPolicyScopeTenant, "t1")
	tenant.Spec.DefaultAction = appv1.ModificationPolicyDefaultActionReject

	resolution := ResolvePolicies([]appv1.ModificationApprovalPolicy{tenant}, session, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1", Tenant: "t1"})
	if !resolution.Reject || resolution.RejectedBy == nil || resolution.RejectedBy.Name != tenant.Name {
		t.Fatalf("reject = %v by %+v, want the tenant guardrail", resolution.Reject, resolution.RejectedBy)
	}
	if len(resolution.Policies) != 2 || resolution.Policies[0] != session.Ref || resolution.Policies[1].Name != tenant.Name {
		t.Fatalf("matched policies = %+v, want the session then the rejecting guardrail", resolution.Policies)
	}
	web := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-web"}
	if grant, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, web, resolution); !ok || grant.Policy != session.Ref {
		t.Fatalf("grant = %+v (%v), want the session policy's grant still discoverable", grant, ok)
	}
	if !resolution.Reject {
		t.Fatal("a rejecting guardrail must keep winning over a standing grant")
	}
	if AllowedTool(appv1.ToolRequestScaleWorkload, resolution) != true {
		t.Fatal("no allowedTools were set; the catalogue permits scale")
	}

	// A session policy may itself choose Reject (without standing grants); it
	// then rejects the requests it governs, and records the session identity.
	selfReject := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		DefaultAction: appv1.ModificationPolicyDefaultActionReject,
	})
	sessionResolution := ResolvePolicies(nil, selfReject, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if !sessionResolution.Reject || sessionResolution.RejectedBy == nil || *sessionResolution.RejectedBy != selfReject.Ref {
		t.Fatalf("session self-reject = %v by %+v, want the session policy", sessionResolution.Reject, sessionResolution.RejectedBy)
	}
	if len(sessionResolution.DefaultApprovals) != 0 {
		t.Fatalf("rejecting session policy default approvals = %+v, want none", sessionResolution.DefaultApprovals)
	}
	if len(sessionResolution.Policies) != 1 || sessionResolution.Policies[0] != selfReject.Ref {
		t.Fatalf("session self-reject policies = %+v, want the session identity", sessionResolution.Policies)
	}
}

func TestDefaultApprovalForFirstMatchAndPinnedUID(t *testing.T) {
	sessionRef := appv1.ObjectRef{Namespace: "shop", Name: "sess-1", UID: "session-uid-1"}
	first := ResolvedDefaultApproval{
		Policy: sessionRef,
		Member: sessionMember("uid-1", appv1.ToolRequestScaleWorkload),
	}
	second := ResolvedDefaultApproval{
		Policy: appv1.ObjectRef{Namespace: "shop", Name: "sess-2", UID: "session-uid-2"},
		Member: appv1.ModificationDefaultApproval{
			Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-1",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		},
	}
	resolution := PolicyResolution{DefaultApprovals: []ResolvedDefaultApproval{first, second}}
	target := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-1"}

	grant, ok := DefaultApprovalFor(appv1.ToolRequestScaleWorkload, target, resolution)
	if !ok || grant.Policy != sessionRef {
		t.Fatalf("first matching grant for scale = %+v (%v), want the first session", grant, ok)
	}
	grant, ok = DefaultApprovalFor(appv1.ToolRequestDeleteWorkload, target, resolution)
	if !ok || grant.Policy.Name != "sess-2" {
		t.Fatalf("first matching grant for delete = %+v (%v), want sess-2", grant, ok)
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

func TestAutoApprovedKindResolution(t *testing.T) {
	ref := sessionRef("session-uid-1")
	resolution := PolicyResolution{AutoApprovedKinds: map[string]appv1.ObjectRef{"Deployment": ref}}
	target := appv1.ModificationTarget{Cluster: "member-a", Namespace: "shop", Kind: "Deployment", Name: "web", UID: "uid-1"}

	if got, ok := AutoApprovedKindFor(appv1.ToolRequestScaleWorkload, target, resolution); !ok || got != ref {
		t.Fatalf("AutoApprovedKindFor scale on an auto-approved Deployment = %+v (%v), want %+v", got, ok, ref)
	}
	// A compatible tool is still matched by its own target kind; another kind
	// without a switch is not auto-approved.
	stateful := target
	stateful.Kind = "StatefulSet"
	if got, ok := AutoApprovedKindFor(appv1.ToolRequestScaleWorkload, stateful, resolution); ok {
		t.Fatalf("AutoApprovedKindFor unlisted StatefulSet = %+v (%v), want no match", got, ok)
	}
	// A rejecting resolution wins before the type map is consulted.
	rejected := resolution
	rejected.Reject = true
	if got, ok := AutoApprovedKindFor(appv1.ToolRequestScaleWorkload, target, rejected); ok {
		t.Fatalf("AutoApprovedKindFor with a rejecting resolution = %+v (%v), want no match", got, ok)
	}
	// A tool with no compatible kind cannot use the switch.
	if got, ok := AutoApprovedKindFor(appv1.ToolResourceApply, target, resolution); ok {
		t.Fatalf("AutoApprovedKindFor a non-request tool = %+v (%v), want no match", got, ok)
	}

	// Only the session policy populates the map, with the session's own
	// reference; guardrails cannot contribute an auto-approved kind.
	session := embeddedSessionPolicy("session-uid-1", "alice", &appv1.SessionModificationApproval{
		AutoApprovedKinds: []string{"Deployment"},
	})
	resolved := ResolvePolicies(nil, session, PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"})
	if got, ok := resolved.AutoApprovedKinds["Deployment"]; !ok || got != session.Ref {
		t.Fatalf("resolved auto-approved Deployment = %+v (%v), want the session reference %+v", got, ok, session.Ref)
	}
	if got := ResolvePolicies([]appv1.ModificationApprovalPolicy{guardrail("platform", appv1.ModificationPolicyScopePlatform, "")}, nil,
		PolicyMatch{Owner: "alice", SessionUID: "session-uid-1"}); len(got.AutoApprovedKinds) != 0 {
		t.Fatalf("guardrails contributed auto-approved kinds: %+v", got.AutoApprovedKinds)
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
