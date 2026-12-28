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

package agent

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func duration(value time.Duration) *metav1.Duration {
	return &metav1.Duration{Duration: value}
}

func validPermission() *appv1.AgentPermission {
	return &appv1.AgentPermission{
		Spec: appv1.AgentPermissionSpec{
			Cluster:    "member-a",
			SessionRef: &appv1.ObjectRef{Namespace: "space", Name: "sess", UID: "sess-uid"},
			Namespaces: []string{"space"},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource},
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
			TTL:        duration(time.Hour),
		},
	}
}

func TestValidateResourceGroup(t *testing.T) {
	// A nil client keeps the namespace read out: these are the group's own
	// rules, and the namespace's are the resourcegroup_namespace tests'.
	valid := &appv1.ResourceGroup{Spec: appv1.ResourceGroupSpec{Cluster: "member-a", Agent: appv1.AgentPolicy{DefaultMode: appv1.SessionModeReadOnly}}}
	if err := ValidateResourceGroup(context.Background(), nil, valid, ""); err != nil {
		t.Fatalf("ValidateResourceGroup: %v", err)
	}

	noCluster := &appv1.ResourceGroup{}
	if err := ValidateResourceGroup(context.Background(), nil, noCluster, ""); err == nil {
		t.Error("a group with no cluster was accepted")
	}

	badMode := &appv1.ResourceGroup{Spec: appv1.ResourceGroupSpec{Cluster: "member-a", Agent: appv1.AgentPolicy{DefaultMode: "write"}}}
	if err := ValidateResourceGroup(context.Background(), nil, badMode, ""); err == nil {
		t.Error("a group with an unknown default mode was accepted")
	}

	moved := &appv1.ResourceGroup{Spec: appv1.ResourceGroupSpec{Cluster: "member-b"}}
	if err := ValidateResourceGroupUpdate(valid, moved); err == nil {
		t.Error("a group's cluster was allowed to move, which would leave its members behind")
	}

	// A template policy is checked on create and on update alike.
	cases := []struct {
		name   string
		policy appv1.TemplatePolicy
	}{
		{name: "duplicate allowed environment template", policy: appv1.TemplatePolicy{AllowedEnvironmentTemplates: []string{"node-mysql", "node-mysql"}}},
		{name: "empty denied middleware name", policy: appv1.TemplatePolicy{DeniedMiddlewareTemplates: []string{""}}},
		{name: "environment template both allowed and denied", policy: appv1.TemplatePolicy{AllowedEnvironmentTemplates: []string{"node-mysql"}, DeniedEnvironmentTemplates: []string{"node-mysql"}}},
		{name: "duplicate denied middleware", policy: appv1.TemplatePolicy{DeniedMiddlewareTemplates: []string{"redis", "redis"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			group := &appv1.ResourceGroup{Spec: appv1.ResourceGroupSpec{Cluster: "member-a", TemplatePolicy: tc.policy}}
			if err := ValidateResourceGroup(context.Background(), nil, group, ""); err == nil {
				t.Error("ValidateResourceGroup accepted an ambiguous template policy")
			}
			updated := group.DeepCopy()
			if err := ValidateResourceGroupUpdate(valid, updated); err == nil {
				t.Error("ValidateResourceGroupUpdate accepted an ambiguous template policy")
			}
		})
	}
}

func TestValidateAgentSession(t *testing.T) {
	valid := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Owner:    appv1.SessionOwner{User: "alice"},
		GroupRef: appv1.GroupRef{Name: "g", UID: "group-uid", Namespace: "space", Cluster: "member-a"},
		Mode:     appv1.SessionModeReadOnly,
		Tools:    []appv1.ToolName{appv1.ToolGetResource},
	}}
	if err := ValidateAgentSession(context.Background(), nil, valid); err != nil {
		t.Fatalf("ValidateAgentSession: %v", err)
	}

	noOwner := *valid
	noOwner.Spec.Owner = appv1.SessionOwner{}
	if err := ValidateAgentSession(context.Background(), nil, &noOwner); err == nil {
		t.Error("a session with no owner was accepted")
	}

	badTool := *valid
	badTool.Spec.Tools = []appv1.ToolName{"drop_tables"}
	if err := ValidateAgentSession(context.Background(), nil, &badTool); err == nil {
		t.Error("a session naming a tool the platform does not offer was accepted")
	}

	changedOwner := *valid
	changedOwner.Spec.Owner = appv1.SessionOwner{User: "bob"}
	if err := ValidateAgentSessionUpdate(context.Background(), nil, valid, &changedOwner); err == nil {
		t.Error("a session's owner was allowed to change")
	}
}

func TestValidateAgentPermission(t *testing.T) {
	if err := ValidateAgentPermission(validPermission()); err != nil {
		t.Fatalf("ValidateAgentPermission: %v", err)
	}

	both := validPermission()
	both.Spec.GroupRef = &appv1.GroupRef{Name: "g", UID: "group-uid"}
	if err := ValidateAgentPermission(both); err == nil {
		t.Error("an authorization naming both a group and a session was accepted")
	}

	neither := validPermission()
	neither.Spec.SessionRef = nil
	if err := ValidateAgentPermission(neither); err == nil {
		t.Error("an authorization naming neither a group nor a session was accepted")
	}

	writeTool := validPermission()
	writeTool.Spec.Tools = []appv1.ToolName{appv1.ToolSandboxApply}
	if err := ValidateAgentPermission(writeTool); err == nil {
		t.Error("an authorization naming a sandbox-write tool was accepted")
	}

	noNamespace := validPermission()
	noNamespace.Spec.Namespaces = nil
	if err := ValidateAgentPermission(noNamespace); err == nil {
		t.Error("an authorization reaching no namespace was accepted, and it would reach every one")
	}

	badKind := validPermission()
	badKind.Spec.Target.Kinds = []string{"Deployment"}
	if err := ValidateAgentPermission(badKind); err == nil {
		t.Error("a kind without a version was accepted, and it is ambiguous between API groups")
	}
}

func TestValidateBaseline(t *testing.T) {
	baseline := &appv1.AgentPermission{Spec: appv1.AgentPermissionSpec{
		Cluster:  "member-a",
		GroupRef: &appv1.GroupRef{Name: "g", UID: "group-uid"},
		Effect:   appv1.PermissionEffectAllow,
		Source:   appv1.PermissionSourceBaseline,
	}}
	if err := ValidateAgentPermission(baseline); err != nil {
		t.Fatalf("ValidateAgentPermission(baseline): %v", err)
	}

	withScope := *baseline
	withScope.Spec = baseline.Spec
	withScope.Spec.Namespaces = []string{"space"}
	if err := ValidateAgentPermission(&withScope); err == nil {
		t.Error("a baseline that stored a scope was accepted, and a baseline is read from live members")
	}

	deny := *baseline
	deny.Spec = baseline.Spec
	deny.Spec.Effect = appv1.PermissionEffectDeny
	if err := ValidateAgentPermission(&deny); err == nil {
		t.Error("a baseline deny was accepted, and a denial is written by a person")
	}
}

func TestValidateAgentPermissionOperations(t *testing.T) {
	operations := validPermission()
	operations.Spec.Tools = nil
	operations.Spec.Operations = []appv1.PermissionOperation{appv1.OperationGet, appv1.OperationList}
	if err := ValidateAgentPermission(operations); err != nil {
		t.Fatalf("operations-only read authorization: %v", err)
	}

	direct := validPermission()
	direct.Spec.Tools = nil
	direct.Spec.Operations = []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationExec}
	direct.Spec.Execution = appv1.ExecutionDirect
	direct.Spec.Constraints.Exec = &appv1.ExecConstraint{Containers: []string{"app"}, Timeout: duration(time.Minute)}
	if err := ValidateAgentPermission(direct); err != nil {
		t.Fatalf("direct operation authorization: %v", err)
	}

	noExecution := validPermission()
	noExecution.Spec.Tools = nil
	noExecution.Spec.Operations = []appv1.PermissionOperation{appv1.OperationDelete}
	if err := ValidateAgentPermission(noExecution); err == nil {
		t.Error("a delete authorization without an execution mode was accepted")
	}

	unknown := validPermission()
	unknown.Spec.Operations = []appv1.PermissionOperation{"drop_database"}
	if err := ValidateAgentPermission(unknown); err == nil {
		t.Error("an unknown operation was accepted")
	}

	execConstraint := validPermission()
	execConstraint.Spec.Tools = nil
	execConstraint.Spec.Operations = []appv1.PermissionOperation{appv1.OperationGet}
	execConstraint.Spec.Constraints.Exec = &appv1.ExecConstraint{Containers: []string{"app"}}
	if err := ValidateAgentPermission(execConstraint); err == nil {
		t.Error("exec constraints without exec were accepted")
	}

	excludeKind := validPermission()
	excludeKind.Spec.Target.ExcludeKinds = []string{"Deployment"}
	if err := ValidateAgentPermission(excludeKind); err == nil {
		t.Error("an ambiguous excluded kind was accepted")
	}

	baselineWithOperation := &appv1.AgentPermission{Spec: appv1.AgentPermissionSpec{
		Cluster:    "member-a",
		GroupRef:   &appv1.GroupRef{Name: "g", UID: "group-uid"},
		Effect:     appv1.PermissionEffectAllow,
		Source:     appv1.PermissionSourceBaseline,
		Operations: []appv1.PermissionOperation{appv1.OperationGet},
	}}
	if err := ValidateAgentPermission(baselineWithOperation); err == nil {
		t.Error("a baseline carrying operations was accepted")
	}
}

func TestValidatePermissionRequest(t *testing.T) {
	valid := &appv1.PermissionRequest{Spec: appv1.PermissionRequestSpec{
		SessionRef:     appv1.ObjectRef{Namespace: "space", Name: "sess", UID: "sess-uid"},
		Namespaces:     []string{"space"},
		Target:         appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
		Tools:          []appv1.ToolName{appv1.ToolGetResource},
		Reason:         "locate the logs",
		IdempotencyKey: "perm-1",
		ArgsDigest:     "sha256:abc",
		TTL:            duration(time.Hour),
	}}
	if err := ValidatePermissionRequest(valid); err != nil {
		t.Fatalf("ValidatePermissionRequest: %v", err)
	}

	changed := valid.DeepCopy()
	changed.Spec.Namespaces = []string{"another"}
	if err := ValidatePermissionRequestUpdate(valid, changed); err == nil {
		t.Error("a permission request changed its scope after submission")
	}
	changed = valid.DeepCopy()
	changed.Status.Phase = appv1.PermissionRequestPhasePending
	if err := ValidatePermissionRequestUpdate(valid, changed); err != nil {
		t.Errorf("status-only update: %v", err)
	}

	noReason := *valid
	noReason.Spec = valid.Spec
	noReason.Spec.Reason = ""
	if err := ValidatePermissionRequest(&noReason); err == nil {
		t.Error("a request with no reason was accepted")
	}

	writeTool := *valid
	writeTool.Spec = valid.Spec
	writeTool.Spec.Tools = []appv1.ToolName{appv1.ToolSandboxApply}
	if err := ValidatePermissionRequest(&writeTool); err == nil {
		t.Error("a request for a write tool was accepted, and approval may only widen what is read")
	}

	noKey := *valid
	noKey.Spec = valid.Spec
	noKey.Spec.IdempotencyKey = ""
	if err := ValidatePermissionRequest(&noKey); err == nil {
		t.Error("a request with no idempotency key was accepted, so a retry could duplicate it")
	}
}

func validChangeRequest() *appv1.ChangeRequest {
	return &appv1.ChangeRequest{
		Spec: appv1.ChangeRequestSpec{
			GroupRef:   appv1.GroupRef{Name: "g", UID: "group-uid", Namespace: "space", Cluster: "member-a"},
			SessionRef: appv1.ObjectRef{Namespace: "space", Name: "sess", UID: "sess-uid"},
			Summary:    "upgrade the image",
			ChangeSet:  appv1.ChangeSet{Namespace: "sandbox", ConfigMapRef: "change-0001", Digest: "sha256:abc", SandboxUID: "sandbox-uid"},
			Evidence:   appv1.Evidence{Digest: "sha256:abc", SandboxUID: "sandbox-uid", DryRun: appv1.EvidencePassed, Policy: appv1.EvidencePassed, SmokeTest: appv1.EvidencePassed},
		},
	}
}

func TestValidateAgentSessionEmbeddedModificationApproval(t *testing.T) {
	session := func(approval *appv1.SessionModificationApproval) *appv1.AgentSession {
		return &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
			Owner:                appv1.SessionOwner{User: "alice"},
			GroupRef:             appv1.GroupRef{Name: "g", UID: "group-uid", Namespace: "space", Cluster: "member-a"},
			Mode:                 appv1.SessionModeSandbox,
			Tools:                []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			ModificationApproval: approval,
		}}
	}
	validApproval := func() *appv1.SessionModificationApproval {
		return &appv1.SessionModificationApproval{
			DecisionTimeout: duration(10 * time.Minute),
			AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
				Cluster: "member-a", Namespace: "space", Kind: "Deployment", Name: "web", UID: "target-uid",
				Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			}},
		}
	}

	if err := ValidateAgentSession(context.Background(), nil, session(validApproval())); err != nil {
		t.Fatalf("a session with a valid embedded policy was refused: %v", err)
	}
	// An empty or absent policy is valid; the API normalizes an empty value to
	// nil before storing it.
	if err := ValidateAgentSession(context.Background(), nil, session(nil)); err != nil {
		t.Fatalf("a session with no embedded policy was refused: %v", err)
	}
	if err := ValidateAgentSession(context.Background(), nil, session(&appv1.SessionModificationApproval{})); err != nil {
		t.Fatalf("a session with an empty embedded policy was refused: %v", err)
	}

	manyMembers := func(count int) []appv1.ModificationDefaultApproval {
		members := make([]appv1.ModificationDefaultApproval, 0, count)
		for i := 0; i < count; i++ {
			members = append(members, appv1.ModificationDefaultApproval{
				Cluster: "member-a", Namespace: "space", Kind: "Deployment",
				Name: "web-" + string(rune('a'+i)), UID: "uid-" + string(rune('a'+i)),
				Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			})
		}
		return members
	}

	cases := []struct {
		name   string
		mutate func(*appv1.SessionModificationApproval)
		accept bool
	}{
		{"reject with members", func(a *appv1.SessionModificationApproval) {
			a.DefaultAction = appv1.ModificationPolicyDefaultActionReject
		}, false},
		{"daemonset scale", func(a *appv1.SessionModificationApproval) {
			a.DefaultApprovedMembers[0].Kind = "DaemonSet"
		}, false},
		{"timeout too short", func(a *appv1.SessionModificationApproval) {
			a.DecisionTimeout = duration(30 * time.Second)
		}, false},
		{"timeout too long", func(a *appv1.SessionModificationApproval) {
			a.DecisionTimeout = duration(25 * time.Hour)
		}, false},
		{"non-request allowed tool", func(a *appv1.SessionModificationApproval) {
			a.AllowedTools = append(a.AllowedTools, appv1.ToolResourceApply)
		}, false},
		{"non-request member tool", func(a *appv1.SessionModificationApproval) {
			a.DefaultApprovedMembers[0].Tools = []appv1.ToolName{appv1.ToolResourceApply}
		}, false},
		{"duplicate member", func(a *appv1.SessionModificationApproval) {
			a.DefaultApprovedMembers = append(a.DefaultApprovedMembers, a.DefaultApprovedMembers[0])
		}, false},
		{"member missing UID", func(a *appv1.SessionModificationApproval) {
			a.DefaultApprovedMembers[0].UID = ""
		}, false},
		{"member tool outside allowed tools", func(a *appv1.SessionModificationApproval) {
			a.AllowedTools = []appv1.ToolName{appv1.ToolRequestDeleteWorkload}
		}, false},
		{"too many members", func(a *appv1.SessionModificationApproval) {
			a.AllowedTools = nil
			a.DefaultApprovedMembers = manyMembers(33)
		}, false},
		{"maximum members", func(a *appv1.SessionModificationApproval) {
			a.AllowedTools = nil
			a.DefaultApprovedMembers = manyMembers(32)
		}, true},
		{"unknown default action", func(a *appv1.SessionModificationApproval) {
			a.DefaultAction = "Approve"
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			approval := validApproval()
			tc.mutate(approval)
			err := ValidateAgentSession(context.Background(), nil, session(approval))
			if tc.accept && err != nil {
				t.Fatalf("ValidateAgentSession: %v", err)
			}
			if !tc.accept && err == nil {
				t.Fatal("ValidateAgentSession accepted a malformed embedded policy")
			}
		})
	}
}

func TestValidateAgentSessionUpdateAllowsPolicyChangeButNotIdentity(t *testing.T) {
	base := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Owner:    appv1.SessionOwner{User: "alice"},
		GroupRef: appv1.GroupRef{Name: "g", UID: "group-uid", Namespace: "space", Cluster: "member-a"},
		Mode:     appv1.SessionModeSandbox,
		Tools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		ModificationApproval: &appv1.SessionModificationApproval{
			AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		},
	}}

	// The owner may add, restrict or clear the embedded policy in place.
	changedPolicy := base.DeepCopy()
	changedPolicy.Spec.ModificationApproval = &appv1.SessionModificationApproval{
		DecisionTimeout: duration(5 * time.Minute),
		AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
	}
	if err := ValidateAgentSessionUpdate(context.Background(), nil, base, changedPolicy); err != nil {
		t.Fatalf("updating a session's embedded policy refused: %v", err)
	}
	if err := ValidateAgentSession(context.Background(), nil, changedPolicy); err != nil {
		t.Fatalf("the updated session policy did not validate: %v", err)
	}
	cleared := base.DeepCopy()
	cleared.Spec.ModificationApproval = nil
	if err := ValidateAgentSessionUpdate(context.Background(), nil, base, cleared); err != nil {
		t.Fatalf("clearing a session's embedded policy refused: %v", err)
	}
	added := base.DeepCopy()
	added.Spec.ModificationApproval = nil
	withPolicy := base.DeepCopy()
	if err := ValidateAgentSessionUpdate(context.Background(), nil, added, withPolicy); err != nil {
		t.Fatalf("adding an embedded policy refused: %v", err)
	}

	// The session's identity, group and mode stay fixed.
	changedOwner := base.DeepCopy()
	changedOwner.Spec.Owner = appv1.SessionOwner{User: "bob"}
	if err := ValidateAgentSessionUpdate(context.Background(), nil, base, changedOwner); err == nil {
		t.Fatal("a session's owner was allowed to change")
	}
	changedGroup := base.DeepCopy()
	changedGroup.Spec.GroupRef.UID = "other-group-uid"
	if err := ValidateAgentSessionUpdate(context.Background(), nil, base, changedGroup); err == nil {
		t.Fatal("a session's group was allowed to change")
	}
	changedMode := base.DeepCopy()
	changedMode.Spec.Mode = appv1.SessionModeReadOnly
	if err := ValidateAgentSessionUpdate(context.Background(), nil, base, changedMode); err == nil {
		t.Fatal("a session's mode was allowed to change")
	}
}

func TestValidateChangeRequest(t *testing.T) {
	if err := ValidateChangeRequest(validChangeRequest()); err != nil {
		t.Fatalf("ValidateChangeRequest: %v", err)
	}

	mismatched := validChangeRequest()
	mismatched.Spec.Evidence.Digest = "sha256:other"
	if err := ValidateChangeRequest(mismatched); err == nil {
		t.Error("a change request whose evidence is about another change set was accepted")
	}

	duplicate := validChangeRequest()
	duplicate.Status.Approvals = []appv1.ApprovalRecord{
		{User: "alice", At: metav1.Now()},
		{User: "alice", At: metav1.Now()},
	}
	if err := ValidateChangeRequest(duplicate); err == nil {
		t.Error("a change request with one person approving twice was accepted")
	}
}

func TestValidateAgentSessionDecisionTimeout(t *testing.T) {
	session := func(timeout *metav1.Duration) *appv1.AgentSession {
		return &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
			Owner:    appv1.SessionOwner{User: "alice"},
			GroupRef: appv1.GroupRef{Name: "g", UID: "group-uid", Namespace: "space", Cluster: "member-a"},
			Mode:     appv1.SessionModeSandbox,
			Tools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			Approval: &appv1.SessionApproval{DecisionTimeout: timeout},
		}}
	}
	if err := ValidateAgentSession(context.Background(), nil, session(nil)); err != nil {
		t.Fatalf("a session inheriting the decision window was refused: %v", err)
	}
	if err := ValidateAgentSession(context.Background(), nil, session(duration(30*time.Minute))); err != nil {
		t.Fatalf("a session with a longer explicit window was refused: %v", err)
	}
	if err := ValidateAgentSession(context.Background(), nil, session(duration(58*time.Second))); err == nil {
		t.Error("a session window shorter than a minute was accepted")
	}
	if err := ValidateAgentSession(context.Background(), nil, session(duration(25*time.Hour))); err == nil {
		t.Error("a session window longer than a day was accepted")
	}
}

func TestValidateChangeRequestUpdate(t *testing.T) {
	old := validChangeRequest()
	old.Status.Phase = appv1.ChangeRequestPhasePending

	accepted := validChangeRequest()
	accepted.Status.Phase = appv1.ChangeRequestPhaseAccepted
	accepted.Status.Requester = "alice"
	accepted.Status.RequiredApprovers = 2
	if err := ValidateChangeRequestUpdate(old, accepted); err == nil {
		t.Error("an accepted change with no approvals was accepted")
	}

	accepted.Status.Approvals = []appv1.ApprovalRecord{
		{User: "alice", At: metav1.Now()},
		{User: "reviewer-a", At: metav1.Now()},
		{User: "reviewer-b", At: metav1.Now()},
	}
	if err := ValidateChangeRequestUpdate(old, accepted); err != nil {
		t.Fatalf("ValidateChangeRequestUpdate: %v", err)
	}

	applied := validChangeRequest()
	applied.Status.Phase = appv1.ChangeRequestPhaseApplied
	if err := ValidateChangeRequestUpdate(old, applied); err == nil {
		t.Error("an applied change was accepted straight from pending, before anyone accepted it")
	}
}
