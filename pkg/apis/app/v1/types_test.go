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

package v1

import (
	"encoding/json"
	"testing"
)

// The shapes below are the ones the design note writes down. Reading them into
// the types pins two things at once: the JSON spelling of every field, which the
// CRD, the token and the platform all depend on, and the fact that what the
// design describes is what these types accept.
//
// The three authorizations that let an agent act — permission, request, change
// request — are pinned together with the session they hang off, because a
// reference one of them keeps is a reference the others must be able to read.

func TestResourceGroupReadsTheDesignedShape(t *testing.T) {
	document := `{
	  "spec": {
	    "displayName": "Shop web",
	    "description": "the storefront",
	    "cluster": "member-a",
	    "scope": {"allowedKinds": ["Deployment", "Service"]},
	    "agent": {"defaultMode": "readonly", "maxSessionTTL": "4h", "sandboxQuotaCap": {"cpu": "1"}}
	  },
	  "status": {
	    "phase": "Ready",
	    "groupUID": "8f2c-4d91",
	    "environment": "prod",
	    "members": {"declared": 1, "derived": 2, "unlabelledWarnings": 0},
	    "observedGeneration": 3
	  }
	}`

	group := ResourceGroup{}
	if err := json.Unmarshal([]byte(document), &group); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if group.Spec.DisplayName != "Shop web" || group.Spec.Cluster != "member-a" {
		t.Errorf("spec = %+v, want the document's fields", group.Spec)
	}
	if len(group.Spec.Scope.AllowedKinds) != 2 || group.Spec.Scope.AllowedKinds[1] != "Service" {
		t.Errorf("scope = %+v, want the allowed kinds", group.Spec.Scope)
	}
	if group.Spec.Agent.DefaultMode != SessionModeReadOnly {
		t.Errorf("defaultMode = %q, want readonly", group.Spec.Agent.DefaultMode)
	}
	if group.Spec.Agent.MaxSessionTTL == nil || group.Spec.Agent.MaxSessionTTL.Duration.String() != "4h0m0s" {
		t.Errorf("maxSessionTTL = %v, want four hours", group.Spec.Agent.MaxSessionTTL)
	}
	if group.Status.GroupUID != "8f2c-4d91" || group.Status.Environment != EnvironmentProd {
		t.Errorf("status = %+v, want the scope key and the environment", group.Status)
	}
	if group.Status.Members.Derived != 2 || group.Status.ObservedGeneration != 3 {
		t.Errorf("status = %+v, want the member counts", group.Status)
	}
}

func TestAgentSessionReadsTheDesignedShape(t *testing.T) {
	document := `{
	  "spec": {
	    "owner": {"user": "alice", "client": "claude-desktop"},
	    "groupRef": {"name": "shop-web", "uid": "8f2c-4d91", "cluster": "member-a", "namespace": "kubecube-project-demo-space1"},
	    "mode": "sandbox",
	    "tools": ["describe_group", "sandbox_apply", "request_permission", "await_request"],
	    "sandbox": {"ttl": "2h", "quotaCap": {"cpu": "1"}}
	  },
	  "status": {
	    "phase": "Ready",
	    "expiresAt": "2026-10-10T14:00:00Z",
	    "sandboxNamespace": "kubecube-agent-sess-7f3a",
	    "sandboxNamespaceUID": "3d91-77aa",
	    "tokenJTI": "jti-1",
	    "smokeTests": [{"name": "st-1", "image": "busybox", "phase": "Succeeded", "exitCode": 0}],
	    "lastUsedAt": "2026-10-10T12:00:00Z",
	    "actions": 37,
	    "usedQuota": {"cpu": "500m"}
	  }
	}`

	session := AgentSession{}
	if err := json.Unmarshal([]byte(document), &session); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if session.Spec.Owner.User != "alice" || session.Spec.GroupRef.UID != "8f2c-4d91" {
		t.Errorf("spec = %+v, want the owner and the group", session.Spec)
	}
	if session.Spec.Mode != SessionModeSandbox || len(session.Spec.Tools) != 4 {
		t.Errorf("spec = %+v, want the mode and the allowlist", session.Spec)
	}
	if session.Status.SandboxNamespace != "kubecube-agent-sess-7f3a" ||
		session.Status.SandboxNamespaceUID != "3d91-77aa" {
		t.Errorf("status = %+v, want the sandbox and its UID", session.Status)
	}
	if session.Status.TokenJTI != "jti-1" || session.Status.Actions != 37 {
		t.Errorf("status = %+v, want the token id and the action count", session.Status)
	}
	if session.Status.ExpiresAt == nil || session.Status.ExpiresAt.IsZero() {
		t.Error("expiresAt is empty, want the session's expiry")
	}
	if _, ok := session.Status.UsedQuota["cpu"]; !ok {
		t.Errorf("usedQuota = %v, want the recorded usage", session.Status.UsedQuota)
	}

	// A smoke test is recorded with the name a receipt polls, so a receipt and
	// the record it reads cannot describe different runs.
	if len(session.Status.SmokeTests) != 1 {
		t.Fatalf("smokeTests = %v, want the recorded run", session.Status.SmokeTests)
	}
	smoke := session.Status.SmokeTests[0]
	if smoke.Name != "st-1" || smoke.Phase != "Succeeded" || smoke.ExitCode == nil || *smoke.ExitCode != 0 {
		t.Errorf("smokeTest = %+v, want the receipt name, phase and exit code", smoke)
	}
}

func TestChangeRequestReadsTheDesignedShape(t *testing.T) {
	document := `{
	  "spec": {
	    "groupRef": {"name": "shop-web", "uid": "8f2c-4d91", "cluster": "member-a", "namespace": "kubecube-project-demo-space1"},
	    "sessionRef": {"namespace": "kubecube-project-demo-space1", "name": "sess-7f3a", "uid": "3d91-77aa"},
	    "summary": "upgrade web image",
	    "changeSet": {"namespace": "kubecube-agent-sess-7f3a", "configMapRef": "change-0001", "digest": "sha256:abc", "sandboxUID": "3d91-77aa"},
	    "evidence": {
	      "digest": "sha256:abc",
	      "sandboxUID": "3d91-77aa",
	      "dryRun": "passed",
	      "policy": "passed",
	      "quota": {"delta": {"cpu": "500m"}, "remaining": {"cpu": "2"}},
	      "smokeTest": "passed"
	    },
	    "idempotencyKey": "cr-1",
	    "argsDigest": "sha256:def"
	  },
	  "status": {
	    "phase": "Accepted",
	    "requester": "admin",
	    "approvals": [{"user": "reviewer-a", "at": "2026-10-10T12:00:00Z"}, {"user": "reviewer-b", "at": "2026-10-10T12:05:00Z"}],
	    "requiredApprovers": 2,
	    "message": "waiting for a person to land it"
	  }
	}`

	request := ChangeRequest{}
	if err := json.Unmarshal([]byte(document), &request); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if request.Spec.SessionRef.UID != "3d91-77aa" || request.Spec.ChangeSet.Digest != "sha256:abc" {
		t.Errorf("spec = %+v, want the session UID and the digest", request.Spec)
	}
	if request.Spec.ChangeSet.Namespace != "kubecube-agent-sess-7f3a" {
		t.Errorf("changeSet = %+v, want the sandbox the executor recorded in", request.Spec.ChangeSet)
	}
	if request.Spec.Evidence.DryRun != EvidencePassed || request.Spec.Evidence.SmokeTest != EvidencePassed {
		t.Errorf("evidence = %+v, want the checks recorded as passed", request.Spec.Evidence)
	}
	if request.Spec.Evidence.Digest != request.Spec.ChangeSet.Digest {
		t.Errorf("evidence digest %q != change set digest %q, and a reviewer approves one set of content",
			request.Spec.Evidence.Digest, request.Spec.ChangeSet.Digest)
	}
	if _, ok := request.Spec.Evidence.Quota.Delta["cpu"]; !ok {
		t.Errorf("quota = %+v, want the estimated delta", request.Spec.Evidence.Quota)
	}
	if request.Status.Phase != ChangeRequestPhaseAccepted {
		t.Errorf("phase = %q, want Accepted", request.Status.Phase)
	}

	// The approval ledger is what makes "two distinct people" expressible; a
	// single decidedBy field could not carry it.
	if len(request.Status.Approvals) != 2 || request.Status.Approvals[1].User != "reviewer-b" {
		t.Errorf("approvals = %+v, want both approvers recorded", request.Status.Approvals)
	}
	if request.Status.RequiredApprovers != 2 {
		t.Errorf("requiredApprovers = %d, want the bar stored with the request", request.Status.RequiredApprovers)
	}
	if request.Status.Requester != "admin" {
		t.Errorf("requester = %q, want the session owner recorded", request.Status.Requester)
	}
}

func TestAgentPermissionReadsTheDesignedShape(t *testing.T) {
	document := `{
	  "spec": {
	    "cluster": "member-a",
	    "sessionRef": {"namespace": "kubecube-project-demo-space1", "name": "sess-7f3a", "uid": "3d91-77aa"},
	    "namespaces": ["demo-space1", "demo-space2"],
	    "target": {
	      "kinds": ["apps/v1/Deployment"],
	      "matchLabels": {"app": "shop-web"},
	      "matchAnnotations": {"team": "shop"},
	      "objects": [{"namespace": "demo-space1", "apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}]
	    },
	    "tools": ["get_resource", "get_logs"],
	    "effect": "Allow",
	    "ttl": "2h",
	    "source": "Manual"
	  },
	  "status": {
	    "phase": "Active",
	    "resolved": {"objects": 37, "namespaces": 2, "truncated": false},
	    "absorbedBy": "",
	    "absorbedCount": 0
	  }
	}`

	permission := AgentPermission{}
	if err := json.Unmarshal([]byte(document), &permission); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if permission.Spec.SessionRef == nil || permission.Spec.SessionRef.UID != "3d91-77aa" {
		t.Errorf("sessionRef = %+v, want the session UID", permission.Spec.SessionRef)
	}
	if permission.Spec.Effect != PermissionEffectAllow || permission.Spec.Source != PermissionSourceManual {
		t.Errorf("spec = %+v, want the effect and the source", permission.Spec)
	}
	if len(permission.Spec.Namespaces) != 2 || len(permission.Spec.Target.Kinds) != 1 {
		t.Errorf("spec = %+v, want the namespaces and the kinds", permission.Spec)
	}
	// A kind alone would not identify a type: the object condition carries the
	// API version for exactly that reason.
	if len(permission.Spec.Target.Objects) != 1 || permission.Spec.Target.Objects[0].APIVersion != "apps/v1" {
		t.Errorf("objects = %+v, want the apiVersion beside the kind", permission.Spec.Target.Objects)
	}
	if permission.Spec.TTL == nil || permission.Spec.TTL.Duration.String() != "2h0m0s" {
		t.Errorf("ttl = %v, want two hours", permission.Spec.TTL)
	}
	if permission.Status.Phase != PermissionPhaseActive || permission.Status.Resolved.Objects != 37 {
		t.Errorf("status = %+v, want the phase and the preview", permission.Status)
	}
}

// A baseline is group-scoped and carries no object list: it is evaluated against
// the group's live members, so storing a copy of them would be a snapshot that
// goes stale the moment a member loses its label.
func TestABaselinePermissionNamesTheGroupRatherThanItsMembers(t *testing.T) {
	document := `{
	  "spec": {
	    "cluster": "member-a",
	    "groupRef": {"name": "shop-web", "uid": "8f2c-4d91", "cluster": "member-a", "namespace": "kubecube-project-demo-space1"},
	    "effect": "Allow",
	    "source": "Baseline"
	  }
	}`

	permission := AgentPermission{}
	if err := json.Unmarshal([]byte(document), &permission); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if permission.Spec.GroupRef == nil || permission.Spec.GroupRef.UID != "8f2c-4d91" {
		t.Errorf("groupRef = %+v, want the group", permission.Spec.GroupRef)
	}
	if permission.Spec.SessionRef != nil {
		t.Errorf("sessionRef = %+v, want a baseline to be group-scoped", permission.Spec.SessionRef)
	}
	if len(permission.Spec.Namespaces) != 0 || len(permission.Spec.Target.Objects) != 0 {
		t.Errorf("spec = %+v, want no member snapshot on a baseline", permission.Spec)
	}
}

func TestPermissionRequestReadsTheDesignedShape(t *testing.T) {
	document := `{
	  "spec": {
	    "sessionRef": {"namespace": "kubecube-project-demo-space1", "name": "sess-7f3a", "uid": "3d91-77aa"},
	    "namespaces": ["demo-space1"],
	    "target": {"kinds": ["apps/v1/Deployment"], "objects": [{"namespace": "demo-space1", "apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}]},
	    "tools": ["get_resource", "get_logs"],
	    "reason": "locate the web logs",
	    "ttl": "1h",
	    "idempotencyKey": "perm-1",
	    "argsDigest": "sha256:abc"
	  },
	  "status": {
	    "phase": "Approved",
	    "requester": "admin",
	    "approvals": [{"user": "reviewer-a", "at": "2026-10-10T12:00:00Z"}],
	    "requiredApprovers": 2,
	    "grantRef": {"namespace": "kubecube-project-demo-space1", "name": "perm-abc", "uid": "7a12-9f30"}
	  }
	}`

	request := PermissionRequest{}
	if err := json.Unmarshal([]byte(document), &request); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if request.Spec.SessionRef.UID != "3d91-77aa" || request.Spec.Reason == "" {
		t.Errorf("spec = %+v, want the session UID and the reason", request.Spec)
	}
	if request.Spec.IdempotencyKey != "perm-1" || request.Spec.ArgsDigest != "sha256:abc" {
		t.Errorf("spec = %+v, want the idempotency key and the argument digest", request.Spec)
	}
	if request.Status.GrantRef == nil || request.Status.GrantRef.UID != "7a12-9f30" {
		t.Errorf("grantRef = %+v, want the authorization approval produced", request.Status.GrantRef)
	}
	if request.Status.Phase != PermissionRequestPhaseApproved {
		t.Errorf("phase = %q, want Approved", request.Status.Phase)
	}
}

// The values are the wire format, the enum in the CRD and what the rules
// compare against, so a rename is a break rather than a tidy-up.
func TestEnumValues(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{"group pending", string(GroupPhasePending), "Pending"},
		{"group ready", string(GroupPhaseReady), "Ready"},
		{"group degraded", string(GroupPhaseDegraded), "Degraded"},
		{"session pending", string(SessionPhasePending), "Pending"},
		{"session ready", string(SessionPhaseReady), "Ready"},
		{"session expired", string(SessionPhaseExpired), "Expired"},
		{"session revoked", string(SessionPhaseRevoked), "Revoked"},
		{"mode readonly", string(SessionModeReadOnly), "readonly"},
		{"mode sandbox", string(SessionModeSandbox), "sandbox"},
		{"environment prod", string(EnvironmentProd), "prod"},
		{"environment staging", string(EnvironmentStaging), "staging"},
		{"environment dev", string(EnvironmentDev), "dev"},
		{"change pending", string(ChangeRequestPhasePending), "Pending"},
		{"change accepted", string(ChangeRequestPhaseAccepted), "Accepted"},
		{"change rejected", string(ChangeRequestPhaseRejected), "Rejected"},
		{"change applied", string(ChangeRequestPhaseApplied), "Applied"},
		{"change cancelled", string(ChangeRequestPhaseCancelled), "Cancelled"},
		{"evidence passed", string(EvidencePassed), "passed"},
		{"evidence failed", string(EvidenceFailed), "failed"},
		{"evidence not run", string(EvidenceNotRun), "not-run"},
		{"permission pending", string(PermissionPhasePending), "Pending"},
		{"permission active", string(PermissionPhaseActive), "Active"},
		{"permission expired", string(PermissionPhaseExpired), "Expired"},
		{"permission revoked", string(PermissionPhaseRevoked), "Revoked"},
		{"effect allow", string(PermissionEffectAllow), "Allow"},
		{"effect deny", string(PermissionEffectDeny), "Deny"},
		{"source baseline", string(PermissionSourceBaseline), "Baseline"},
		{"source manual", string(PermissionSourceManual), "Manual"},
		{"source request", string(PermissionSourceRequest), "Request"},
		{"request pending", string(PermissionRequestPhasePending), "Pending"},
		{"request approved", string(PermissionRequestPhaseApproved), "Approved"},
		{"request rejected", string(PermissionRequestPhaseRejected), "Rejected"},
		{"request expired", string(PermissionRequestPhaseExpired), "Expired"},
		{"request cancelled", string(PermissionRequestPhaseCancelled), "Cancelled"},
		{"tool request scale", string(ToolRequestScaleWorkload), "request_scale_workload"},
		{"tool request set image", string(ToolRequestSetContainerImage), "request_set_container_image"},
		{"tool request restart", string(ToolRequestRestartWorkload), "request_restart_workload"},
		{"tool request delete", string(ToolRequestDeleteWorkload), "request_delete_workload"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != tt.want {
				t.Errorf("value = %q, want %q", tt.value, tt.want)
			}
		})
	}
}

// A field nobody filled in must not read as a pass: an empty result is a check
// that was not recorded, and the rules treat anything that is not "passed" as
// not passed.
func TestAnEmptyEvidenceResultIsNotAPass(t *testing.T) {
	empty := EvidenceResult("")

	if empty == EvidencePassed {
		t.Fatal("an empty result equals passed")
	}
	if empty != EvidenceNotRun {
		t.Log("an empty result is distinct from not-run, which the rules already read as not passed")
	}
}

// The tool list is the CRD's enum and the MCP catalogue at once, so it is
// written once and read by both. A tool added to one and not the other is a tool
// the API server refuses before any code can explain why.
func TestToolNamesCoverTheCatalogue(t *testing.T) {
	names := ToolNames()
	if len(names) != 64 {
		t.Fatalf("len(ToolNames()) = %d, want the 64 tools the design now names: 29 base tools, 10 Helm tools and 25 environment tools", len(names))
	}

	seen := make(map[ToolName]bool, len(names))
	for _, name := range names {
		if seen[name] {
			t.Errorf("%s is listed twice", name)
		}
		seen[name] = true
	}

	// The modification request tools belong to the submission group, directly
	// after propose_change and before the agent environment.
	start := -1
	for i, name := range names {
		if name == ToolProposeChange {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatal("ToolNames does not carry propose_change")
	}
	wantSubmission := []ToolName{
		ToolProposeChange,
		ToolRequestScaleWorkload,
		ToolRequestSetContainerImage,
		ToolRequestRestartWorkload,
		ToolRequestDeleteWorkload,
		ToolRequestCreateDeployment,
	}
	if start+len(wantSubmission) > len(names) {
		t.Fatalf("ToolNames ends before the submission group does")
	}
	for i, want := range wantSubmission {
		if got := names[start+i]; got != want {
			t.Errorf("ToolNames()[%d] = %s, want %s in the submission group", start+i, got, want)
		}
	}
}
