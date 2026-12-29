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

// The P1 session contract is the design document's YAML shape. Reading it
// pins the JSON spelling every other session, the token and the CRD read.
func TestAgentSessionReadsTheThreeLevelShape(t *testing.T) {
	document := `{
	  "spec": {
	    "owner": {"user": "zhangsan", "client": "vscode"},
	    "scope": {
	      "kind": "ResourceGroup",
	      "ref": {"name": "web", "uid": "group-uid", "cluster": "cluster-a", "namespace": "dev"}
	    },
	    "selection": {
	      "mode": "Explicit",
	      "resources": [
	        {"apiVersion": "apps/v1", "kind": "Deployment", "name": "frontend", "uid": "frontend-uid"},
	        {"apiVersion": "app.kubecube.io/v1", "kind": "AgentEnvironment", "name": "env-01", "uid": "env-uid"}
	      ]
	    },
	    "capabilities": ["kubernetes", "environment"],
	    "tools": ["get_logs", "file_read", "file_write"],
	    "approval": {
	      "defaultAction": "Manual",
	      "kindRules": [{"kind": "Deployment", "operations": ["scale"], "action": "Auto"}],
	      "resourceRules": [{"uid": "frontend-uid", "operations": ["scale"], "action": "Manual"}]
	    },
	    "sandbox": {"enabled": false, "ttl": "2h"},
	    "ttl": "2h"
	  }
	}`

	session := AgentSession{}
	if err := json.Unmarshal([]byte(document), &session); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	spec := session.Spec
	if spec.Scope == nil || spec.Scope.Kind != SessionScopeKindResourceGroup ||
		spec.Scope.Ref.Name != "web" || spec.Scope.Ref.UID != "group-uid" ||
		spec.Scope.Ref.Cluster != "cluster-a" || spec.Scope.Ref.Namespace != "dev" {
		t.Fatalf("scope = %+v, want the resource group's identity", spec.Scope)
	}
	if spec.Selection == nil || spec.Selection.Mode != SessionSelectionModeExplicit || len(spec.Selection.Resources) != 2 {
		t.Fatalf("selection = %+v, want the explicit resource set", spec.Selection)
	}
	if spec.Selection.Resources[0].UID != "frontend-uid" || spec.Selection.Resources[1].Kind != "AgentEnvironment" {
		t.Errorf("selection resources = %+v, want the selected UIDs and kinds", spec.Selection.Resources)
	}
	if len(spec.Capabilities) != 2 || spec.Capabilities[0] != SessionCapabilityKubernetes ||
		spec.Capabilities[1] != SessionCapabilityEnvironment {
		t.Errorf("capabilities = %+v, want the two families", spec.Capabilities)
	}
	if spec.Approval == nil || spec.Approval.DefaultAction != ApprovalActionManual {
		t.Fatalf("approval = %+v, want Manual as the default", spec.Approval)
	}
	if len(spec.Approval.KindRules) != 1 || spec.Approval.KindRules[0].Action != ApprovalActionAuto ||
		len(spec.Approval.KindRules[0].Operations) != 1 || spec.Approval.KindRules[0].Operations[0] != ApprovalOperationScale {
		t.Errorf("kindRules = %+v, want Deployment/scale Auto", spec.Approval.KindRules)
	}
	if len(spec.Approval.ResourceRules) != 1 || spec.Approval.ResourceRules[0].UID != "frontend-uid" ||
		spec.Approval.ResourceRules[0].Action != ApprovalActionManual {
		t.Errorf("resourceRules = %+v, want the frontend exception", spec.Approval.ResourceRules)
	}
	if spec.Sandbox.Enabled == nil || *spec.Sandbox.Enabled || spec.Sandbox.TTL == nil || spec.Sandbox.TTL.Duration.String() != "2h0m0s" {
		t.Errorf("sandbox = %+v, want an explicitly disabled sandbox with its own TTL", spec.Sandbox)
	}
	if spec.TTL == nil || spec.TTL.Duration.String() != "2h0m0s" {
		t.Errorf("ttl = %v, want the session's own lifetime", spec.TTL)
	}

	// A legacy session is still readable without a scope, selection or
	// capabilities: the old shape has to keep its meaning. The retired mode
	// field is ignored rather than read as a sandbox request.
	legacy := AgentSession{}
	if err := json.Unmarshal([]byte(`{"spec":{"groupRef":{"name":"web","uid":"group-uid","cluster":"cluster-a","namespace":"dev"},"mode":"sandbox"}}`), &legacy); err != nil {
		t.Fatalf("legacy Unmarshal: %v", err)
	}
	if legacy.Spec.GroupRef.UID != "group-uid" || legacy.Spec.Scope != nil || legacy.Spec.Selection != nil {
		t.Errorf("legacy session = %+v, want the groupRef-only shape", legacy.Spec)
	}
	if legacy.WantsSandbox() {
		t.Errorf("legacy session = %+v, want the retired mode field to leave sandbox disabled", legacy.Spec)
	}
	if scope, explicit := legacy.EffectiveScope(); explicit || scope.Kind != SessionScopeKindResourceGroup || scope.Ref.UID != "group-uid" {
		t.Errorf("legacy EffectiveScope = (%+v, %v), want the group's UID as a ResourceGroup scope", scope, explicit)
	}
}

func TestResourceGroupReadsEnvironmentAndHelmGovernance(t *testing.T) {
	document := `{
	  "spec": {
	    "cluster": "member-a",
	    "scope": {
	      "allowedKinds": ["apps/v1/Deployment"],
	      "allowedObjects": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web", "uid": "web-uid"}],
	      "deniedObjects": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "payment", "uid": "payment-uid"}]
	    },
	    "readPolicy": {"allowMembers": true, "contents": ["basic", "events", "logs"]},
	    "operationLimits": [
	      {"operation": "scale", "action": "Auto"},
	      {"operation": "set_image", "action": "Manual"},
	      {"operation": "delete", "action": "Deny"}
	    ],
	    "environmentPolicy": {
	      "allowedCapabilities": ["status", "file_read", "shell"],
	      "deniedCapabilities": ["delete"]
	    },
	    "helmBindings": [{
	      "cluster": "member-a", "namespace": "demo", "name": "frontend",
	      "uid": "release-uid", "chartVersion": "1.2.3", "revision": 7,
	      "resources": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "frontend", "uid": "frontend-uid"}]
	    }]
	  }
	}`
	group := ResourceGroup{}
	if err := json.Unmarshal([]byte(document), &group); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	spec := group.Spec
	if len(spec.Scope.AllowedObjects) != 1 || len(spec.Scope.DeniedObjects) != 1 {
		t.Errorf("scope objects = %+v, want the allowed and denied objects", spec.Scope)
	}
	if !spec.ReadPolicy.AllowMembers || len(spec.ReadPolicy.Contents) != 3 {
		t.Errorf("readPolicy = %+v, want the default read classes", spec.ReadPolicy)
	}
	if len(spec.OperationLimits) != 3 || spec.OperationLimits[2].Action != ApprovalActionDeny {
		t.Errorf("operationLimits = %+v, want the three ceilings", spec.OperationLimits)
	}
	if !spec.EnvironmentPolicy.Allows(EnvironmentCapabilityShell) || spec.EnvironmentPolicy.Allows(EnvironmentCapabilityDelete) {
		t.Errorf("environmentPolicy = %+v, want shell allowed and delete denied", spec.EnvironmentPolicy)
	}
	if len(spec.HelmBindings) != 1 || spec.HelmBindings[0].Revision != 7 ||
		spec.HelmBindings[0].Resources[0].UID != "frontend-uid" {
		t.Errorf("helmBindings = %+v, want the release identity and its objects", spec.HelmBindings)
	}
}

func TestChangeApprovalPolicyReadsTheSingletonShape(t *testing.T) {
	policy := ChangeApprovalPolicy{}
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"platform"},"spec":{"requiredApprovers":{"dev":0,"staging":1,"prod":3}}}`), &policy); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if policy.Name != ChangeApprovalPolicyName {
		t.Errorf("name = %q, want the singleton name", policy.Name)
	}
	if got := policy.Spec.ApproversFor(EnvironmentDev); got != 0 {
		t.Errorf("dev approvers = %d, want 0", got)
	}
	if got := policy.Spec.ApproversFor(EnvironmentStaging); got != 1 {
		t.Errorf("staging approvers = %d, want 1", got)
	}
	if got := policy.Spec.ApproversFor(EnvironmentProd); got != 3 {
		t.Errorf("prod approvers = %d, want the policy's 3", got)
	}
	if got := policy.Spec.ApproversFor("unknown"); got != DefaultChangeApprovers(EnvironmentProd) {
		t.Errorf("unknown environment approvers = %d, want the production fallback", got)
	}
}

func TestChangeRequestReadsMultiSourceEvidenceAndSnapshot(t *testing.T) {
	document := `{
	  "spec": {
	    "sessionRef": {"namespace": "demo", "name": "sess", "uid": "sess-uid"},
	    "source": "Helm",
	    "environment": "prod",
	    "targets": [{"cluster": "member-a", "apiVersion": "apps/v1", "kind": "Deployment", "namespace": "demo", "name": "web", "uid": "web-uid", "operation": "update"}],
	    "summary": "upgrade web",
	    "evidence": {
	      "source": "Helm",
	      "digest": "sha256:render",
	      "checks": [{"name": "render", "result": "passed", "source": "helm-render", "digest": "sha256:render"}],
	      "helm": {
	        "release": {"cluster": "member-a", "namespace": "demo", "name": "web", "uid": "release-uid", "revision": 4},
	        "current": [{"cluster": "member-a", "apiVersion": "apps/v1", "kind": "Deployment", "namespace": "demo", "name": "web", "uid": "web-uid"}],
	        "desired": [{"cluster": "member-a", "apiVersion": "apps/v1", "kind": "Deployment", "namespace": "demo", "name": "web", "uid": "web-uid"}],
	        "modified": [{"cluster": "member-a", "apiVersion": "apps/v1", "kind": "Deployment", "namespace": "demo", "name": "web", "uid": "web-uid"}],
	        "hooks": [{"cluster": "member-a", "apiVersion": "batch/v1", "kind": "Job", "namespace": "demo", "name": "migrate"}],
	        "digest": "sha256:render"
	      }
	    }
	  },
	  "status": {
	    "phase": "Pending",
	    "requiredApprovers": 3,
	    "approvalSnapshot": {
	      "kind": "ChangeRequest",
	      "environment": "prod",
	      "requiredApprovers": 3,
	      "capturedAt": "2026-12-23T12:00:00Z",
	      "policyRef": {"namespace": "kubecube-system", "name": "platform", "uid": "policy-uid"},
	      "rules": [{"source": "platform", "kind": "Deployment", "operations": ["upgrade"], "action": "ChangeRequest"}]
	    }
	  }
	}`
	request := ChangeRequest{}
	if err := json.Unmarshal([]byte(document), &request); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	spec := request.Spec
	if spec.Source != ChangeSourceHelm || spec.Environment != EnvironmentProd || len(spec.Targets) != 1 {
		t.Errorf("spec = %+v, want a Helm change with its complete target", spec)
	}
	if spec.Evidence.Source != ChangeSourceHelm || spec.Evidence.Helm == nil ||
		spec.Evidence.Helm.Release == nil || spec.Evidence.Helm.Release.Revision != 4 ||
		len(spec.Evidence.Helm.Hooks) != 1 {
		t.Errorf("evidence = %+v, want the Helm render, current/desired and hook evidence", spec.Evidence)
	}
	if len(spec.Evidence.Checks) != 1 || spec.Evidence.Checks[0].Result != EvidencePassed {
		t.Errorf("checks = %+v, want the render check recorded", spec.Evidence.Checks)
	}
	snapshot := request.Status.ApprovalSnapshot
	if snapshot == nil || snapshot.Kind != ApprovalSnapshotKindChangeRequest ||
		snapshot.RequiredApprovers != 3 || snapshot.PolicyRef == nil || snapshot.PolicyRef.UID != "policy-uid" {
		t.Errorf("approvalSnapshot = %+v, want the frozen policy basis", snapshot)
	}
}
