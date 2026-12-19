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

package v1

import (
	"encoding/json"
	"testing"
)

func TestModificationRequestReadsTheDesignedShape(t *testing.T) {
	document := `{
	  "spec": {
	    "sessionRef": {"namespace": "kubecube-project-demo-space1", "name": "sess-7f3a", "uid": "3d91-77aa"},
	    "groupRef": {"name": "shop-web", "uid": "8f2c-4d91", "cluster": "member-a", "namespace": "kubecube-project-demo-space1"},
	    "target": {
	      "cluster": "member-a",
	      "apiVersion": "apps/v1",
	      "kind": "Deployment",
	      "namespace": "demo-space1",
	      "name": "web",
	      "uid": "9c2f-11aa",
	      "resourceVersion": "12345"
	    },
	    "operation": {"tool": "request_scale_workload", "version": "v1", "replicas": 3},
	    "preview": {
	      "summary": "Scale web from 2 to 3 replicas",
	      "changes": [{"field": "spec.replicas", "from": "2", "to": "3"}],
	      "impact": "One additional Pod",
	      "snapshotRef": {"namespace": "kubecube-project-demo-space1", "name": "mr-abc-preview", "uid": "77aa"}
	    },
	    "reason": "release capacity",
	    "requestDigest": "sha256:req",
	    "requestedTimeout": "10m",
	    "idempotencyKey": "mod-1",
	    "argsDigest": "sha256:args"
	  },
	  "status": {
	    "phase": "PendingAuthority",
	    "owner": "alice",
	    "environment": "prod",
	    "requiredAuthorityApprovers": 2,
	    "decisionDeadline": "2026-12-19T12:15:00Z",
	    "consent": {"user": "alice", "decision": "approve", "at": "2026-12-19T12:00:00Z"},
	    "approvals": [{"user": "bob", "at": "2026-12-19T12:01:00Z"}],
	    "escalation": {"reason": "InsufficientAuthority", "at": "2026-12-19T12:00:00Z"},
	    "policies": [{"namespace": "kubecube", "name": "map-platform", "uid": "policy-1"}],
	    "message": "waiting for authority approval"
	  }
	}`

	request := ModificationRequest{}
	if err := json.Unmarshal([]byte(document), &request); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if request.Spec.SessionRef.UID != "3d91-77aa" || request.Spec.GroupRef.UID != "8f2c-4d91" {
		t.Errorf("references = %+v/%+v, want session and group UIDs", request.Spec.SessionRef, request.Spec.GroupRef)
	}
	if request.Spec.Target.UID != "9c2f-11aa" || request.Spec.Target.ResourceVersion != "12345" {
		t.Errorf("target = %+v, want pinned UID and resourceVersion", request.Spec.Target)
	}
	if request.Spec.Operation.Replicas == nil || *request.Spec.Operation.Replicas != 3 {
		t.Errorf("operation = %+v, want replicas 3", request.Spec.Operation)
	}
	if request.Spec.RequestedTimeout == nil || request.Spec.RequestedTimeout.Duration.String() != "10m0s" {
		t.Errorf("requestedTimeout = %v, want ten minutes", request.Spec.RequestedTimeout)
	}
	if request.Status.Phase != ModificationRequestPhasePendingAuthority || request.Status.RequiredAuthorityApprovers != 2 {
		t.Errorf("status = %+v, want pending authority with two required approvers", request.Status)
	}
	if request.Status.Consent == nil || request.Status.Consent.Decision != ConsentDecisionApprove {
		t.Errorf("consent = %+v, want approval", request.Status.Consent)
	}
	if len(request.Status.Policies) != 1 || request.Status.Policies[0].UID != "policy-1" {
		t.Errorf("policies = %+v, want the applied policy reference", request.Status.Policies)
	}
}

func TestModificationRequestDeepCopySeparatesDecisionInputs(t *testing.T) {
	replicas := int32(3)
	request := &ModificationRequest{
		Spec: ModificationRequestSpec{
			Target: ModificationTarget{Name: "web", UID: "uid-1"},
			Operation: ModificationOperation{
				Tool:     "request_scale_workload",
				Version:  "v1",
				Replicas: &replicas,
			},
			Preview: ModificationPreview{
				Summary: "scale",
				Changes: []ModificationFieldChange{{Field: "spec.replicas", From: "2", To: "3"}},
			},
		},
	}

	copied := request.DeepCopy()
	*copied.Spec.Operation.Replicas = 4
	copied.Spec.Preview.Changes[0].To = "4"

	if *request.Spec.Operation.Replicas != 3 {
		t.Errorf("source replicas = %d, want 3 after editing the copy", *request.Spec.Operation.Replicas)
	}
	if request.Spec.Preview.Changes[0].To != "3" {
		t.Errorf("source preview change = %q, want 3 after editing the copy", request.Spec.Preview.Changes[0].To)
	}
}

func TestModificationApprovalPolicyReadsTheDesignedShape(t *testing.T) {
	document := `{
	  "spec": {
	    "scope": "project",
	    "project": "shop",
	    "defaultAction": "Reject",
	    "decisionTimeout": "5m",
	    "allowedTools": ["request_scale_workload", "request_set_container_image"]
	  }
	}`

	policy := ModificationApprovalPolicy{}
	if err := json.Unmarshal([]byte(document), &policy); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if policy.Spec.Scope != ModificationPolicyScopeProject || policy.Spec.Project != "shop" {
		t.Errorf("scope = %+v, want project shop", policy.Spec)
	}
	if policy.Spec.DefaultAction != ModificationPolicyDefaultActionReject {
		t.Errorf("defaultAction = %q, want Reject", policy.Spec.DefaultAction)
	}
	if policy.Spec.DecisionTimeout == nil || policy.Spec.DecisionTimeout.Duration.String() != "5m0s" {
		t.Errorf("decisionTimeout = %v, want five minutes", policy.Spec.DecisionTimeout)
	}
	if len(policy.Spec.AllowedTools) != 2 {
		t.Errorf("allowedTools = %v, want two tools", policy.Spec.AllowedTools)
	}
}
