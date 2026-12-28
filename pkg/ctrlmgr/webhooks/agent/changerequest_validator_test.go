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
	"encoding/json"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func changeRequestWithSnapshot(required int) *appv1.ChangeRequest {
	request := validChangeRequest()
	request.Status = appv1.ChangeRequestStatus{
		Phase:             appv1.ChangeRequestPhasePending,
		Requester:         "alice",
		RequiredApprovers: required,
		ApprovalSnapshot: &appv1.ApprovalSnapshot{
			Kind:              appv1.ApprovalSnapshotKindChangeRequest,
			Environment:       appv1.EnvironmentProd,
			RequiredApprovers: required,
			CapturedAt:        metav1.Now(),
			Digest:            "sha256:abc",
		},
	}
	return request
}

func helmChangeRequest() *appv1.ChangeRequest {
	return &appv1.ChangeRequest{
		Spec: appv1.ChangeRequestSpec{
			SessionRef:  appv1.ObjectRef{Namespace: "space", Name: "sess", UID: "sess-uid"},
			Source:      appv1.ChangeSourceHelm,
			Environment: appv1.EnvironmentProd,
			Summary:     "upgrade web",
			Targets: []appv1.ChangeTarget{{
				Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment",
				Namespace: "demo", Name: "web",
			}},
			Evidence: appv1.Evidence{
				Source: appv1.ChangeSourceHelm,
				Digest: "sha256:render",
				Checks: []appv1.EvidenceCheck{{Name: "render", Result: appv1.EvidencePassed}},
				Helm: &appv1.HelmEvidence{
					Release: &appv1.HelmReleaseBinding{
						Cluster: "member-a", Namespace: "demo", Name: "web", Revision: 2,
					},
					Digest: "sha256:render",
				},
			},
		},
	}
}

func changeRequestAdmissionRequest(t *testing.T, operation admissionv1.Operation, subresource string, old, current *appv1.ChangeRequest) admission.Request {
	t.Helper()
	raw := func(object *appv1.ChangeRequest) []byte {
		if object == nil {
			return nil
		}
		data, err := json.Marshal(object)
		if err != nil {
			t.Fatalf("cannot encode change request: %v", err)
		}
		return data
	}
	request := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation:   operation,
		SubResource: subresource,
		Resource: metav1.GroupVersionResource{
			Group:    appv1.GroupVersion.Group,
			Version:  appv1.GroupVersion.Version,
			Resource: "changerequests",
		},
		Object: runtime.RawExtension{Raw: raw(current)},
	}}
	if old != nil {
		request.OldObject = runtime.RawExtension{Raw: raw(old)}
	}
	return request
}

func changeRequestValidator(t *testing.T) *Validator {
	t.Helper()
	return New(KindChangeRequest, nil, admission.NewDecoder(newScheme(t)))
}

func TestChangeRequestStatusUpdateRequiresDistinctApprovals(t *testing.T) {
	cases := []struct {
		name      string
		approvals []appv1.ApprovalRecord
	}{
		{name: "no approvals"},
		{name: "one non-requester approval", approvals: []appv1.ApprovalRecord{
			{User: "reviewer-a", At: metav1.Now()},
		}},
		{name: "requester plus one non-requester approval", approvals: []appv1.ApprovalRecord{
			{User: "alice", At: metav1.Now()},
			{User: "reviewer-a", At: metav1.Now()},
		}},
	}
	validator := changeRequestValidator(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := changeRequestWithSnapshot(2)
			current := old.DeepCopy()
			current.Status.Phase = appv1.ChangeRequestPhaseAccepted
			current.Status.Approvals = tc.approvals

			if err := ValidateChangeRequestUpdate(old, current); err == nil {
				t.Fatal("a status update accepted a request without enough distinct non-requester approvals")
			}
			response := validator.Handle(context.Background(),
				changeRequestAdmissionRequest(t, admissionv1.Update, "status", old, current))
			if response.Allowed {
				t.Fatalf("the status webhook admitted an under-approved request: %+v", response)
			}
		})
	}
}

func TestChangeRequestStatusUpdateRejectsForgedOrMissingSnapshot(t *testing.T) {
	old := changeRequestWithSnapshot(2)
	old.Status.Approvals = []appv1.ApprovalRecord{{User: "reviewer-a", At: metav1.Now()}}

	missing := old.DeepCopy()
	missing.Status.Phase = appv1.ChangeRequestPhaseAccepted
	missing.Status.RequiredApprovers = 0
	missing.Status.ApprovalSnapshot = nil
	if err := ValidateChangeRequestUpdate(old, missing); err == nil {
		t.Fatal("a status update removed the approval snapshot and lowered the required approvers")
	}

	forged := old.DeepCopy()
	forged.Status.Phase = appv1.ChangeRequestPhaseAccepted
	forged.Status.RequiredApprovers = 0
	forged.Status.ApprovalSnapshot.RequiredApprovers = 0
	if err := ValidateChangeRequestUpdate(old, forged); err == nil {
		t.Fatal("a status update forged the required approver count in the approval snapshot")
	}

	mismatched := old.DeepCopy()
	mismatched.Status.Phase = appv1.ChangeRequestPhaseAccepted
	mismatched.Status.RequiredApprovers = 0
	if err := ValidateChangeRequestUpdate(old, mismatched); err == nil {
		t.Fatal("a status update changed requiredApprovers away from the approval snapshot")
	}

	legacyOld := old.DeepCopy()
	legacyOld.Status.ApprovalSnapshot = nil
	legacyOld.Status.RequiredApprovers = 2
	legacyLowered := legacyOld.DeepCopy()
	legacyLowered.Status.Phase = appv1.ChangeRequestPhaseAccepted
	legacyLowered.Status.RequiredApprovers = 0
	if err := ValidateChangeRequestUpdate(legacyOld, legacyLowered); err == nil {
		t.Fatal("a status update lowered requiredApprovers on a request without a snapshot")
	}
}

func TestChangeRequestLegitimateTransitionsPass(t *testing.T) {
	validator := changeRequestValidator(t)

	old := changeRequestWithSnapshot(2)
	accepted := old.DeepCopy()
	accepted.Status.Phase = appv1.ChangeRequestPhaseAccepted
	accepted.Status.Approvals = []appv1.ApprovalRecord{
		{User: "reviewer-a", At: metav1.Now()},
		{User: "reviewer-b", At: metav1.Now()},
	}
	if err := ValidateChangeRequestUpdate(old, accepted); err != nil {
		t.Fatalf("a properly approved Pending -> Accepted transition was refused: %v", err)
	}
	if response := validator.Handle(context.Background(),
		changeRequestAdmissionRequest(t, admissionv1.Update, "status", old, accepted)); !response.Allowed {
		t.Fatalf("the status webhook refused a properly approved transition: %+v", response)
	}

	applied := accepted.DeepCopy()
	applied.Status.Phase = appv1.ChangeRequestPhaseApplied
	applied.Status.LandedBy = "reviewer-b"
	if err := ValidateChangeRequestUpdate(accepted, applied); err != nil {
		t.Fatalf("an Accepted -> Applied transition with LandedBy was refused: %v", err)
	}
	if response := validator.Handle(context.Background(),
		changeRequestAdmissionRequest(t, admissionv1.Update, "status", accepted, applied)); !response.Allowed {
		t.Fatalf("the status webhook refused an Accepted -> Applied transition: %+v", response)
	}

	notLanded := accepted.DeepCopy()
	notLanded.Status.Phase = appv1.ChangeRequestPhaseApplied
	if err := ValidateChangeRequestUpdate(accepted, notLanded); err == nil {
		t.Fatal("an Accepted -> Applied transition without LandedBy was accepted")
	}
}

func TestChangeRequestImmutableIdentityFields(t *testing.T) {
	old := changeRequestWithSnapshot(2)
	old.Spec.Targets = []appv1.ChangeTarget{
		{Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "web"},
		{Cluster: "member-a", APIVersion: "v1", Kind: "Service", Namespace: "demo", Name: "web"},
	}
	cases := []struct {
		name   string
		mutate func(*appv1.ChangeRequest)
	}{
		{name: "evidence digest", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.Evidence.Digest = "sha256:other"
		}},
		{name: "targets", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.Targets[0].Name = "other"
		}},
		{name: "target order", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.Targets[0], r.Spec.Targets[1] = r.Spec.Targets[1], r.Spec.Targets[0]
		}},
		{name: "group UID", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.GroupRef.UID = "other-group-uid"
		}},
		{name: "group identity", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.GroupRef.Name = "other-group"
			r.Spec.GroupRef.Namespace = "other-space"
			r.Spec.GroupRef.Cluster = "other-cluster"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			current := old.DeepCopy()
			tc.mutate(current)
			if err := ValidateChangeRequestUpdate(old, current); err == nil {
				t.Fatal("a mutation to a field defining the change request was accepted")
			}
		})
	}

	validator := changeRequestValidator(t)
	changed := old.DeepCopy()
	changed.Spec.GroupRef.UID = "other-group-uid"
	if response := validator.Handle(context.Background(),
		changeRequestAdmissionRequest(t, admissionv1.Update, "status", old, changed)); response.Allowed {
		t.Fatalf("the status webhook admitted a group UID mutation: %+v", response)
	}
}

func TestChangeRequestHelmEvidenceIsImmutable(t *testing.T) {
	old := helmChangeRequest()
	cases := []struct {
		name   string
		mutate func(*appv1.ChangeRequest)
	}{
		{name: "helm digest", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.Evidence.Helm.Digest = "sha256:other"
		}},
		{name: "helm release", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.Evidence.Helm.Release.Name = "other-release"
		}},
		{name: "helm release revision", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.Evidence.Helm.Release.Revision++
		}},
		{name: "helm evidence removed", mutate: func(r *appv1.ChangeRequest) {
			r.Spec.Evidence.Helm = nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			current := old.DeepCopy()
			tc.mutate(current)
			if err := ValidateChangeRequestUpdate(old, current); err == nil {
				t.Fatal("a mutation to Helm evidence was accepted")
			}
		})
	}

	noHelm := validChangeRequest()
	noHelm.Status = old.Status
	added := noHelm.DeepCopy()
	added.Spec.Evidence.Helm = old.Spec.Evidence.Helm
	if err := ValidateChangeRequestUpdate(noHelm, added); err == nil {
		t.Fatal("adding Helm evidence after creation was accepted")
	}
}
