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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ChangeRequestPhase is the observed phase of a change request.
// +kubebuilder:validation:Enum=Pending;Accepted;Rejected;Applied;Cancelled
type ChangeRequestPhase string

const (
	ChangeRequestPhasePending   ChangeRequestPhase = "Pending"
	ChangeRequestPhaseAccepted  ChangeRequestPhase = "Accepted"
	ChangeRequestPhaseRejected  ChangeRequestPhase = "Rejected"
	ChangeRequestPhaseApplied   ChangeRequestPhase = "Applied"
	ChangeRequestPhaseCancelled ChangeRequestPhase = "Cancelled"
)

// EvidenceResult is the outcome of one check the platform ran while a change
// was being prepared.
//
// It is a closed set rather than a free string because the rules that read it
// have to tell "failed" from "never run": a field nobody filled in would
// otherwise read as success, and a reviewer would approve something nothing
// checked.
// +kubebuilder:validation:Enum=passed;failed;not-run
type EvidenceResult string

const (
	// EvidencePassed is a check that ran and passed.
	EvidencePassed EvidenceResult = "passed"

	// EvidenceFailed is a check that ran and failed.
	EvidenceFailed EvidenceResult = "failed"

	// EvidenceNotRun is a check that was never run.
	EvidenceNotRun EvidenceResult = "not-run"
)

// ChangeSet is the validated set of manifests a session proposes to land.
type ChangeSet struct {
	// Namespace holds the ConfigMap. It is the session's sandbox rather than
	// the group's namespace, because that is where the executor records what it
	// applied; a bare name would not locate it.
	Namespace string `json:"namespace"`

	// ConfigMapRef names the ConfigMap in that namespace that holds the
	// normalized manifests.
	ConfigMapRef string `json:"configMapRef"`

	// Digest is the hash of that content, so a reviewer approves exactly what
	// was validated rather than whatever the ConfigMap holds later.
	Digest string `json:"digest"`

	// SandboxUID is the sandbox the manifests were validated in. It is part of
	// the identity because the same change set name can exist in another
	// session's sandbox.
	// +optional
	SandboxUID string `json:"sandboxUID,omitempty"`
}

// EvidenceQuota is the estimated cost of a change against what the space has
// left, so an over-budget change is refused before it is applied.
type EvidenceQuota struct {
	// +optional
	Delta corev1.ResourceList `json:"delta,omitempty"`

	// +optional
	Remaining corev1.ResourceList `json:"remaining,omitempty"`
}

// Evidence is what the session proved before asking a human to land a change.
//
// It is bound to one change set: the digest and sandbox UID here must equal the
// ones on ChangeSet, which is what stops a reviewer approving one set of
// manifests while reading the checks for another.
type Evidence struct {
	// Digest must equal ChangeSet.Digest.
	// +optional
	Digest string `json:"digest,omitempty"`

	// SandboxUID must equal ChangeSet.SandboxUID.
	// +optional
	SandboxUID string `json:"sandboxUID,omitempty"`

	// +optional
	DryRun EvidenceResult `json:"dryRun,omitempty"`

	// +optional
	Policy EvidenceResult `json:"policy,omitempty"`

	// +optional
	Quota EvidenceQuota `json:"quota,omitempty"`

	// +optional
	SmokeTest EvidenceResult `json:"smokeTest,omitempty"`
}

// ChangeRequestSpec defines the desired state of ChangeRequest
type ChangeRequestSpec struct {
	GroupRef GroupRef `json:"groupRef"`

	// SessionRef names the AgentSession that produced the change. It carries
	// the session UID, so a name deleted and recreated does not inherit the
	// change requests of the session that held it.
	SessionRef ObjectRef `json:"sessionRef"`

	// Summary is what the change does, in the words a reviewer reads first.
	// +kubebuilder:validation:MaxLength=200
	// +optional
	Summary string `json:"summary,omitempty"`

	ChangeSet ChangeSet `json:"changeSet"`

	// +optional
	Evidence Evidence `json:"evidence,omitempty"`

	// IdempotencyKey is the caller's key for this submission. It is stored so a
	// retry can be recognised and answered with the recorded request instead of
	// creating a second one.
	// +optional
	IdempotencyKey string `json:"idempotencyKey,omitempty"`

	// ArgsDigest is the hash of the normalized arguments. A retry with the same
	// key but different arguments is a conflict, not a replay.
	// +optional
	ArgsDigest string `json:"argsDigest,omitempty"`
}

// ChangeRequestStatus defines the observed state of ChangeRequest. The platform
// never lands a change itself, so Applied means a human landed it through the
// channel that already owns those resources.
type ChangeRequestStatus struct {
	// +optional
	Phase ChangeRequestPhase `json:"phase,omitempty"`

	// Requester is the session's owner, taken from the session rather than from
	// the request, because the requester's own approval never counts.
	// +optional
	Requester string `json:"requester,omitempty"`

	// Approvals is the ledger. It records who approved and when; a count would
	// not let the rules answer whether the same person approved twice.
	// +optional
	Approvals []ApprovalRecord `json:"approvals,omitempty"`

	// RequiredApprovers is how many distinct approvers this change needs. It is
	// computed from the group's environment when the request is created, and
	// stored so a later environment change does not silently move the bar for a
	// request already under review.
	// +optional
	RequiredApprovers int `json:"requiredApprovers,omitempty"`

	// LandedBy records the human who landed the change, once it is Applied.
	// +optional
	LandedBy string `json:"landedBy,omitempty"`

	// +optional
	Message string `json:"message,omitempty"`

	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-changerequest,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=changerequests,verbs=create;update,versions=v1,name=vchangerequest.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true
//+kubebuilder:subresource:status

// ChangeRequest is the Schema for the changerequests API
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Group",type=string,JSONPath=`.spec.groupRef.name`
// +kubebuilder:printcolumn:name="Session",type=string,JSONPath=`.spec.sessionRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ChangeRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ChangeRequestSpec   `json:"spec,omitempty"`
	Status ChangeRequestStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// ChangeRequestList contains a list of ChangeRequest
type ChangeRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChangeRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChangeRequest{}, &ChangeRequestList{})
}
