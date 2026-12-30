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

// ChangeSource is where a proposed change came from. A sandbox change is a
// validated change set; a Helm change is a release revision; a session change
// is a tenant/project session's server-generated proposal; a manual change is a
// declared proposal with an explicit target. The source decides which evidence
// is required and which path may land the change.
// +kubebuilder:validation:Enum=Sandbox;Helm;Session;Manual
type ChangeSource string

const (
	// ChangeSourceSandbox is a change set validated in a session's sandbox.
	ChangeSourceSandbox ChangeSource = "Sandbox"

	// ChangeSourceHelm is a Helm install, upgrade, rollback or uninstall whose
	// rendered objects and hooks were checked.
	ChangeSourceHelm ChangeSource = "Helm"

	// ChangeSourceSession is a server-generated proposal from a tenant or
	// project session that has no sandbox.
	ChangeSourceSession ChangeSource = "Session"

	// ChangeSourceManual is a declared change with an explicit target set.
	ChangeSourceManual ChangeSource = "Manual"
)

// ChangeTargetOperation is what a change would do to one target.
// +kubebuilder:validation:Enum=create;update;delete
type ChangeTargetOperation string

const (
	ChangeTargetCreate ChangeTargetOperation = "create"
	ChangeTargetUpdate ChangeTargetOperation = "update"
	ChangeTargetDelete ChangeTargetOperation = "delete"
)

// ChangeTarget is one complete object a change would touch. It carries the
// cluster as well as the object identity because a change may cross namespaces
// and a Helm release may own cluster-scoped objects.
type ChangeTarget struct {
	// ResourceVersion pins the destination at proposal time.
	// +optional
	ResourceVersion string `json:"resourceVersion,omitempty"`

	Cluster    string `json:"cluster"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`

	// +optional
	Namespace string `json:"namespace,omitempty"`

	Name string `json:"name"`

	// UID is the current object identity for an update or delete. It is empty
	// for a create.
	// +optional
	UID string `json:"uid,omitempty"`

	// Operation is create, update or delete.
	// +optional
	Operation ChangeTargetOperation `json:"operation,omitempty"`
}

// EvidenceCheck is one named validation check outside the sandbox's fixed
// four (dry run, policy, quota, smoke test). A Helm render check or a
// server-side schema check is recorded here rather than being forced into a
// field it does not mean.
type EvidenceCheck struct {
	Name   string         `json:"name"`
	Result EvidenceResult `json:"result"`

	// Source is where the check ran, for example "helm-render" or
	// "api-server".
	// +optional
	Source string `json:"source,omitempty"`

	// Digest binds the check to the content it examined.
	// +optional
	Digest string `json:"digest,omitempty"`

	// Message is a short human-readable result.
	// +optional
	Message string `json:"message,omitempty"`
}

// HelmEvidence is the evidence a Helm change carries before it can become a
// change request. The current and desired object sets make an out-of-scope or
// forbidden object visible before approval, and hooks are recorded separately
// because Helm hooks can outlive the release.
type HelmEvidence struct {
	// Release is the release binding the change belongs to.
	// +optional
	Release *HelmReleaseBinding `json:"release,omitempty"`

	// Current is the set of objects the release currently owns.
	// +optional
	Current []ChangeTarget `json:"current,omitempty"`

	// Desired is the set of objects the next revision would own.
	// +optional
	Desired []ChangeTarget `json:"desired,omitempty"`

	// Added are objects the next revision creates.
	// +optional
	Added []ChangeTarget `json:"added,omitempty"`

	// Modified are objects the next revision changes.
	// +optional
	Modified []ChangeTarget `json:"modified,omitempty"`

	// Removed are objects the next revision deletes.
	// +optional
	Removed []ChangeTarget `json:"removed,omitempty"`

	// Hooks are objects Helm hooks would create or change outside the release.
	// +optional
	Hooks []ChangeTarget `json:"hooks,omitempty"`

	// Digest is the digest of the rendered revision the evidence describes.
	// +optional
	Digest string `json:"digest,omitempty"`
}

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
	// Source is where this evidence was gathered. An empty value means the
	// legacy sandbox evidence.
	// +optional
	Source ChangeSource `json:"source,omitempty"`

	// Digest must equal ChangeSet.Digest for sandbox evidence.
	// +optional
	Digest string `json:"digest,omitempty"`

	// SandboxUID must equal ChangeSet.SandboxUID for sandbox evidence.
	// +optional
	SandboxUID string `json:"sandboxUID,omitempty"`

	// ChangeRef names the trusted change content for a source that has no
	// sandbox change set, such as a Helm render or a server-generated
	// tenant/project proposal.
	// +optional
	ChangeRef *ObjectRef `json:"changeRef,omitempty"`

	// +optional
	DryRun EvidenceResult `json:"dryRun,omitempty"`

	// +optional
	Policy EvidenceResult `json:"policy,omitempty"`

	// +optional
	Quota EvidenceQuota `json:"quota,omitempty"`

	// +optional
	SmokeTest EvidenceResult `json:"smokeTest,omitempty"`

	// +optional
	Checks []EvidenceCheck `json:"checks,omitempty"`

	// +optional
	Helm *HelmEvidence `json:"helm,omitempty"`
}

// ChangeRequestSpec defines the desired state of ChangeRequest
type ChangeRequestSpec struct {
	// GroupRef is present when the change is made inside a resource group's
	// context. A tenant or project session may propose a change without one.
	// +optional
	GroupRef GroupRef `json:"groupRef,omitempty"`

	// SessionRef names the AgentSession that produced the change. It carries
	// the session UID, so a name deleted and recreated does not inherit the
	// change requests of the session that held it.
	SessionRef ObjectRef `json:"sessionRef"`

	// Source is Sandbox, Helm, Session or Manual. An empty value is read as
	// Sandbox for records written before the field existed.
	// +optional
	Source ChangeSource `json:"source,omitempty"`

	// Environment is the deployment level the change target sits in, recorded
	// so a request outside a group can still resolve its approval level.
	// +optional
	Environment Environment `json:"environment,omitempty"`

	// Targets are the complete object set the change touches. A sandbox
	// change set carries them in its ConfigMap; a Helm or session change
	// states them here so review does not depend on reading an arbitrary
	// ConfigMap.
	// +optional
	Targets []ChangeTarget `json:"targets,omitempty"`

	// Summary is what the change does, in the words a reviewer reads first.
	// +kubebuilder:validation:MaxLength=200
	// +optional
	Summary string `json:"summary,omitempty"`

	// ChangeSet is the sandbox change set for a Sandbox change. It is absent
	// for a source that has its own trusted content reference.
	// +optional
	ChangeSet ChangeSet `json:"changeSet,omitempty"`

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

	// ApprovalSnapshot is the immutable policy basis copied when the request
	// was created: the ChangeApprovalPolicy identity, environment, count and
	// rules. Later edits to the singleton policy do not affect this request.
	// +optional
	ApprovalSnapshot *ApprovalSnapshot `json:"approvalSnapshot,omitempty"`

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

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-changerequest,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=changerequests;changerequests/status,verbs=create;update,versions=v1,name=vchangerequest.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true
//+kubebuilder:subresource:status

// ChangeRequest is the Schema for the changerequests API
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Group",type=string,JSONPath=`.spec.groupRef.name`
// +kubebuilder:printcolumn:name="Source",type=string,JSONPath=`.spec.source`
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
