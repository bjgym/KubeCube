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

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// ModificationRequestPhase is the observed phase of one modification request.
// +kubebuilder:validation:Enum=PendingUser;PendingAuthority;Executing;Applied;Rejected;TimedOut;Cancelled;Failed;Unknown
type ModificationRequestPhase string

const (
	ModificationRequestPhasePendingUser      ModificationRequestPhase = "PendingUser"
	ModificationRequestPhasePendingAuthority ModificationRequestPhase = "PendingAuthority"
	ModificationRequestPhaseExecuting        ModificationRequestPhase = "Executing"
	ModificationRequestPhaseApplied          ModificationRequestPhase = "Applied"
	ModificationRequestPhaseRejected         ModificationRequestPhase = "Rejected"
	ModificationRequestPhaseTimedOut         ModificationRequestPhase = "TimedOut"
	ModificationRequestPhaseCancelled        ModificationRequestPhase = "Cancelled"
	ModificationRequestPhaseFailed           ModificationRequestPhase = "Failed"
	ModificationRequestPhaseUnknown          ModificationRequestPhase = "Unknown"
)

// ModificationTarget pins the one object a modification request can change.
// UID and ResourceVersion make the approval a decision about one observed
// object, not a reusable permission over whatever later holds that name.
type ModificationTarget struct {
	Cluster         string `json:"cluster"`
	APIVersion      string `json:"apiVersion"`
	Kind            string `json:"kind"`
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion"`
}

// ModificationOperation is the typed atomic change selected from the closed
// request-tool catalogue. Only fields defined by the selected tool are set;
// arbitrary manifests, patches and scripts are not representable.
type ModificationOperation struct {
	// Tool is one of the registered request-only modification tools.
	Tool ToolName `json:"tool"`

	// Version is the tool schema version the arguments were validated against.
	Version string `json:"version"`

	// Replicas is the desired replica count for request_scale_workload.
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// Container is the container named by request_set_container_image.
	// +optional
	Container string `json:"container,omitempty"`

	// Image is the desired container image for request_set_container_image.
	// +optional
	Image string `json:"image,omitempty"`
}

// ModificationFieldChange is one server-generated before/after display item.
type ModificationFieldChange struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// ModificationPreview is the server-generated decision basis. It is rendered
// from the typed operation and live target, not from model-authored prose.
type ModificationPreview struct {
	Summary string `json:"summary"`

	// +optional
	Changes []ModificationFieldChange `json:"changes,omitempty"`

	// Impact describes expected effects such as a rollout or added Pods.
	// +optional
	Impact string `json:"impact,omitempty"`

	// SnapshotRef names the optional immutable ConfigMap holding the
	// server-generated current/desired YAML and diff. It is supplementary
	// evidence; execution never consumes client-supplied YAML.
	// +optional
	SnapshotRef *ObjectRef `json:"snapshotRef,omitempty"`
}

// ModificationRequestSpec defines the desired state of a ModificationRequest.
//
// All decision inputs are immutable after creation. A changed target,
// operation, preview or idempotency key is a new request and needs a fresh
// human decision.
type ModificationRequestSpec struct {
	// SessionRef identifies the requesting session by UID.
	SessionRef ObjectRef `json:"sessionRef"`

	// GroupRef carries the context of the session's resource group.
	GroupRef GroupRef `json:"groupRef"`

	// Target is the single object the atomic operation is applied to.
	Target ModificationTarget `json:"target"`

	// Operation is the typed registered tool and its arguments.
	Operation ModificationOperation `json:"operation"`

	// Preview is the server-generated human-readable decision basis.
	Preview ModificationPreview `json:"preview"`

	// Reason is the requesting agent's account of why the change is wanted.
	// It is an untrusted claim, never the decision basis.
	// +kubebuilder:validation:MaxLength=500
	// +optional
	Reason string `json:"reason,omitempty"`

	// RequestDigest binds target, operation and preview.
	RequestDigest string `json:"requestDigest"`

	// RequestedTimeout bounds the requester's wait; effective policy can only
	// shorten the deadline.
	// +optional
	RequestedTimeout *metav1.Duration `json:"requestedTimeout,omitempty"`

	// IdempotencyKey is the caller's key for this submission.
	IdempotencyKey string `json:"idempotencyKey"`

	// ArgsDigest is the hash of the normalized submission arguments. A retry
	// with the same key and different arguments is a conflict.
	ArgsDigest string `json:"argsDigest"`
}

// ConsentDecision is the session owner's explicit first-tier decision.
// +kubebuilder:validation:Enum=approve;reject
type ConsentDecision string

const (
	ConsentDecisionApprove ConsentDecision = "approve"
	ConsentDecisionReject  ConsentDecision = "reject"
)

// ConsentRecord is the single owner consent recorded on a request.
type ConsentRecord struct {
	User     string          `json:"user"`
	Decision ConsentDecision `json:"decision"`
	At       metav1.Time     `json:"at"`

	// Digest binds the consent to the request content the owner saw.
	// +optional
	Digest string `json:"digest,omitempty"`

	// +optional
	Message string `json:"message,omitempty"`
}

// DefaultApprovalRecord is the standing approval in the requesting session's
// embedded policy that let a modification request skip owner consent and
// authority approval. The owner is the executor of the single member write,
// bounded by live member RBAC.
type DefaultApprovalRecord struct {
	// Policy names the AgentSession whose spec.modificationApproval supplied
	// the pre-approval. There is no standalone session policy object.
	Policy ObjectRef `json:"policy"`

	// Tool is the request-only tool the policy pre-approved.
	Tool ToolName `json:"tool"`

	// Owner is the session owner who granted the standing approval and executes
	// the one member write.
	Owner string `json:"owner"`

	// At is when the platform applied the standing approval.
	At metav1.Time `json:"at"`

	// Digest is the immutable request digest the standing approval was applied
	// to.
	// +optional
	Digest string `json:"digest,omitempty"`

	// Message explains the automatic approval.
	// +optional
	Message string `json:"message,omitempty"`
}

// EscalationRecord explains why the same request moved from owner consent to
// authority approval.
type EscalationRecord struct {
	Reason string      `json:"reason"`
	At     metav1.Time `json:"at"`
}

// ModificationExecutionOutcome records the result of the one execution attempt.
// +kubebuilder:validation:Enum=Applied;Failed;Unknown
type ModificationExecutionOutcome string

const (
	ModificationExecutionOutcomeApplied ModificationExecutionOutcome = "Applied"
	ModificationExecutionOutcomeFailed  ModificationExecutionOutcome = "Failed"
	ModificationExecutionOutcomeUnknown ModificationExecutionOutcome = "Unknown"
)

// ModificationExecution describes the one write attempt made when the final
// approval reaches quorum. The executor is the human whose identity the server
// used for the member API call.
type ModificationExecution struct {
	AttemptUID string `json:"attemptUID"`
	Executor   string `json:"executor"`

	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`

	// +optional
	FinishedAt *metav1.Time `json:"finishedAt,omitempty"`

	// +optional
	Outcome ModificationExecutionOutcome `json:"outcome,omitempty"`

	// MemberRequestUID correlates the member API attempt with an audit record.
	// +optional
	MemberRequestUID string `json:"memberRequestUID,omitempty"`

	// +optional
	Message string `json:"message,omitempty"`
}

// ModificationRequestStatus defines the observed state of a
// ModificationRequest.
type ModificationRequestStatus struct {
	// +optional
	Phase ModificationRequestPhase `json:"phase,omitempty"`

	// Owner is the session owner recorded at creation.
	// +optional
	Owner string `json:"owner,omitempty"`

	// Environment is the strictest target environment recorded at creation.
	// +optional
	Environment Environment `json:"environment,omitempty"`

	// RequiredAuthorityApprovers is the authority quorum recorded at creation.
	// +optional
	RequiredAuthorityApprovers int `json:"requiredAuthorityApprovers,omitempty"`

	// ApprovalSnapshot is the immutable approval policy basis and resolved
	// rules at creation. A later policy edit does not change this request's
	// decision basis.
	// +optional
	ApprovalSnapshot *ApprovalSnapshot `json:"approvalSnapshot,omitempty"`

	// DecisionDeadline is the immutable absolute deadline covering all
	// pre-execution approval stages.
	// +optional
	DecisionDeadline *metav1.Time `json:"decisionDeadline,omitempty"`

	// Consent is the session owner's one decision.
	// +optional
	Consent *ConsentRecord `json:"consent,omitempty"`

	// Approvals is the authority approval ledger. The owner is recorded once
	// when their consent independently passes the live modification-RBAC check.
	// +optional
	Approvals []ApprovalRecord `json:"approvals,omitempty"`

	// DefaultApproval records an embedded session-policy pre-approval. It replaces the
	// owner consent and authority ledger: the request starts with its single
	// execution claim and is executed as the owner. It is never set together
	// with Consent or Approvals.
	// +optional
	DefaultApproval *DefaultApprovalRecord `json:"defaultApproval,omitempty"`

	// +optional
	Escalation *EscalationRecord `json:"escalation,omitempty"`

	// Policies names the approval policies that constrained this request at
	// creation: the requesting AgentSession when it carried a policy, plus the
	// applicable administrator guardrails. Empty means only platform defaults
	// and the session's own defaults applied.
	// +optional
	Policies []ObjectRef `json:"policies,omitempty"`

	// RejectedByPolicy names the policy whose defaultAction rejected this
	// request (a session's embedded policy or an administrator guardrail). It
	// is set only when a policy, rather than a person, rejected it.
	// +optional
	RejectedByPolicy *ObjectRef `json:"rejectedByPolicy,omitempty"`

	// Execution is present once the final approval claims the one attempt.
	// +optional
	Execution *ModificationExecution `json:"execution,omitempty"`

	// Message is the current human-readable refusal or status.
	// +optional
	Message string `json:"message,omitempty"`

	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-modificationrequest,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=modificationrequests,verbs=create;update,versions=v1,name=vmodificationrequest.app.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true
//+kubebuilder:subresource:status

// ModificationRequest is the Schema for the modificationrequests API
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Tool",type=string,JSONPath=`.spec.operation.tool`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.target.namespace`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ModificationRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ModificationRequestSpec   `json:"spec,omitempty"`
	Status ModificationRequestStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// ModificationRequestList contains a list of ModificationRequest
type ModificationRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ModificationRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ModificationRequest{}, &ModificationRequestList{})
}
