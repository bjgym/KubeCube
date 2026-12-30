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

// ApprovalSnapshotKind says which approval flow a snapshot was taken for.
// +kubebuilder:validation:Enum=ChangeRequest;ModificationRequest;PermissionRequest
type ApprovalSnapshotKind string

const (
	ApprovalSnapshotKindChangeRequest       ApprovalSnapshotKind = "ChangeRequest"
	ApprovalSnapshotKindModificationRequest ApprovalSnapshotKind = "ModificationRequest"
	ApprovalSnapshotKindPermissionRequest   ApprovalSnapshotKind = "PermissionRequest"
)

// ApprovalRuleSnapshot is one approval rule as it applied to one request. The
// snapshot records the rule rather than a pointer to the policy, so editing the
// policy later cannot change what a reviewer sees about an old request.
type ApprovalRuleSnapshot struct {
	// Source names where the rule came from, for example "session", "group",
	// "platform" or an administrator guardrail.
	// +optional
	Source string `json:"source,omitempty"`

	// Kind is the resource kind the rule covers, when it is a kind rule.
	// +optional
	Kind string `json:"kind,omitempty"`

	// ResourceUID is the concrete object the rule covers, when it is a
	// resource rule.
	// +optional
	ResourceUID string `json:"resourceUID,omitempty"`

	// Operations narrows the rule. Empty means every operation.
	// +optional
	Operations []ApprovalOperation `json:"operations,omitempty"`

	// Action is the action the rule resolved to.
	Action ApprovalAction `json:"action"`
}

// ApprovalSnapshot is the immutable approval basis copied onto a request when
// it is created. It captures the policy identity, the resolved count and the
// rules that produced it, plus the digest of the content they were taken
// against. Later policy edits are not retroactive.
type ApprovalSnapshot struct {
	// FinalApprovers freezes the eligible sandbox reviewers at submission.
	// +optional
	FinalApprovers []string `json:"finalApprovers,omitempty"`

	// Kind is ChangeRequest, ModificationRequest or PermissionRequest.
	Kind ApprovalSnapshotKind `json:"kind"`

	// PolicyRef names the policy object used. For a change request it is the
	// singleton ChangeApprovalPolicy; for the other flows it is the session
	// whose embedded policy applied, or a guardrail object.
	// +optional
	PolicyRef *ObjectRef `json:"policyRef,omitempty"`

	// PolicyGeneration is the policy's generation at snapshot time.
	// +optional
	PolicyGeneration int64 `json:"policyGeneration,omitempty"`

	// Environment is the deployment level the count was resolved for.
	// +optional
	Environment Environment `json:"environment,omitempty"`

	// RequiredApprovers is the fixed number of distinct human approvers.
	// +optional
	RequiredApprovers int `json:"requiredApprovers,omitempty"`

	// DefaultAction is the policy default that applied when no rule matched.
	// +optional
	DefaultAction ApprovalAction `json:"defaultAction,omitempty"`

	// Rules are the resolved rules that applied to this request.
	// +optional
	Rules []ApprovalRuleSnapshot `json:"rules,omitempty"`

	// CapturedAt is when the platform froze this snapshot.
	CapturedAt metav1.Time `json:"capturedAt"`

	// Digest binds the snapshot to the request content it was taken against.
	// +optional
	Digest string `json:"digest,omitempty"`
}
