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

// ModificationPolicyScope is the scope an administrator guardrail governs.
// Session approval is not a standalone object: it lives on the AgentSession
// itself (spec.approval) and is managed by its owner.
// +kubebuilder:validation:Enum=tenant;project;platform
type ModificationPolicyScope string

const (
	ModificationPolicyScopeTenant   ModificationPolicyScope = "tenant"
	ModificationPolicyScopeProject  ModificationPolicyScope = "project"
	ModificationPolicyScopePlatform ModificationPolicyScope = "platform"
)

// ModificationPolicyDefaultAction is what happens when nobody explicitly acts.
// "Manual" still means deny by inaction; "Reject" makes that denial immediate
// and records the policy identity. A session's own approval rules sit above
// this inherited default and may relax it.
// +kubebuilder:validation:Enum=Manual;Reject;Auto
type ModificationPolicyDefaultAction string

const (
	ModificationPolicyDefaultActionManual ModificationPolicyDefaultAction = "Manual"
	ModificationPolicyDefaultActionAuto   ModificationPolicyDefaultAction = "Auto"
	ModificationPolicyDefaultActionReject ModificationPolicyDefaultAction = "Reject"
)

// ModificationApprovalPolicySpec is an administrator guardrail for modification
// requests. Applicable guardrails combine conservatively: the shortest decision
// timeout wins and allowed tools intersect. A session's own explicit rules sit
// above this inherited default, so an owner with live authority over the target
// may relax a default action, never the tool catalogue or the live checks.
type ModificationApprovalPolicySpec struct {
	// Scope is the level at which this policy applies.
	Scope ModificationPolicyScope `json:"scope"`

	// Tenant is the tenant name governed when Scope is tenant.
	// +optional
	Tenant string `json:"tenant,omitempty"`

	// Project is the project name governed when Scope is project.
	// +optional
	Project string `json:"project,omitempty"`

	// DefaultAction is Manual, Auto or Reject. An omitted value is treated as Manual,
	// which already denies by inaction.
	// +optional
	DefaultAction ModificationPolicyDefaultAction `json:"defaultAction,omitempty"`

	// KindRules and ResourceRules use the same matchers as a session.
	KindRules     []KindApprovalRule     `json:"kindRules,omitempty"`
	ResourceRules []ResourceApprovalRule `json:"resourceRules,omitempty"`

	// DecisionTimeout is inherited unless the session overrides it.
	// +optional
	DecisionTimeout *metav1.Duration `json:"decisionTimeout,omitempty"`

	// AllowedTools intersects the request-tool catalogue for covered requests.
	// An empty list means no additional restriction, not "allow all" on its own;
	// the platform catalogue remains the outer allowlist.
	// +optional
	AllowedTools []ToolName `json:"allowedTools,omitempty"`
}

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-modificationapprovalpolicy,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=modificationapprovalpolicies,verbs=create;update,versions=v1,name=vmodificationapprovalpolicy.app.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true

// ModificationApprovalPolicy is the Schema for the modificationapprovalpolicies
// API. Policy objects are stored in the platform's system namespace and are
// managed through the human modification-policy API.
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Scope",type=string,JSONPath=`.spec.scope`
// +kubebuilder:printcolumn:name="Default",type=string,JSONPath=`.spec.defaultAction`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ModificationApprovalPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec ModificationApprovalPolicySpec `json:"spec,omitempty"`
}

//+kubebuilder:object:root=true

// ModificationApprovalPolicyList contains a list of ModificationApprovalPolicy
type ModificationApprovalPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ModificationApprovalPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ModificationApprovalPolicy{}, &ModificationApprovalPolicyList{})
}
