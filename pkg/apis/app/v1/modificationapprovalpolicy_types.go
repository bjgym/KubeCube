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
// Session policies are not standalone objects: they live on the AgentSession
// itself (SessionModificationApproval) and are managed by its owner.
// +kubebuilder:validation:Enum=tenant;project;platform
type ModificationPolicyScope string

const (
	ModificationPolicyScopeTenant   ModificationPolicyScope = "tenant"
	ModificationPolicyScopeProject  ModificationPolicyScope = "project"
	ModificationPolicyScopePlatform ModificationPolicyScope = "platform"
)

// ModificationPolicyDefaultAction is what happens when nobody explicitly acts.
// "Manual" still means deny by inaction; "Reject" makes that denial immediate
// and records the policy identity. A session's embedded policy may additionally
// list default-approved members, whose matching requests execute once as the
// owner.
// +kubebuilder:validation:Enum=Manual;Reject
type ModificationPolicyDefaultAction string

const (
	ModificationPolicyDefaultActionManual ModificationPolicyDefaultAction = "Manual"
	ModificationPolicyDefaultActionReject ModificationPolicyDefaultAction = "Reject"
)

// ModificationDefaultApproval is one declared group member an owner has
// pre-approved for specific modification tools in one session. The UID binds
// the approval to the object instance; a replacement object needs a new grant.
type ModificationDefaultApproval struct {
	// Cluster is the member cluster the target lives in.
	Cluster string `json:"cluster"`

	// Namespace is the target's namespace.
	Namespace string `json:"namespace"`

	// Kind is the target's workload kind.
	Kind string `json:"kind"`

	// Name is the target's name.
	Name string `json:"name"`

	// UID is the target object's UID.
	UID string `json:"uid"`

	// Tools are the request-only modification tools this member is
	// default-approved for.
	Tools []ToolName `json:"tools"`
}

// SessionModificationApproval is the modification-approval policy a session
// owner configures on one AgentSession (spec.modificationApproval). It travels
// with that session: creating a session may configure it, a clone/rebuild
// copies it, and deleting the session removes it. It is the only policy that
// may pre-approve declared group members; administrator guardrails still win.
type SessionModificationApproval struct {
	// DefaultAction is Manual or Reject. An omitted value is treated as Manual,
	// which already denies by inaction.
	// +optional
	DefaultAction ModificationPolicyDefaultAction `json:"defaultAction,omitempty"`

	// DecisionTimeout shortens the absolute decision deadline for covered
	// requests. It can never lengthen the platform maximum.
	// +optional
	DecisionTimeout *metav1.Duration `json:"decisionTimeout,omitempty"`

	// AllowedTools intersects the request-tool catalogue for this session's
	// covered requests. An empty list means no additional restriction.
	// +optional
	AllowedTools []ToolName `json:"allowedTools,omitempty"`

	// DefaultApprovedMembers are declared group members whose matching
	// modification requests skip human approval and execute once as the session
	// owner. A policy with DefaultAction Reject cannot also list them.
	// +optional
	DefaultApprovedMembers []ModificationDefaultApproval `json:"defaultApprovedMembers,omitempty"`
}

// ModificationApprovalPolicySpec is an administrator guardrail for modification
// requests. Guardrails only restrict; applicable policies combine
// conservatively: Reject wins, allowed tools intersect and the shortest
// timeout wins. They cannot pre-approve members or override a session's
// embedded policy in the permissive direction.
type ModificationApprovalPolicySpec struct {
	// Scope is the level at which this policy applies.
	Scope ModificationPolicyScope `json:"scope"`

	// Tenant is the tenant name governed when Scope is tenant.
	// +optional
	Tenant string `json:"tenant,omitempty"`

	// Project is the project name governed when Scope is project.
	// +optional
	Project string `json:"project,omitempty"`

	// DefaultAction is Manual or Reject. An omitted value is treated as Manual,
	// which already denies by inaction.
	// +optional
	DefaultAction ModificationPolicyDefaultAction `json:"defaultAction,omitempty"`

	// DecisionTimeout shortens the absolute decision deadline for covered
	// requests. It can never lengthen the platform maximum.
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
