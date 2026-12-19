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

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// ModificationPolicyScope is the scope a modification approval policy governs.
// +kubebuilder:validation:Enum=owner;tenant;project;platform
type ModificationPolicyScope string

const (
	ModificationPolicyScopeOwner    ModificationPolicyScope = "owner"
	ModificationPolicyScopeTenant   ModificationPolicyScope = "tenant"
	ModificationPolicyScopeProject  ModificationPolicyScope = "project"
	ModificationPolicyScopePlatform ModificationPolicyScope = "platform"
)

// ModificationPolicyDefaultAction is what happens when nobody explicitly acts.
// "Manual" still means deny by inaction; "Reject" makes that denial immediate
// and records the policy identity. Neither value can approve automatically.
// +kubebuilder:validation:Enum=Manual;Reject
type ModificationPolicyDefaultAction string

const (
	ModificationPolicyDefaultActionManual ModificationPolicyDefaultAction = "Manual"
	ModificationPolicyDefaultActionReject ModificationPolicyDefaultAction = "Reject"
)

// ModificationApprovalPolicySpec is a restrictive standing policy for
// modification requests. Applicable policies combine conservatively: Reject
// wins, allowed tools intersect and the shortest timeout wins.
type ModificationApprovalPolicySpec struct {
	// Scope is the level at which this policy applies.
	Scope ModificationPolicyScope `json:"scope"`

	// Owner is the platform user governed when Scope is owner.
	// +optional
	Owner string `json:"owner,omitempty"`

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
