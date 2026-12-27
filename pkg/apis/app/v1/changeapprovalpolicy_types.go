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

// ChangeApprovalCounts is the number of distinct people a ChangeRequest needs
// in each environment. The platform-level policy owns only this threshold:
// session-level modification approvals live on the AgentSession.
type ChangeApprovalCounts struct {
	// Dev is how many distinct approvers a change in a dev location needs.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=5
	Dev int32 `json:"dev"`

	// Staging is how many distinct approvers a change in a staging location needs.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=5
	Staging int32 `json:"staging"`

	// Prod is how many distinct approvers a change in a production location needs.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=5
	Prod int32 `json:"prod"`
}

// ChangeApprovalPolicySpec is the platform-level policy for ChangeRequest
// approval. It is a singleton: the platforms' change-order approval rules at
// dev, staging and prod, with defaults (0, 1, 2) when no object is stored.
type ChangeApprovalPolicySpec struct {
	RequiredApprovers ChangeApprovalCounts `json:"requiredApprovers"`
}

// +kubebuilder:object:root=true

// ChangeApprovalPolicy is the platform-level change-order approval policy.
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Dev",type=integer,JSONPath=`.spec.requiredApprovers.dev`
// +kubebuilder:printcolumn:name="Staging",type=integer,JSONPath=`.spec.requiredApprovers.staging`
// +kubebuilder:printcolumn:name="Prod",type=integer,JSONPath=`.spec.requiredApprovers.prod`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ChangeApprovalPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec ChangeApprovalPolicySpec `json:"spec,omitempty"`
}

//+kubebuilder:object:root=true

// ChangeApprovalPolicyList contains a list of ChangeApprovalPolicy
type ChangeApprovalPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ChangeApprovalPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ChangeApprovalPolicy{}, &ChangeApprovalPolicyList{})
}
