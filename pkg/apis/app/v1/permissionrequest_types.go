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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PermissionRequestPhase is the observed phase of one permission request.
// +kubebuilder:validation:Enum=Pending;Approved;Rejected;Expired;Cancelled
type PermissionRequestPhase string

const (
	PermissionRequestPhasePending   PermissionRequestPhase = "Pending"
	PermissionRequestPhaseApproved  PermissionRequestPhase = "Approved"
	PermissionRequestPhaseRejected  PermissionRequestPhase = "Rejected"
	PermissionRequestPhaseExpired   PermissionRequestPhase = "Expired"
	PermissionRequestPhaseCancelled PermissionRequestPhase = "Cancelled"
)

// PermissionRequestSpec defines the desired state of PermissionRequest.
//
// A request asks for a scope outside what the session already holds. It can
// only ask for reads and renders: a write is never granted to an agent through
// this path, so approval can widen what the agent sees and never what it may
// change.
type PermissionRequestSpec struct {
	// SessionRef is the session asking. It carries the UID, so a name deleted
	// and recreated does not inherit the requests of the session that held it.
	SessionRef ObjectRef `json:"sessionRef"`

	// +optional
	Namespaces []string `json:"namespaces,omitempty"`

	// +optional
	Target PermissionTarget `json:"target,omitempty"`

	// Tools is the subset of the group-reading tools requested.
	// +optional
	Tools []ToolName `json:"tools,omitempty"`

	// Reason is why the session needs this scope. It is required: an approver
	// deciding whether to widen an agent's reach needs the agent's own account
	// of what it is for.
	// +kubebuilder:validation:MaxLength=500
	Reason string `json:"reason"`

	// +optional
	TTL *metav1.Duration `json:"ttl,omitempty"`

	// IdempotencyKey is the caller's key for this submission, so a retry is
	// answered with the recorded request instead of creating a second one.
	// +optional
	IdempotencyKey string `json:"idempotencyKey,omitempty"`

	// ArgsDigest is the hash of the normalized arguments. A retry with the same
	// key but different arguments is a conflict, not a replay.
	// +optional
	ArgsDigest string `json:"argsDigest,omitempty"`
}

// PermissionRequestStatus defines the observed state of PermissionRequest
type PermissionRequestStatus struct {
	// +optional
	Phase PermissionRequestPhase `json:"phase,omitempty"`

	// Requester is the session's owner, taken from the session rather than from
	// the request, because the requester's own approval never counts.
	// +optional
	Requester string `json:"requester,omitempty"`

	// +optional
	Approvals []ApprovalRecord `json:"approvals,omitempty"`

	// RequiredApprovers is how many distinct approvers this request needs,
	// stored so a later environment change does not move the bar for a request
	// already under review.
	// +optional
	RequiredApprovers int `json:"requiredApprovers,omitempty"`

	// GrantRef is the authorization approval produced.
	// +optional
	GrantRef *ObjectRef `json:"grantRef,omitempty"`

	// +optional
	Message string `json:"message,omitempty"`

	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-permissionrequest,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=permissionrequests,verbs=create;update,versions=v1,name=vpermissionrequest.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true
//+kubebuilder:subresource:status

// PermissionRequest is the Schema for the permissionrequests API
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Session",type=string,JSONPath=`.spec.sessionRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type PermissionRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PermissionRequestSpec   `json:"spec,omitempty"`
	Status PermissionRequestStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// PermissionRequestList contains a list of PermissionRequest
type PermissionRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PermissionRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&PermissionRequest{}, &PermissionRequestList{})
}
