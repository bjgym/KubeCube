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

// ObjectRef identifies one object by the only identity that cannot be reused.
//
// A name can be deleted and created again, and whoever recreates it inherits
// nothing the old one owned. Every reference an authorization, a request or a
// change request keeps is therefore a UID, and the name and namespace are
// carried beside it only so a person can read the record.
type ObjectRef struct {
	// Namespace the object lives in.
	Namespace string `json:"namespace"`

	// Name of the object.
	Name string `json:"name"`

	// UID of the object.
	UID string `json:"uid"`
}

// TargetObject names one object an authorization or a request is about. Unlike
// ObjectRef it carries the API version, because a kind alone does not identify
// a type: the same kind can exist in two API groups.
type TargetObject struct {
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// UID pins the object across delete-and-recreate. When set, the decision
	// must match the current object's UID as well as its name.
	// +optional
	UID string `json:"uid,omitempty"`

	// APIVersion is the fully qualified version, for example apps/v1.
	// +optional
	APIVersion string `json:"apiVersion,omitempty"`

	// Kind of the object.
	// +optional
	Kind string `json:"kind,omitempty"`

	// Name of the object.
	// +optional
	Name string `json:"name,omitempty"`
}

// ApprovalRecord is one entry in an approval ledger. A ledger rather than a
// counter, because the rules have to answer "may this person approve again"
// and "are the approvers distinct", and a count cannot answer either.
type ApprovalRecord struct {
	// User is the platform user who approved.
	User string `json:"user"`

	// At is when the approval was recorded.
	At metav1.Time `json:"at"`

	// Digest binds the approval to the request content that was approved. It
	// is recorded for modification requests so an audit can show what the
	// approver actually saw; older ledgers leave it empty.
	// +optional
	Digest string `json:"digest,omitempty"`
}

// GroupRef points at one resource group in one cluster. It carries the UID
// because that, and not the name, is the scope key: a name can be deleted and
// recreated, a UID cannot, so recreating a name inherits nothing.
type GroupRef struct {
	// Name of the ResourceGroup.
	Name string `json:"name"`

	// UID of the ResourceGroup.
	UID string `json:"uid"`

	// Cluster the group's members live in.
	Cluster string `json:"cluster"`

	// Namespace the group and its members live in.
	Namespace string `json:"namespace"`
}

// Environment is where a group sits. It is derived from the namespace, then the
// project, then the cluster, and defaults to prod when nothing records one.
// It raises thresholds — approvals, quota caps, the default session mode — and
// takes no part in the decision about what may be written.
// +kubebuilder:validation:Enum=prod;staging;dev
type Environment string

const (
	EnvironmentProd    Environment = "prod"
	EnvironmentStaging Environment = "staging"
	EnvironmentDev     Environment = "dev"
)
