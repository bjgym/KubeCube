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

// AgentEnvironmentSpec is the identity an environment anchor carries. The
// anchor is one namespaced object a person declares into a resource group,
// alongside ordinary Kubernetes and custom resources; the runtime, services,
// secrets, network policy and dedicated middleware of the environment are
// reached through its ownerReference instead.
type AgentEnvironmentSpec struct {
	// EnvironmentID is the id of the agentenv record this anchor represents.
	EnvironmentID string `json:"environmentId"`

	// EnvironmentName is the name the environment was created with. It is shown
	// beside the id, which is what the anchor is named after.
	// +optional
	EnvironmentName string `json:"environmentName,omitempty"`

	// TemplateName is the environment template the record was created from. A
	// resource group's template policy is checked against it when the anchor is
	// declared, so the anchor states it rather than leaving the platform to read
	// another service's database for a membership question.
	// +optional
	TemplateName string `json:"templateName,omitempty"`

	// MiddlewareTemplates are the middleware template names currently used by
	// the environment, including dedicated middleware and Kit imports: a Kit is
	// imported as a middleware template and has no separate object. A resource
	// group's template policy checks them with the environment template when
	// the anchor is declared, so the anchor carries the current set rather than
	// asking KubeCube to read agentenv's database.
	// +optional
	MiddlewareTemplates []string `json:"middlewareTemplates,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Environment",type=string,JSONPath=`.spec.environmentId`
// +kubebuilder:printcolumn:name="Template",type=string,JSONPath=`.spec.templateName`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"

// AgentEnvironment is the node of an environment in the resource-group graph.
// It is created and deleted by agentenv, named after the environment id, and
// lives beside the environment's own resources so an ownerReference can reach
// them. A person binds it to one group with the ordinary membership label; an
// unbound anchor is invisible to AI.
type AgentEnvironment struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AgentEnvironmentSpec `json:"spec,omitempty"`
}

//+kubebuilder:object:root=true

// AgentEnvironmentList contains a list of AgentEnvironment
type AgentEnvironmentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentEnvironment `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AgentEnvironment{}, &AgentEnvironmentList{})
}
