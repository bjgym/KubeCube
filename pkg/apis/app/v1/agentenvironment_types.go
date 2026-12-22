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
