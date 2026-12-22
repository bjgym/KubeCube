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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SandboxNetworkEgressRule is one destination a sandbox may reach. An empty
// rule allows all destinations; otherwise the rule matches when the destination
// is in the resource group's namespace or matches CIDR. Ports and protocols
// narrow the allowed traffic; an empty port list means every port.
type SandboxNetworkEgressRule struct {
	// GroupNamespace allows egress to the resource group's own namespace.
	// +optional
	GroupNamespace bool `json:"groupNamespace,omitempty"`

	// CIDR is an IP block, for example 10.0.0.0/8.
	// +optional
	CIDR string `json:"cidr,omitempty"`

	// Ports are the destination ports. Empty means all ports.
	// +optional
	Ports []int32 `json:"ports,omitempty"`

	// Protocols are TCP, UDP or SCTP. Empty means every protocol.
	// +optional
	Protocols []corev1.Protocol `json:"protocols,omitempty"`
}

// AgentSandboxNetworkPolicy defines the network reach of sandboxes created for
// a resource group or one session. The sandbox is isolated by default: ingress
// is denied and egress is denied unless this policy names a destination.
type AgentSandboxNetworkPolicySpec struct {
	// Cluster the sandbox runs in.
	Cluster string `json:"cluster"`

	// GroupRef applies this policy to every sandbox of one group.
	// +optional
	GroupRef *GroupRef `json:"groupRef,omitempty"`

	// SessionRef applies this policy to one session's sandbox.
	// +optional
	SessionRef *ObjectRef `json:"sessionRef,omitempty"`

	// DNSAllowed lets the sandbox resolve names through cluster DNS.
	// +optional
	DNSAllowed bool `json:"dnsAllowed,omitempty"`

	// AllowAllEgress opens every egress destination. It exists for an operator
	// who explicitly wants the old open-sandbox behaviour; the default is false.
	// +optional
	AllowAllEgress bool `json:"allowAllEgress,omitempty"`

	// Egress lists the allowed destinations. When empty and AllowAllEgress is
	// false, the sandbox can reach nothing outside itself except DNS when that
	// option is set.
	// +optional
	Egress []SandboxNetworkEgressRule `json:"egress,omitempty"`
}

// AgentSandboxNetworkPolicy is the Schema for the agentsandboxnetworkpolicies API.
// +kubebuilder:object:root=true
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Group",type=string,JSONPath=`.spec.groupRef.name`
// +kubebuilder:printcolumn:name="Session",type=string,JSONPath=`.spec.sessionRef.name`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type AgentSandboxNetworkPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec AgentSandboxNetworkPolicySpec `json:"spec,omitempty"`
}

// AgentSandboxNetworkPolicyList contains a list of AgentSandboxNetworkPolicy.
// +kubebuilder:object:root=true
type AgentSandboxNetworkPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentSandboxNetworkPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AgentSandboxNetworkPolicy{}, &AgentSandboxNetworkPolicyList{})
}
