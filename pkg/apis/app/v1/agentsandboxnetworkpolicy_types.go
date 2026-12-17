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
