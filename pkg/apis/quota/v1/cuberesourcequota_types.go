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
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// GlobalNodesPool means
const GlobalNodesPool = "global"

type TargetObj struct {
	Name string     `json:"name,omitempty"`
	Kind TargetKind `json:"kind,omitempty"`
}

type TargetKind string

const (
	NodesPoolObj TargetKind = "NodesPool"
	TenantObj    TargetKind = "Tenant"
	ProjectObj   TargetKind = "Project"
)

// CubeResourceQuotaSpec defines the desired state of CubeResourceQuota
type CubeResourceQuotaSpec struct {
	// Hard is the set of desired hard limits for each named resource.
	// Its empty when TargetObj is NodesPoolObj
	Hard v1.ResourceList `json:"hard,omitempty"`

	// ParentQuota point to upper quota, its empty if current is top level
	// meanwhile PhysicalLimit will be used as limit condition
	// +optional
	ParentQuota string `json:"parentQuota,omitempty"`

	// Target point to the subject object quota to effect
	Target TargetObj `json:"target,omitempty"`
}

// CubeResourceQuotaStatus defines the observed state of CubeResourceQuota
type CubeResourceQuotaStatus struct {
	// Hard is the set of enforced hard limits for each named resource.
	// Limit always equals to request when TargetObj is NodesPoolObj
	// +optional
	Hard v1.ResourceList `json:"hard,omitempty"`
	// Used is the current observed total usage of the resource in the namespace
	// +optional
	Used v1.ResourceList `json:"used,omitempty"`

	// SubResourceQuotas contains child resource quotas of cube resource quota.
	// {name}.{namespace}.quota means resource quota
	// {name}.quota means cube resource quota
	// +optional
	SubResourceQuotas []string `json:"subResourceQuotas,omitempty"`
}

//+kubebuilder:object:root=true
//+kubebuilder:subresource:status
//+kubebuilder:resource:categories="quota",scope="Cluster"

// CubeResourceQuota is the Schema for the cuberesourcequota API
type CubeResourceQuota struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   CubeResourceQuotaSpec   `json:"spec,omitempty"`
	Status CubeResourceQuotaStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// CubeResourceQuotaList contains a list of CubeResourceQuota
type CubeResourceQuotaList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CubeResourceQuota `json:"items"`
}

func init() {
	SchemeBuilder.Register(&CubeResourceQuota{}, &CubeResourceQuotaList{})
}
