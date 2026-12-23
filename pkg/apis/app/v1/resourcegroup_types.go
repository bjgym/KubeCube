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

// GroupPhase is the observed phase of a group.
// +kubebuilder:validation:Enum=Pending;Ready;Degraded
type GroupPhase string

const (
	GroupPhasePending  GroupPhase = "Pending"
	GroupPhaseReady    GroupPhase = "Ready"
	GroupPhaseDegraded GroupPhase = "Degraded"
)

// Scope narrows which kinds an agent session may reach in this group's
// namespace. It is an authorization policy, not a membership filter: a group
// can hold any top-level namespaced Kubernetes or custom resource, including an
// environment anchor, while these lists bound what a session may reach. The
// environment anchor is structural and stays readable as the environment's
// identity; every other object is checked against these lists when a session
// asks for it, including through an explicit permission grant and through the
// MCP tools.
//
// A kind is written as "kind" for the core group and "group/kind" otherwise,
// the way kubectl spells one, because the group of apiVersion: v1 is the empty
// group rather than "v1". Denial wins over allowance, and an empty allow list
// allows every kind outside the deny list.
type Scope struct {
	// AllowedKinds, when set, is the only set of kinds an agent session may
	// reach. Empty means every kind outside DeniedKinds.
	// +optional
	AllowedKinds []string `json:"allowedKinds,omitempty"`

	// DeniedKinds is refused even when the allow list is empty.
	// +optional
	DeniedKinds []string `json:"deniedKinds,omitempty"`

	// AllowedObjects, when set, is the only set of concrete objects an agent
	// session may reach. Denial still wins.
	// +optional
	AllowedObjects []TargetObject `json:"allowedObjects,omitempty"`

	// DeniedObjects is refused even when AllowedObjects is empty.
	// +optional
	DeniedObjects []TargetObject `json:"deniedObjects,omitempty"`
}

// TemplatePolicy narrows the environment and middleware templates a group may
// use. Template definitions stay owned by agentenv; the group only states which
// of them it accepts. A name is the template's name, which is what the
// environment anchor records for its own environment template and its current
// middleware templates (a Kit is imported as a middleware template and has no
// separate object). An empty allow list means every template outside the deny
// list; a name in both lists is refused.
type TemplatePolicy struct {
	// AllowedEnvironmentTemplates, when set, is the only set of environment
	// templates this group accepts.
	// +optional
	AllowedEnvironmentTemplates []string `json:"allowedEnvironmentTemplates,omitempty"`

	// DeniedEnvironmentTemplates is refused even when the allow list is empty.
	// +optional
	DeniedEnvironmentTemplates []string `json:"deniedEnvironmentTemplates,omitempty"`

	// AllowedMiddlewareTemplates, when set, is the only set of middleware
	// templates (including imported Kits) this group accepts.
	// +optional
	AllowedMiddlewareTemplates []string `json:"allowedMiddlewareTemplates,omitempty"`

	// DeniedMiddlewareTemplates is refused even when the allow list is empty.
	// +optional
	DeniedMiddlewareTemplates []string `json:"deniedMiddlewareTemplates,omitempty"`
}

// AllowsEnvironmentTemplate reports whether the group accepts an environment
// template by name.
func (p TemplatePolicy) AllowsEnvironmentTemplate(name string) bool {
	return templateAllowed(name, p.AllowedEnvironmentTemplates, p.DeniedEnvironmentTemplates)
}

// AllowsMiddlewareTemplate reports whether the group accepts a middleware
// template (or an imported Kit, which is a middleware template) by name.
func (p TemplatePolicy) AllowsMiddlewareTemplate(name string) bool {
	return templateAllowed(name, p.AllowedMiddlewareTemplates, p.DeniedMiddlewareTemplates)
}

func templateAllowed(name string, allowed, denied []string) bool {
	for _, value := range denied {
		if value == name {
			return false
		}
	}
	if len(allowed) == 0 {
		return true
	}
	for _, value := range allowed {
		if value == name {
			return true
		}
	}
	return false
}

// AgentPolicy is what a group allows an agent session to be.
type AgentPolicy struct {
	// DefaultMode is the mode a new session gets when its owner does not choose
	// one. A prod location defaults to readonly.
	// +kubebuilder:validation:Enum=readonly;sandbox
	// +optional
	DefaultMode SessionMode `json:"defaultMode,omitempty"`

	// MaxSessionTTL caps the lifetime a session may ask for.
	// +optional
	MaxSessionTTL *metav1.Duration `json:"maxSessionTTL,omitempty"`

	// SandboxQuotaCap caps what one sandbox may consume, on top of the quota its
	// namespace already carries.
	// +optional
	SandboxQuotaCap corev1.ResourceList `json:"sandboxQuotaCap,omitempty"`
}

// MemberSummary counts what the group currently holds. Declared members are the
// ones a human labelled; derived members are reached through the ownerReference
// chain of a declared member.
type MemberSummary struct {
	// +optional
	Declared int `json:"declared,omitempty"`

	// +optional
	Derived int `json:"derived,omitempty"`

	// UnlabelledWarnings counts members that lost the group label. Losing it
	// takes an object out of scope, so the platform reports it and never
	// re-labels it on its own.
	// +optional
	UnlabelledWarnings int `json:"unlabelledWarnings,omitempty"`
}

// ResourceGroupSpec defines the desired state of ResourceGroup
type ResourceGroupSpec struct {
	// +kubebuilder:validation:MaxLength=100
	// +kubebuilder:validation:MinLength=1
	// +optional
	DisplayName string `json:"displayName,omitempty"`

	// +kubebuilder:validation:MaxLength=200
	// +optional
	Description string `json:"description,omitempty"`

	// Cluster the members live in. One group covers one cluster and one
	// namespace, which is what keeps its scope expressible as a label selector.
	Cluster string `json:"cluster"`

	// +optional
	Scope Scope `json:"scope,omitempty"`

	// +optional
	TemplatePolicy TemplatePolicy `json:"templatePolicy,omitempty"`

	// ReadPolicy is what sessions in this group may read by default. A session
	// selection narrows it further; it can never widen it.
	// +optional
	ReadPolicy ReadPolicy `json:"readPolicy,omitempty"`

	// OperationLimits are group-level ceilings on operations. A session may
	// narrow one but cannot relax a Deny or a forced approval level.
	// +optional
	OperationLimits []OperationLimit `json:"operationLimits,omitempty"`

	// EnvironmentPolicy limits what a session may do inside an agent
	// environment. TemplatePolicy separately limits which templates exist.
	// +optional
	EnvironmentPolicy EnvironmentPolicy `json:"environmentPolicy,omitempty"`

	// HelmBindings are the Helm releases explicitly associated with this
	// group. Helm writes are checked against the resources a release owns and
	// the resources its next revision would own.
	// +optional
	HelmBindings []HelmReleaseBinding `json:"helmBindings,omitempty"`

	// +optional
	Agent AgentPolicy `json:"agent,omitempty"`
}

// ResourceGroupStatus defines the observed state of ResourceGroup. Only cube
// writes it: the group's members are created and changed by Helm, CI, operators
// and the console, so the platform observes them rather than owning them.
type ResourceGroupStatus struct {
	// +optional
	Phase GroupPhase `json:"phase,omitempty"`

	// GroupUID is the value every member carries under
	// kubecube.io/resource-group. It is the scope key.
	// +optional
	GroupUID string `json:"groupUID,omitempty"`

	// Environment is derived from the namespace, then the project, then the
	// cluster, and defaults to prod.
	// +optional
	Environment Environment `json:"environment,omitempty"`

	// +optional
	Members MemberSummary `json:"members,omitempty"`

	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-resourcegroup,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=resourcegroups,verbs=create;update,versions=v1,name=vresourcegroup.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true
//+kubebuilder:subresource:status

// ResourceGroup is the Schema for the resourcegroups API
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="DisplayName",type=string,JSONPath=`.spec.displayName`
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.cluster`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type ResourceGroup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ResourceGroupSpec   `json:"spec,omitempty"`
	Status ResourceGroupStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// ResourceGroupList contains a list of ResourceGroup
type ResourceGroupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ResourceGroup `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ResourceGroup{}, &ResourceGroupList{})
}
