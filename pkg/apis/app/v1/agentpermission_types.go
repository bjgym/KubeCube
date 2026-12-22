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

// PermissionPhase is the observed phase of one authorization.
// +kubebuilder:validation:Enum=Pending;Active;Expired;Revoked
type PermissionPhase string

const (
	PermissionPhasePending PermissionPhase = "Pending"
	PermissionPhaseActive  PermissionPhase = "Active"
	PermissionPhaseExpired PermissionPhase = "Expired"
	PermissionPhaseRevoked PermissionPhase = "Revoked"
)

// PermissionEffect is what an authorization does when it matches.
//
// Deny exists as a value rather than as an absence because a narrower refusal
// has to be expressible: "everything this group holds except this object" has
// no allow-only spelling, and an operator writing one needs a way to say it.
// +kubebuilder:validation:Enum=Allow;Deny
type PermissionEffect string

const (
	PermissionEffectAllow PermissionEffect = "Allow"
	PermissionEffectDeny  PermissionEffect = "Deny"
)

// PermissionSource is where an authorization came from. A person creates a
// Manual one, a controller compiles the Baseline from the group's declared
// members, and an approved request produces a Request one. The source is what
// lets the platform refuse a hand-written grant the scope rules would never
// compile, and lets revocation treat the three differently.
// +kubebuilder:validation:Enum=Baseline;Manual;Request
type PermissionSource string

const (
	PermissionSourceBaseline PermissionSource = "Baseline"
	PermissionSourceManual   PermissionSource = "Manual"
	PermissionSourceRequest  PermissionSource = "Request"
)

// PermissionOperation is one action an authorization can permit.
//
// The list is the action registry in its CRD spelling. get reads a complete
// object (including its YAML), list enumerates a kind under the authorization,
// and apply/delete change a member only when the authorization names the direct
// execution mode. validate and chart_versions existed as tools before the
// operation split and stay spellable so old authorizations keep their meaning.
// +kubebuilder:validation:Enum=get;list;events;logs;exec;apply;delete;render;validate;chart_versions
type PermissionOperation string

const (
	OperationGet           PermissionOperation = "get"
	OperationList          PermissionOperation = "list"
	OperationEvents        PermissionOperation = "events"
	OperationLogs          PermissionOperation = "logs"
	OperationExec          PermissionOperation = "exec"
	OperationApply         PermissionOperation = "apply"
	OperationDelete        PermissionOperation = "delete"
	OperationRender        PermissionOperation = "render"
	OperationValidate      PermissionOperation = "validate"
	OperationChartVersions PermissionOperation = "chart_versions"
)

// PermissionExecutionMode is where a mutating operation may run. Reads ignore
// it. A direct authorisation is an explicit production grant; sandbox and
// change-request keep the operation inside the existing sandbox flow.
// +kubebuilder:validation:Enum=direct;sandbox;change-request
type PermissionExecutionMode string

const (
	ExecutionDirect        PermissionExecutionMode = "direct"
	ExecutionSandbox       PermissionExecutionMode = "sandbox"
	ExecutionChangeRequest PermissionExecutionMode = "change-request"
)

// ExecConstraint narrows what a pod_exec call may do beyond its target object.
type ExecConstraint struct {
	// Containers, when set, is the only set of containers exec may enter.
	// +optional
	Containers []string `json:"containers,omitempty"`

	// Commands, when set, is the set of command prefixes allowed to run. A
	// command matches when its joined words equal one entry or start with that
	// entry followed by a space.
	// +optional
	Commands []string `json:"commands,omitempty"`

	// Timeout bounds one call. Zero uses the server default.
	// +optional
	Timeout *metav1.Duration `json:"timeout,omitempty"`

	// Interactive allows an attached stdin. The HTTP surface is non-interactive
	// today, so a false value keeps that contract explicit.
	// +optional
	Interactive bool `json:"interactive,omitempty"`
}

// PermissionConstraints are per-operation limits. An operation without a
// constraint section uses the server's safe defaults.
type PermissionConstraints struct {
	// +optional
	Exec *ExecConstraint `json:"exec,omitempty"`
}

// PermissionTarget is which objects an authorization covers, expressed as the
// conditions a member object satisfies. The conditions are ANDed: an object
// must be in the namespace set, of a listed kind, carry the labels, carry the
// annotations and be one of the explicit objects, for every condition that is
// set. An unset condition constrains nothing.
type PermissionTarget struct {
	// Kinds are fully qualified types, "apps/v1/Deployment" or "v1/ConfigMap".
	// A kind alone would not identify a type: two API groups can carry the same
	// kind.
	// +optional
	Kinds []string `json:"kinds,omitempty"`

	// MatchLabels narrows by label selector.
	// +optional
	MatchLabels map[string]string `json:"matchLabels,omitempty"`

	// MatchAnnotations narrows by annotation, after the read. Kubernetes has no
	// annotation selector, so a result filtered this way is marked as filtered
	// rather than claimed to be exact.
	// +optional
	MatchAnnotations map[string]string `json:"matchAnnotations,omitempty"`

	// Objects names explicit objects, the most specific condition there is.
	// +optional
	Objects []TargetObject `json:"objects,omitempty"`

	// ExcludeKinds subtracts complete types from the match.
	// +optional
	ExcludeKinds []string `json:"excludeKinds,omitempty"`

	// ExcludeObjects subtracts explicit objects from the match.
	// +optional
	ExcludeObjects []TargetObject `json:"excludeObjects,omitempty"`
}

// PermissionResolved is a preview of what an authorization covers. It is
// computed for a reviewer and for audit, and it is never the basis of a
// decision: the decision is taken against live objects.
type PermissionResolved struct {
	// +optional
	Objects int `json:"objects,omitempty"`

	// +optional
	Namespaces int `json:"namespaces,omitempty"`

	// Truncated says the count stopped at a bound rather than covering
	// everything that matched.
	// +optional
	Truncated bool `json:"truncated,omitempty"`
}

// AgentPermissionSpec defines the desired state of AgentPermission
type AgentPermissionSpec struct {
	// Cluster the authorized objects live in. One authorization covers one
	// cluster and the namespaces of one project.
	Cluster string `json:"cluster"`

	// GroupRef makes this a group-scoped authorization. A Baseline is always one
	// of these, and it is evaluated against the group's live members rather than
	// against a copy taken when the session started.
	// +optional
	GroupRef *GroupRef `json:"groupRef,omitempty"`

	// SessionRef makes this a session-scoped authorization. Exactly one of
	// GroupRef and SessionRef is set.
	// +optional
	SessionRef *ObjectRef `json:"sessionRef,omitempty"`

	// Namespaces the authorization reaches. They must share the group's tenant
	// and project, and a Baseline carries none because its members say where it
	// reaches.
	// +optional
	Namespaces []string `json:"namespaces,omitempty"`

	// +optional
	Target PermissionTarget `json:"target,omitempty"`

	// Tools is the subset of the group-reading tools this authorization allows.
	// Sandbox writes and session control are not authorizable: the first is
	// decided by the session's mode and the second belongs to the session
	// itself.
	// +optional
	Tools []ToolName `json:"tools,omitempty"`

	// Operations are the actions this authorization permits. A grant that names
	// operations uses these instead of the legacy tool list; a grant that only
	// names tools keeps that meaning.
	// +optional
	Operations []PermissionOperation `json:"operations,omitempty"`

	// Execution is where a mutating operation (apply, delete, exec) may run.
	// Direct is an explicit production grant; apply and delete without it stay
	// available only through the sandbox and change-request paths.
	// +optional
	Execution PermissionExecutionMode `json:"execution,omitempty"`

	// Constraints narrow the parameters one operation may use.
	// +optional
	Constraints PermissionConstraints `json:"constraints,omitempty"`

	Effect PermissionEffect `json:"effect"`

	// TTL bounds the authorization's life. A request-derived authorization may
	// not outlive the session that asked for it.
	// +optional
	TTL *metav1.Duration `json:"ttl,omitempty"`

	Source PermissionSource `json:"source"`
}

// AgentPermissionStatus defines the observed state of AgentPermission
type AgentPermissionStatus struct {
	// +optional
	Phase PermissionPhase `json:"phase,omitempty"`

	// +optional
	Resolved PermissionResolved `json:"resolved,omitempty"`

	// AbsorbedBy names the wider authorization that covers this one. Absorption
	// changes what a list shows and what the auto-approval rule considers; it
	// does not change what this authorization allows.
	// +optional
	AbsorbedBy string `json:"absorbedBy,omitempty"`

	// AbsorbedCount is how many narrower authorizations this one covers.
	// +optional
	AbsorbedCount int `json:"absorbedCount,omitempty"`

	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-agentpermission,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=agentpermissions,verbs=create;update,versions=v1,name=vagentpermission.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true
//+kubebuilder:subresource:status

// AgentPermission is the Schema for the agentpermissions API
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Effect",type=string,JSONPath=`.spec.effect`
// +kubebuilder:printcolumn:name="Source",type=string,JSONPath=`.spec.source`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Expires",type="date",JSONPath=`.spec.ttl`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type AgentPermission struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentPermissionSpec   `json:"spec,omitempty"`
	Status AgentPermissionStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// AgentPermissionList contains a list of AgentPermission
type AgentPermissionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentPermission `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AgentPermission{}, &AgentPermissionList{})
}
