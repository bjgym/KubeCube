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

// SessionScopeKind is the level a resource MCP session is created at. A
// session has exactly one, and it never changes: moving to another level is a
// new authorization decision, not an edit.
// +kubebuilder:validation:Enum=Tenant;Project;ResourceGroup
type SessionScopeKind string

const (
	// SessionScopeKindTenant covers what the owner may read in one tenant,
	// projected across its projects and spaces.
	SessionScopeKindTenant SessionScopeKind = "Tenant"

	// SessionScopeKindProject covers what the owner may read in one project.
	SessionScopeKindProject SessionScopeKind = "Project"

	// SessionScopeKindResourceGroup covers the members of one resource group.
	SessionScopeKindResourceGroup SessionScopeKind = "ResourceGroup"
)

// ScopeKind is the older spelling of SessionScopeKind, kept so code that
// describes the three session levels without the Session prefix reads the same
// values.
type ScopeKind = SessionScopeKind

const (
	ScopeKindTenant        = SessionScopeKindTenant
	ScopeKindProject       = SessionScopeKindProject
	ScopeKindResourceGroup = SessionScopeKindResourceGroup
)

// ScopeRef identifies the object a session is scoped to by UID. The name,
// cluster and namespace are carried so a person can read the record, but the
// UID is the identity: a deleted and recreated name inherits no session.
type ScopeRef struct {
	// Name of the tenant, project or resource group.
	Name string `json:"name"`

	// UID of that object. It is immutable for the life of the session.
	UID string `json:"uid"`

	// Cluster the scoped object lives in. A resource group names its cluster;
	// tenant and project objects are pivot objects and may omit it.
	// +optional
	Cluster string `json:"cluster,omitempty"`

	// Namespace the scoped resource group lives in, or the project's
	// namespace. A tenant or project scope may omit it.
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// SessionScope is the three-level scope of a session. Legacy sessions that
// only carry spec.groupRef read as a ResourceGroup scope pointing at that
// group; their scope identity is still the group UID.
type SessionScope struct {
	// Kind is Tenant, Project or ResourceGroup.
	Kind SessionScopeKind `json:"kind"`

	// Ref pins the scoped object by UID.
	Ref ScopeRef `json:"ref"`
}

// SessionSelectionMode is how a session narrows the resources inside its
// scope. The empty value is treated as All, which is what a legacy session
// carrying no selection means.
// +kubebuilder:validation:Enum=All;Inherit;Explicit;Dynamic
type SessionSelectionMode string

const (
	// SessionSelectionModeAll inherits every resource the group currently
	// allows. A later member becomes reachable automatically.
	SessionSelectionModeAll SessionSelectionMode = "All"

	// SessionSelectionModeInherit is the older spelling of All, accepted so
	// requests written before the mode was named All keep their meaning.
	SessionSelectionModeInherit SessionSelectionMode = "Inherit"

	// SessionSelectionModeExplicit permits only the listed objects. The list
	// must not be empty: an empty explicit selection denies everything and is
	// refused rather than silently read as All.
	SessionSelectionModeExplicit SessionSelectionMode = "Explicit"

	// SessionSelectionModeDynamic matches resources by kind and label at
	// evaluation time.
	SessionSelectionModeDynamic SessionSelectionMode = "Dynamic"
)

// SelectionMode is the shorter spelling of SessionSelectionMode.
type SelectionMode = SessionSelectionMode

const (
	SelectionModeAll      = SessionSelectionModeAll
	SelectionModeInherit  = SessionSelectionModeInherit
	SelectionModeExplicit = SessionSelectionModeExplicit
	SelectionModeDynamic  = SessionSelectionModeDynamic
)

// SessionSelection is the session's own resource range. It is applied before
// the group baseline, manual grants and request-derived grants: a resource
// outside it is inaccessible even when the group allows it.
type SessionSelection struct {
	// Mode is All, Explicit or Dynamic. Omitted means All for a legacy
	// session.
	// +optional
	Mode SessionSelectionMode `json:"mode,omitempty"`

	// Resources is the explicit object set when Mode is Explicit. UID binds
	// each entry to one object instance; an empty list is invalid.
	// +optional
	Resources []TargetObject `json:"resources,omitempty"`

	// Kinds narrows a Dynamic selection. Entries use the same spelling as
	// ResourceGroup.spec.scope.allowedKinds.
	// +optional
	Kinds []string `json:"kinds,omitempty"`

	// MatchLabels narrows a Dynamic selection by label.
	// +optional
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

// SessionCapability is a family of tools a session may use. A capability is
// the coarse grant; the tool allowlist and the operation rules remain the
// finer, independent limits.
// +kubebuilder:validation:Enum=kubernetes;environment;helm;sandbox;database;network;pipeline
type SessionCapability string

const (
	SessionCapabilityKubernetes  SessionCapability = "kubernetes"
	SessionCapabilityEnvironment SessionCapability = "environment"
	SessionCapabilityHelm        SessionCapability = "helm"
	SessionCapabilitySandbox     SessionCapability = "sandbox"
	SessionCapabilityDatabase    SessionCapability = "database"
	SessionCapabilityNetwork     SessionCapability = "network"
	SessionCapabilityPipeline    SessionCapability = "pipeline"
)

// Capability is the shorter spelling of SessionCapability.
type Capability = SessionCapability

const (
	CapabilityKubernetes  = SessionCapabilityKubernetes
	CapabilityEnvironment = SessionCapabilityEnvironment
	CapabilityHelm        = SessionCapabilityHelm
	CapabilitySandbox     = SessionCapabilitySandbox
	CapabilityDatabase    = SessionCapabilityDatabase
	CapabilityNetwork     = SessionCapabilityNetwork
	CapabilityPipeline    = SessionCapabilityPipeline
)

// ApprovalOperation is one action an approval rule covers. It is a string
// rather than a closed enum because the tool catalogue grows: a rule that names
// an operation is only acted on when the tool registry also knows it, and a
// rule naming nothing is rejected at admission.
type ApprovalOperation string

const (
	ApprovalOperationGet    ApprovalOperation = "get"
	ApprovalOperationList   ApprovalOperation = "list"
	ApprovalOperationEvents ApprovalOperation = "events"
	ApprovalOperationLogs   ApprovalOperation = "logs"
	ApprovalOperationYAML   ApprovalOperation = "yaml"
	// ApprovalOperationApply covers a generic apply. It is the historical
	// spelling and still matches both creation and modification, so an
	// existing rule is neither narrowed nor widened by the create/update split.
	ApprovalOperationApply ApprovalOperation = "apply"
	// ApprovalOperationCreate covers creating an object that does not exist.
	ApprovalOperationCreate ApprovalOperation = "create"
	// ApprovalOperationUpdate covers modifying an existing object.
	ApprovalOperationUpdate          ApprovalOperation = "update"
	ApprovalOperationDelete          ApprovalOperation = "delete"
	ApprovalOperationExec            ApprovalOperation = "exec"
	ApprovalOperationScale           ApprovalOperation = "scale"
	ApprovalOperationRestart         ApprovalOperation = "restart"
	ApprovalOperationSetImage        ApprovalOperation = "set_image"
	ApprovalOperationRender          ApprovalOperation = "render"
	ApprovalOperationValidate        ApprovalOperation = "validate"
	ApprovalOperationChartVersions   ApprovalOperation = "chart_versions"
	ApprovalOperationInstall         ApprovalOperation = "install"
	ApprovalOperationUpgrade         ApprovalOperation = "upgrade"
	ApprovalOperationRollback        ApprovalOperation = "rollback"
	ApprovalOperationUninstall       ApprovalOperation = "uninstall"
	ApprovalOperationReset           ApprovalOperation = "reset"
	ApprovalOperationMountMiddleware ApprovalOperation = "mount_middleware"
	ApprovalOperationFileRead        ApprovalOperation = "file_read"
	ApprovalOperationFileWrite       ApprovalOperation = "file_write"
	ApprovalOperationShell           ApprovalOperation = "shell"
	ApprovalOperationBrowser         ApprovalOperation = "browser"
)

// ApprovalAction is what a matching rule does. Auto skips human approval for an
// operation that is otherwise authorized; it never creates authorization.
// Manual requires a person; ChangeRequest requires a change order; Deny is an
// explicit prohibition that no narrower allow can override.
// +kubebuilder:validation:Enum=Auto;Manual;ChangeRequest;Change;Deny;Forbidden
type ApprovalAction string

const (
	// ApprovalActionAuto is a pre-approval (免审批) for the covered operation.
	ApprovalActionAuto ApprovalAction = "Auto"

	// ApprovalActionManual requires a person to approve the operation.
	ApprovalActionManual ApprovalAction = "Manual"

	// ApprovalActionChangeRequest sends the operation to the platform change
	// order flow.
	ApprovalActionChangeRequest ApprovalAction = "ChangeRequest"

	// ApprovalActionDeny refuses the operation outright.
	ApprovalActionDeny ApprovalAction = "Deny"
)

// Older or alternative spellings of the same four actions. They are accepted
// at admission and in existing records, and resolve exactly like the canonical
// value beside them.
const (
	ApprovalActionChange    ApprovalAction = "Change"
	ApprovalActionForbidden ApprovalAction = "Forbidden"
)

// KindApprovalRule sets the approval action for one resource type, optionally
// narrowed to named operations. An empty operation list covers every operation
// on that kind; a rule with operations is more specific than the bare kind rule.
type KindApprovalRule struct {
	// Kind is the resource kind, either "Deployment" or the qualified
	// "apps/v1/Deployment".
	Kind string `json:"kind"`

	// Operations narrows the rule. Empty covers every operation.
	// +optional
	Operations []ApprovalOperation `json:"operations,omitempty"`

	// Action is Auto, Manual, ChangeRequest or Deny.
	Action ApprovalAction `json:"action"`
}

// ResourceApprovalRule sets the approval action for one concrete object,
// optionally narrowed to named operations. The UID is what binds the exception
// to an instance; a replacement object needs a new rule.
type ResourceApprovalRule struct {
	// UID of the concrete object.
	UID string `json:"uid"`

	// APIVersion and Kind identify the type, for display and matching.
	// +optional
	APIVersion string `json:"apiVersion,omitempty"`

	// +optional
	Kind string `json:"kind,omitempty"`

	// +optional
	Namespace string `json:"namespace,omitempty"`

	// +optional
	Name string `json:"name,omitempty"`

	// Cluster the object lives in.
	// +optional
	Cluster string `json:"cluster,omitempty"`

	// Operations narrows the rule. Empty covers every operation.
	// +optional
	Operations []ApprovalOperation `json:"operations,omitempty"`

	// Action is Auto, Manual, ChangeRequest or Deny.
	Action ApprovalAction `json:"action"`
}

// SessionApproval is the session's approval configuration. Resolution order is
// fixed: explicit prohibitions (system, parent, group, session) win; a forced
// change-order or manual requirement cannot be lowered; then the most specific
// rule wins, in this order:
//
//	resource + operation, resource, kind + operation, kind, defaultAction,
//	platform default (Manual).
//
// This is the session's only approval policy: its owner may set, tighten, relax
// or clear it. Administrator guardrails are a floor in the restrictive fields,
// never a cap on every session decision.
//
// The fields exist on the rule shapes so that all five levels below the forced
// ones are expressible without a separate priority field.
type SessionApproval struct {
	// DefaultAction is the fallback when no kind or resource rule matches. An
	// omitted value is treated as Manual.
	// +optional
	DefaultAction ApprovalAction `json:"defaultAction,omitempty"`

	// DecisionTimeout overrides the decision window of every modification
	// request this session submits. An explicit value replaces the default
	// inherited from administrator guardrails and may shorten or lengthen it
	// within the legal range; clearing it restores the inheritance.
	// +optional
	DecisionTimeout *metav1.Duration `json:"decisionTimeout,omitempty"`

	// KindRules are rules by resource type, optionally by operation.
	// +optional
	KindRules []KindApprovalRule `json:"kindRules,omitempty"`

	// ResourceRules are rules for concrete objects, optionally by operation.
	// A rule for one object may override a kind rule's default; an explicit
	// Deny is never overridden.
	// +optional
	ResourceRules []ResourceApprovalRule `json:"resourceRules,omitempty"`
}

// EffectiveScope resolves the scope a session is judged by. A session that
// carries the explicit scope uses it; a legacy session reads as a
// ResourceGroup scope pointing at its spec.groupRef. The boolean reports
// whether the explicit scope was used.
func (s *AgentSession) EffectiveScope() (SessionScope, bool) {
	if s == nil {
		return SessionScope{}, false
	}
	if s.Spec.Scope != nil {
		return *s.Spec.Scope, true
	}
	return SessionScope{
		Kind: SessionScopeKindResourceGroup,
		Ref: ScopeRef{
			Name:      s.Spec.GroupRef.Name,
			UID:       s.Spec.GroupRef.UID,
			Cluster:   s.Spec.GroupRef.Cluster,
			Namespace: s.Spec.GroupRef.Namespace,
		},
	}, false
}

// ScopeUID is the immutable identity of the session's scope. It is the group
// UID for a legacy session and the referenced object's UID otherwise.
func (s *AgentSession) ScopeUID() string {
	scope, _ := s.EffectiveScope()
	return scope.Ref.UID
}

// SelectionMode returns the effective selection mode. A session without a
// selection inherits All.
func (s *AgentSession) SelectionMode() SessionSelectionMode {
	if s == nil || s.Spec.Selection == nil || s.Spec.Selection.Mode == "" {
		return SessionSelectionModeAll
	}
	return s.Spec.Selection.Mode
}

// WantsSandbox reports whether the session asks for a sandbox. The explicit
// sandbox.enabled value wins; sessions written before it existed fall back to
// their mode.
func (s *AgentSession) WantsSandbox() bool {
	if s == nil {
		return false
	}
	if s.Spec.Sandbox.Enabled != nil {
		return *s.Spec.Sandbox.Enabled
	}
	return s.Spec.Mode == SessionModeSandbox
}
