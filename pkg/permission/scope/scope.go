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

// Package scope is the shared vocabulary of a resource MCP session's three
// scopes, its selection and its capabilities.
//
// It lives in its own package because the token, the permission decision and
// the MCP discovery filter all have to describe the same facts. A second copy
// of the spellings would let a token claim a scope the permission loader does
// not understand, or a capability the catalogue does not map to a tool.
package scope

import (
	"fmt"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// Kind is the level a session is scoped to. The design keeps exactly three:
// a tenant, a project, or one resource group.
type Kind string

const (
	KindTenant        Kind = "Tenant"
	KindProject       Kind = "Project"
	KindResourceGroup Kind = "ResourceGroup"
)

// Valid reports whether a value names one of the three scopes.
func (k Kind) Valid() bool {
	switch k {
	case KindTenant, KindProject, KindResourceGroup:
		return true
	default:
		return false
	}
}

// Ref is the immutable identity of the scope object. A name can be reused, so
// the UID is the identity a token and a session are bound to; the other fields
// are carried so a person can read the record and so a token cannot silently
// follow a name to another cluster or namespace.
type Ref struct {
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
}

// Session is the scope a session is bound to.
type Session struct {
	Kind Kind `json:"kind"`
	Ref  Ref  `json:"ref"`
}

// Valid reports whether the scope names a live identity. A resource group is
// located in one cluster and one namespace; a tenant or a project is a
// cluster-scoped object, so its cluster and namespace are optional.
func (s Session) Valid() bool {
	if !s.Kind.Valid() {
		return false
	}
	if s.Ref.Name == "" || s.Ref.UID == "" {
		return false
	}
	if s.Kind == KindResourceGroup && (s.Ref.Cluster == "" || s.Ref.Namespace == "") {
		return false
	}
	return true
}

// Equal compares two scopes by identity. The UID is the authority; the other
// fields must agree because a token that names another namespace or cluster is
// not the same scope even when the UID was copied.
func (s Session) Equal(other Session) bool {
	return s.Kind == other.Kind && s.Ref == other.Ref
}

// Legacy is the scope an old AgentSession has: its GroupRef is a resource
// group. Old sessions keep this meaning; they are never upgraded to a wider
// scope by migration.
func Legacy(groupRef appv1.GroupRef) Session {
	return Session{
		Kind: KindResourceGroup,
		Ref: Ref{
			Name:      groupRef.Name,
			UID:       groupRef.UID,
			Cluster:   groupRef.Cluster,
			Namespace: groupRef.Namespace,
		},
	}
}

// SelectionMode is how a session narrows the resources its scope would
// otherwise reach.
type SelectionMode string

const (
	// SelectionAll is the absence of an extra restriction: the session reaches
	// what its scope and authorizations reach. It is the zero value so an old
	// session, which has no selection field, keeps its old meaning.
	SelectionAll SelectionMode = "All"

	// SelectionInherit is the older spelling of SelectionAll.
	SelectionInherit = SelectionAll

	// SelectionExplicit reaches only the resources named by UID.
	SelectionExplicit SelectionMode = "Explicit"

	// SelectionDynamic reaches resources matching the conditions at read time.
	SelectionDynamic SelectionMode = "Dynamic"
)

// DynamicSelection is the condition form some callers build directly. The API
// carries the same conditions at the top level of SessionSelection; both are
// read so a conversion in the API layer does not have to pick one shape.
type DynamicSelection struct {
	Kinds       []string          `json:"kinds,omitempty"`
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

// Selection is the session's own resource range. It is applied before the
// baseline, manual grants and approved requests, so a group's default read
// cannot widen a session that named one object.
type Selection struct {
	Mode        SelectionMode        `json:"mode,omitempty"`
	Resources   []appv1.TargetObject `json:"resources,omitempty"`
	Kinds       []string             `json:"kinds,omitempty"`
	MatchLabels map[string]string    `json:"matchLabels,omitempty"`
	Dynamic     *DynamicSelection    `json:"dynamic,omitempty"`
}

// Normalized returns the selection with an omitted mode read as All. An
// unknown mode is left as it is so validation can refuse it rather than
// guessing what it meant.
func (s Selection) Normalized() Selection {
	if s.Mode == "" {
		s.Mode = SelectionAll
	}
	return s
}

// Validate reports whether the selection is one the platform understands.
func (s Selection) Validate() error {
	switch s.Normalized().Mode {
	case SelectionAll:
		return nil
	case SelectionExplicit:
		if len(s.Resources) == 0 {
			return fmt.Errorf("an explicit selection names no resources, and an empty explicit list is not All")
		}
		return nil
	case SelectionDynamic:
		return nil
	default:
		return fmt.Errorf("the selection mode %q is not one of All, Explicit or Dynamic", s.Mode)
	}
}

// Capability is a family of tools a session may use. The scope level caps
// which capabilities can be granted; the session's own list narrows them
// further.
type Capability string

const (
	CapabilityKubernetes  Capability = "kubernetes"
	CapabilityEnvironment Capability = "environment"
	CapabilityHelm        Capability = "helm"
	CapabilitySandbox     Capability = "sandbox"
	CapabilityDatabase    Capability = "database"
	CapabilityNetwork     Capability = "network"
	CapabilityPipeline    Capability = "pipeline"
)

// KnownCapability reports whether a value names a capability this platform
// understands. An unknown capability is refused rather than ignored.
func KnownCapability(capability Capability) bool {
	switch capability {
	case CapabilityKubernetes, CapabilityEnvironment, CapabilityHelm,
		CapabilitySandbox, CapabilityDatabase, CapabilityNetwork, CapabilityPipeline:
		return true
	default:
		return false
	}
}

// HasCapability reports whether a list contains one capability.
func HasCapability(capabilities []Capability, want Capability) bool {
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}

// Facts is the session model the permission loader, the token issuer and the
// token resolver share. Scoped is false for an old session whose only scope is
// its GroupRef; those sessions keep the old behavior rather than being
// reinterpreted as a new, narrower or wider model.
type Facts struct {
	Scope        Session
	Selection    Selection
	Capabilities []Capability
	Scoped       bool
}

// LegacyFacts reads the facts of an old AgentSession. Its GroupRef is a
// resource group, its selection is inherited and its capabilities are not
// modelled, so it keeps the old authorization semantics.
func LegacyFacts(groupRef appv1.GroupRef) Facts {
	return Facts{
		Scope:  Legacy(groupRef),
		Scoped: false,
	}
}

// Valid reports whether the facts are internally consistent. A scoped session
// must name a valid scope and a valid selection; a legacy session has no new
// fields to validate.
func (f Facts) Valid() error {
	if !f.Scoped {
		return nil
	}
	if !f.Scope.Valid() {
		return fmt.Errorf("the session scope is not a valid %s reference", f.Scope.Kind)
	}
	if err := f.Selection.Validate(); err != nil {
		return err
	}
	for _, capability := range f.Capabilities {
		if !KnownCapability(capability) {
			return fmt.Errorf("the session names the unknown capability %q", capability)
		}
	}
	return nil
}

// FactsOf reads the three-level facts from an AgentSession. A session that
// names a Scope is scoped; one that carries only GroupRef keeps the legacy
// meaning. A session that added a selection or capabilities before it named a
// scope is still bounded by its legacy group, because reading those fields as
// legacy would silently widen it.
func FactsOf(session *appv1.AgentSession) (Facts, error) {
	if session == nil {
		return Facts{}, fmt.Errorf("no session was given")
	}

	groupRef := session.Spec.GroupRef
	explicit := session.Spec.Scope != nil || session.Spec.Selection != nil || len(session.Spec.Capabilities) > 0
	if !explicit {
		return LegacyFacts(groupRef), nil
	}

	apiScope := session.Spec.Scope
	if apiScope == nil {
		// A session that added a selection or capabilities before it named a
		// scope is still bounded by its legacy group. Treating the group as its
		// scope is narrower than ignoring the new fields.
		apiScope = &appv1.SessionScope{
			Kind: appv1.SessionScopeKindResourceGroup,
			Ref: appv1.ScopeRef{
				Name: groupRef.Name, UID: groupRef.UID,
				Cluster: groupRef.Cluster, Namespace: groupRef.Namespace,
			},
		}
	}
	facts := Facts{
		Scope: Session{
			Kind: Kind(apiScope.Kind),
			Ref: Ref{
				Name:      apiScope.Ref.Name,
				UID:       apiScope.Ref.UID,
				Cluster:   apiScope.Ref.Cluster,
				Namespace: apiScope.Ref.Namespace,
			},
		},
		Scoped: true,
	}

	if groupRef.UID != "" {
		if facts.Scope.Kind != KindResourceGroup {
			return Facts{}, fmt.Errorf("a %s session must not carry a legacy groupRef", facts.Scope.Kind)
		}
		if groupRef.UID != facts.Scope.Ref.UID {
			return Facts{}, fmt.Errorf("the session's scope group %s disagrees with its legacy groupRef %s", facts.Scope.Ref.UID, groupRef.UID)
		}
	}

	if session.Spec.Selection != nil {
		selection := session.Spec.Selection
		labels := func() map[string]string {
			if selection.MatchLabels == nil {
				return nil
			}
			out := make(map[string]string, len(selection.MatchLabels))
			for key, value := range selection.MatchLabels {
				out[key] = value
			}
			return out
		}()
		kinds := append([]string(nil), selection.Kinds...)
		facts.Selection = Selection{
			Mode:        SelectionMode(selection.Mode),
			Resources:   append([]appv1.TargetObject(nil), selection.Resources...),
			Kinds:       kinds,
			MatchLabels: labels,
		}
		if facts.Selection.Mode == SelectionDynamic {
			facts.Selection.Dynamic = &DynamicSelection{
				Kinds:       append([]string(nil), kinds...),
				MatchLabels: copySelectionMap(labels),
			}
		}
	}
	for _, capability := range session.Spec.Capabilities {
		facts.Capabilities = append(facts.Capabilities, Capability(capability))
	}

	return facts, nil
}

// copySelectionMap copies a label map for the compatibility condition shape.
func copySelectionMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

// environmentTools are the tools the optional agentenv component serves
// through the resource MCP entry. The names are kept here beside the
// capability rule so a token, discovery and the permission package agree on
// which family a tool belongs to.
var environmentTools = map[string]bool{
	"env_describe": true, "env_endpoints": true, "env_reset": true,
	"env_delete": true, "env_expose": true, "shell_exec": true,
	"process_start": true, "process_list": true, "process_stop": true,
	"service_logs": true, "file_list": true, "file_read": true,
	"file_write": true, "browser_navigate": true, "browser_click": true,
	"browser_type": true, "browser_snapshot": true, "browser_screenshot": true,
	"browser_console": true, "browser_network": true, "browser_eval": true,
	"browser_targets": true, "browser_switch": true, "browser_downloads": true,
	"browser_cancel_download": true, "browser_upload": true,
	"middleware_status": true, "middleware_query": true,
	"middleware_reset_seed": true, "middleware_mount": true,
	"verification_start": true, "verification_status": true, "verification_cancel": true,
}

// IsEnvironmentTool reports whether a tool name belongs to the environment
// family. The family is gated by the environment capability and by the
// resource-group scope ceiling.
func IsEnvironmentTool(name string) bool {
	return environmentTools[name]
}

// EnvironmentCapabilityForTool maps one environment tool to the environment
// capability it exercises. The table is shared by the MCP gate, the platform
// execution handler and the permission decision so none of them can drift.
func EnvironmentCapabilityForTool(tool string) (appv1.EnvironmentCapability, bool) {
	switch tool {
	case "verification_start", "verification_status", "verification_cancel":
		return appv1.EnvironmentCapabilityVerifyReadonlySource, true
	case "env_describe":
		return appv1.EnvironmentCapabilityStatus, true
	case "env_endpoints":
		return appv1.EnvironmentCapabilityAccess, true
	case "env_reset", "middleware_reset_seed":
		return appv1.EnvironmentCapabilityReset, true
	case "env_delete":
		return appv1.EnvironmentCapabilityDelete, true
	case "env_expose":
		return appv1.EnvironmentCapabilityExposePort, true
	case "shell_exec":
		return appv1.EnvironmentCapabilityShell, true
	case "process_start", "process_list", "process_stop", "service_logs":
		return appv1.EnvironmentCapabilityProcess, true
	case "file_list", "file_read":
		return appv1.EnvironmentCapabilityFileRead, true
	case "file_write":
		return appv1.EnvironmentCapabilityFileWrite, true
	case "browser_navigate", "browser_click", "browser_type", "browser_snapshot",
		"browser_screenshot", "browser_console", "browser_network", "browser_eval",
		"browser_targets", "browser_switch", "browser_downloads", "browser_cancel_download", "browser_upload":
		return appv1.EnvironmentCapabilityBrowser, true
	case "middleware_status":
		return appv1.EnvironmentCapabilityMiddlewareStatus, true
	case "middleware_query":
		return appv1.EnvironmentCapabilityMiddlewareQuery, true
	case "middleware_mount":
		return appv1.EnvironmentCapabilityMiddlewareMount, true
	default:
		return "", false
	}
}

// ApprovalOperationForEnvironmentCapability maps one environment capability to
// the operation name group operation limits speak in.
func ApprovalOperationForEnvironmentCapability(capability appv1.EnvironmentCapability) (appv1.ApprovalOperation, bool) {
	switch capability {
	case appv1.EnvironmentCapabilityFileRead:
		return appv1.ApprovalOperationFileRead, true
	case appv1.EnvironmentCapabilityFileWrite:
		return appv1.ApprovalOperationFileWrite, true
	case appv1.EnvironmentCapabilityShell:
		return appv1.ApprovalOperationShell, true
	case appv1.EnvironmentCapabilityBrowser:
		return appv1.ApprovalOperationBrowser, true
	case appv1.EnvironmentCapabilityReset:
		return appv1.ApprovalOperationReset, true
	case appv1.EnvironmentCapabilityMiddlewareMount:
		return appv1.ApprovalOperationMountMiddleware, true
	case appv1.EnvironmentCapabilityDelete:
		return appv1.ApprovalOperationDelete, true
	default:
		return "", false
	}
}

// ToolCapability maps one catalogue tool to the capability that must be
// granted for it. Session-control tools return an empty capability and true:
// the session itself is their authority. An unknown tool returns false.
func ToolCapability(tool appv1.ToolName) (Capability, bool) {
	if appv1.IsDeliveryTool(tool) {
		return CapabilityPipeline, true
	}
	if IsEnvironmentTool(string(tool)) {
		return CapabilityEnvironment, true
	}
	switch tool {
	case appv1.ToolListGroupResources, appv1.ToolListPermissions, appv1.ToolDescribeGroup,
		appv1.ToolRequestPermission, appv1.ToolGetRequest, appv1.ToolListRequests,
		appv1.ToolAwaitRequest, appv1.ToolCancelRequest:
		return "", true
	case appv1.ToolGetResource, appv1.ToolListResources, appv1.ToolGetEvents,
		appv1.ToolGetLogs, appv1.ToolRenderMember, appv1.ToolValidateChange,
		appv1.ToolResourceApply, appv1.ToolResourceDelete, appv1.ToolPodExec,
		appv1.ToolProposeChange,
		appv1.ToolRequestScaleWorkload, appv1.ToolRequestSetContainerImage,
		appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload, appv1.ToolRequestCreateDeployment:
		return CapabilityKubernetes, true
	case appv1.ToolSandboxApply, appv1.ToolSandboxRollback, appv1.ToolRunSmokeTest,
		appv1.ToolDestroySandbox:
		return CapabilitySandbox, true
	case appv1.ToolListChartVersions,
		appv1.ToolName(agenthelm.ToolListReleases), appv1.ToolName(agenthelm.ToolGetRelease),
		appv1.ToolName(agenthelm.ToolReleaseHistory), appv1.ToolName(agenthelm.ToolReleaseValues),
		appv1.ToolName(agenthelm.ToolRenderRelease), appv1.ToolName(agenthelm.ToolReleaseDiff),
		appv1.ToolName(agenthelm.ToolInstall), appv1.ToolName(agenthelm.ToolUpgrade),
		appv1.ToolName(agenthelm.ToolRollback), appv1.ToolName(agenthelm.ToolUninstall):
		return CapabilityHelm, true
	case appv1.ToolAgentEnvironment:
		return CapabilityEnvironment, true
	default:
		return "", false
	}
}

// OperationCapability maps one resource operation to the capability that must
// be granted for it. An unknown operation returns false.
func OperationCapability(operation appv1.PermissionOperation) (Capability, bool) {
	switch operation {
	case appv1.OperationGet, appv1.OperationList, appv1.OperationEvents,
		appv1.OperationLogs, appv1.OperationRender, appv1.OperationValidate,
		appv1.OperationApply, appv1.OperationDelete, appv1.OperationExec:
		return CapabilityKubernetes, true
	case appv1.OperationChartVersions:
		return CapabilityHelm, true
	default:
		return "", false
	}
}

// IsMutatingOperation reports whether an operation changes a member or runs
// code in it. Tenant and project sessions do not reach these directly; only a
// resource-group session may be granted them.
func IsMutatingOperation(operation appv1.PermissionOperation) bool {
	return operation == appv1.OperationApply || operation == appv1.OperationDelete || operation == appv1.OperationExec
}

// ScopeAllowsTool reports whether a scope level may ever use a tool. This is
// the capability ceiling from the design: tenant and project sessions read,
// analyse and submit, while direct writes, exec and sandbox writes belong to a
// resource-group session. It does not grant anything; a grant and the
// session's own capability list still have to allow the call.
func ScopeAllowsTool(kind Kind, tool appv1.ToolName) bool {
	if appv1.IsDeliveryTool(tool) {
		return kind == KindProject
	}
	if !kind.Valid() {
		return false
	}
	if tool == appv1.ToolRequestCreateDeployment {
		return kind == KindTenant
	}
	if kind == KindResourceGroup {
		return true
	}
	// Environment tools are an environment capability a resource-group
	// session uses; a tenant or project session reads environment information
	// through its own range, not by running environment operations.
	if IsEnvironmentTool(string(tool)) {
		return false
	}
	switch tool {
	case appv1.ToolResourceApply, appv1.ToolResourceDelete, appv1.ToolPodExec,
		appv1.ToolSandboxApply, appv1.ToolSandboxRollback, appv1.ToolRunSmokeTest,
		appv1.ToolDestroySandbox:
		return false
	default:
		return true
	}
}

// ScopeAllowsOperation reports whether a scope level may ever perform an
// operation. Tenant and project sessions may read and ask; a direct write,
// delete or exec needs a resource-group session.
func ScopeAllowsOperation(kind Kind, operation appv1.PermissionOperation) bool {
	if !kind.Valid() {
		return false
	}
	if kind == KindResourceGroup {
		return true
	}
	return !IsMutatingOperation(operation)
}

// Outcome is the unified answer one authorization question has. It lives in
// this shared vocabulary rather than in one decider, because the permission
// decision, the MCP surface's discovery and the environment execution decision
// all have to name the same state: a preview and a call that answered the same
// question differently would be two answers nobody can reconcile, and these
// names are what a refusal, an audit record and the console quote back.
type Outcome string

const (
	// OutcomeDenied is an explicit refusal.
	OutcomeDenied Outcome = "Denied"

	// OutcomeAllowed may execute now.
	OutcomeAllowed Outcome = "Allowed"

	// OutcomePermissionRequired may ask for a temporary read authorization.
	OutcomePermissionRequired Outcome = "PermissionRequired"

	// OutcomeApprovalRequired needs a human approval before anything runs.
	OutcomeApprovalRequired Outcome = "ApprovalRequired"

	// OutcomeChangeRequired needs a change request before anything runs.
	OutcomeChangeRequired Outcome = "ChangeRequired"
)

// Executable reports whether the outcome lets the call run now. Only Allowed
// does: the three middle states name a flow that has to finish first, and a
// caller that ran the side effect anyway would be performing it unapproved.
func (o Outcome) Executable() bool {
	return o == OutcomeAllowed
}

// Rank orders outcomes by how strictly they refuse. A caller that meets an
// unknown value reads it as rank zero, which is why the decision code refuses
// an unknown outcome instead of trusting one.
func (o Outcome) Rank() int {
	switch o {
	case OutcomeDenied:
		return 4
	case OutcomeChangeRequired:
		return 3
	case OutcomeApprovalRequired:
		return 2
	case OutcomePermissionRequired:
		return 1
	default:
		return 0
	}
}

// OutcomeForOperationLimits is the approval level a group's operation ceilings
// force for one operation. Deny refuses; ChangeRequest and Manual are ceilings
// over an ordinary allow that never soften each other; Auto leaves the caller's
// own rule alone. Every caller that applies operation limits reads this one
// function, so the permission decision and the environment surface cannot force
// different flows for the same limits.
func OutcomeForOperationLimits(operation appv1.ApprovalOperation, limitSets ...[]appv1.OperationLimit) (Outcome, string) {
	outcome := OutcomeAllowed
	reason := ""
	for _, limits := range limitSets {
		for _, limit := range limits {
			if limit.Operation != operation {
				continue
			}
			switch limit.Action {
			case appv1.ApprovalActionDeny:
				return OutcomeDenied, fmt.Sprintf("the resource group forbids the operation %s", operation)
			case appv1.ApprovalActionChangeRequest:
				if outcome != OutcomeDenied {
					outcome = OutcomeChangeRequired
					reason = fmt.Sprintf("the resource group requires a change request for %s", operation)
				}
			case appv1.ApprovalActionManual:
				if outcome != OutcomeDenied && outcome != OutcomeChangeRequired {
					outcome = OutcomeApprovalRequired
					reason = fmt.Sprintf("the resource group requires a person to approve %s", operation)
				}
			}
		}
	}
	return outcome, reason
}
