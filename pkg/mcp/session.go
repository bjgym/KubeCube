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

package mcp

import (
	"fmt"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// Mode is what a session is allowed to be. It is the API's own type rather than
// a copy of its values: the platform records a session's mode on the
// AgentSession, this surface carries it in a token, and two spellings of the
// same two values would eventually disagree — a session whose token says a mode
// the surface does not know is refused for no reason a reader could find.
type Mode = appv1.SessionMode

const (
	// ModeReadOnly reads and proposes.
	ModeReadOnly = appv1.SessionModeReadOnly

	// ModeSandbox reads, proposes and writes inside its own sandbox.
	ModeSandbox = appv1.SessionModeSandbox
)

// Session is the scope a token carries: which group it is bound to, which
// sandbox it may write in, and which tools it was granted.
//
// It is built from the token and the AgentSession the platform recorded, and
// nothing here may widen it. A field the platform did not set is empty, and an
// empty field refuses rather than allows.
type Session struct {
	// UID is the session object's UID. An empty one means no session was
	// established, which is a refusal rather than an anonymous session.
	UID string

	// Owner is the platform user the session was issued for, taken from the
	// token's subject and compared with the session object before use.
	Owner string

	// SessionNamespace and SessionName locate the session object the platform
	// recorded. The token carries them so a request can find the record without
	// the caller naming it.
	SessionNamespace string
	SessionName      string

	// TokenJTI is the id of the token this session was established from. The
	// platform compares it with the id recorded on the session, which is what
	// makes a token revocable before it expires.
	TokenJTI string

	// GroupUID is the group the session is scoped to. It is a UID rather than a
	// name so that recreating a name cannot inherit a scope.
	GroupUID string

	// SandboxNamespaceUID binds the session to one namespace object, so
	// deleting the namespace and recreating the same name invalidates it. An
	// empty value after resolution means the sandbox this token named is gone
	// or replaced; it does not end the session's non-sandbox capabilities.
	SandboxNamespaceUID string

	// SandboxExpiresAt is when the sandbox this token names stops accepting
	// sandbox writes. It is independent of the session's own ExpiresAt.
	SandboxExpiresAt time.Time

	// Mode is what the session may do.
	Mode Mode

	// Tools is the allowlist. A tool absent from it is refused.
	Tools []string

	// ExpiresAt is when the session stops being usable. A zero time means the
	// platform did not set one, which is treated as expired.
	ExpiresAt time.Time

	// Revoked ends a session before its expiry.
	Revoked bool

	// Scoped marks a token issued for the three-level session model. An old
	// token leaves it false and keeps its old meaning; a scoped token with no
	// capabilities reaches no capability-gated tool.
	Scoped bool

	// Scope is the three-level scope the token was issued for.
	Scope scope.Session

	// Capabilities are the capability families this session may use.
	Capabilities []scope.Capability

	// EnvironmentCapabilities narrows what this session may do inside the
	// environments it selected. Empty means the group policy is the ceiling.
	EnvironmentCapabilities []appv1.EnvironmentCapability

	// Permissions is the operation policy resolved for this request.
	Permissions *appv1.SessionPermissions

	// AgentEnvGateway is independently granted to tenant and project sessions.
	AgentEnvGateway *appv1.AgentEnvGateway
	business        []Tool
}

const describeSessionTool = "describe_session"

func (s Session) namespaceScope() bool {
	return s.Scoped && (s.Scope.Kind == scope.KindTenant || s.Scope.Kind == scope.KindProject)
}

// describe_session is a filtered view of list_permissions. It has no
// independent grant, route or token claim.
func (s Session) platformTool(name string) (Tool, bool) {
	for _, t := range s.business {
		if t.Name == name {
			return t, true
		}
	}
	if s.namespaceScope() && s.AgentEnvGateway != nil {
		if tool, ok := gatewayCatalogues[s.AgentEnvGateway.Scope][name]; ok {
			return tool, true
		}
	}
	if name == describeSessionTool && s.namespaceScope() {
		name = string(appv1.ToolListPermissions)
	}
	return Lookup(name)
}

// Refusal is why a session may not call a tool. It is a value rather than a
// bare error so a caller can tell a refusal from a failure of the tool itself.
type Refusal struct {
	Tool   string
	Reason string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("tool %s is refused: %s", r.Tool, r.Reason)
}

// Authorize decides whether this session may call a tool.
//
// It only narrows: every rule below can refuse a call the platform would
// otherwise allow, and none can allow one the platform refuses. The platform
// checks the same facts again on the request it receives, because this surface
// is replaceable and the boundary is not.
func (s Session) Authorize(tool Tool) error {
	if s.UID != "" {
		if err := s.authorizeToolPermission(tool); err != nil {
			return err
		}
	}
	switch {
	case s.UID == "":
		return &Refusal{Tool: tool.Name, Reason: "no session was established"}
	case s.Revoked:
		return &Refusal{Tool: tool.Name, Reason: "the session was revoked"}
	case s.ExpiresAt.IsZero():
		return &Refusal{Tool: tool.Name, Reason: "the session has no expiry, and a session without one is not trusted"}
	case time.Now().After(s.ExpiresAt):
		return &Refusal{Tool: tool.Name, Reason: "the session expired"}
	}
	return s.authorizeGrant(tool)
}

// PreviewTools applies the same tool checks as discovery before a token exists.
func PreviewTools(record *appv1.AgentSession, group *appv1.ResourceGroup, configured []string) []string {
	facts, err := scope.FactsOf(record)
	if err != nil {
		return []string{}
	}
	if !facts.Scoped || record.Spec.AgentEnvGateway != nil {
		return configured
	}
	s := Session{Scoped: true, Scope: facts.Scope, Capabilities: facts.Capabilities, Permissions: record.Spec.Permissions, EnvironmentCapabilities: record.Spec.EnvironmentCapabilities, Tools: configured, business: EffectiveBusinessTools(&record.Spec), Mode: effectiveMode(record, facts), SandboxNamespaceUID: record.Status.SandboxNamespaceUID, SandboxExpiresAt: sandboxExpiryOf(record)}
	// Preview checks the intended grant before a namespace can exist.
	if record.WantsSandbox() && record.UID == "" && s.SandboxNamespaceUID == "" {
		s.SandboxNamespaceUID = "preview"
		s.Mode = ModeSandbox
	}
	out := make([]string, 0, len(configured))
	tools := s.business
	if group != nil {
		tools = EnvironmentToolsForSession(record, group)
	}
	for _, t := range tools {
		if record.WantsSandbox() {
			continue
		}
		out = append(out, t.Name)
	}
	for _, t := range Catalogue() {
		if scope.IsEnvironmentTool(t.Name) {
			continue
		}
		if record.WantsSandbox() && !SandboxToolAllowed(appv1.ToolName(t.Name), SandboxExternalRead(&record.Spec)) {
			continue
		}
		if s.authorizeToolPermission(t) == nil && s.authorizeGrant(t) == nil {
			out = append(out, t.Name)
		}
	}
	return out
}

// SandboxExternalRead never interprets a missing or inherited selection as a grant.
func SandboxExternalRead(spec *appv1.AgentSessionSpec) bool {
	return spec.Selection != nil && spec.Selection.Mode == appv1.SessionSelectionModeExplicit && len(spec.Selection.Resources) > 0
}

// ConfigureSandbox derives the complete grant for API create, preview and edit.
func ConfigureSandbox(spec *appv1.AgentSessionSpec) error {
	if spec.Sandbox.Enabled == nil || !*spec.Sandbox.Enabled {
		return nil
	}
	if spec.TTL != nil && spec.TTL.Duration <= 0 {
		return fmt.Errorf("a sandbox needs a finite session lifetime")
	}
	if spec.AgentEnvGateway != nil {
		return fmt.Errorf("a sandbox cannot access an environment gateway")
	}
	if !SandboxExternalRead(spec) {
		spec.Selection = nil
	}
	spec.Sandbox.TTL = nil
	spec.Approval = nil
	spec.Permissions = nil
	spec.EnvironmentCapabilities = nil
	spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes, appv1.SessionCapabilitySandbox}
	spec.Tools = nil
	for _, tool := range appv1.ToolNames() {
		if SandboxToolAllowed(tool, SandboxExternalRead(spec)) {
			spec.Tools = append(spec.Tools, tool)
		}
	}
	return nil
}

// SandboxToolAllowed applies equally to discovery and the authenticated API.
func SandboxToolAllowed(name appv1.ToolName, selected bool) bool {
	switch name {
	case appv1.ToolDescribeGroup, appv1.ToolGetRequest, appv1.ToolAwaitRequest, appv1.ToolListRequests, appv1.ToolCancelRequest,
		appv1.ToolValidateChange, appv1.ToolSandboxApply, appv1.ToolSandboxRollback, appv1.ToolRunSmokeTest, appv1.ToolDestroySandbox, appv1.ToolProposeChange:
		return true
	case appv1.ToolListGroupResources, appv1.ToolGetResource, appv1.ToolListResources, appv1.ToolGetEvents, appv1.ToolGetLogs, appv1.ToolRenderMember:
		return selected
	}
	return false
}

func (s Session) authorizeGrant(tool Tool) error {
	name := appv1.ToolName(tool.Name)
	needsSandbox := name == appv1.ToolProposeChange || tool.Tier == TierSandboxWrite || name == appv1.ToolValidateChange ||
		(name == appv1.ToolRequestDeleteWorkload && !s.Scoped)
	switch {
	case (s.HasVerificationTool() || appv1.IsVerificationTool(appv1.ToolName(tool.Name))) && (!s.VerificationSession() || !appv1.IsVerificationTool(appv1.ToolName(tool.Name))):
		return &Refusal{Tool: tool.Name, Reason: "source verification requires a dedicated QA session"}
	case s.HasDeliveryTool() && (!s.DeliveryObserver() || !appv1.IsDeliveryTool(appv1.ToolName(tool.Name))):
		return &Refusal{Tool: tool.Name, Reason: "delivery observation requires an independent readonly session"}
	case tool.Class == classAgentEnvGateway:
		if s.namespaceScope() && s.Scope.Valid() && s.AgentEnvGateway == nil {
			for _, t := range s.business {
				if t.Name == tool.Name && s.grants(t.Name) {
					return nil
				}
			}
		}
		if !s.namespaceScope() || !s.Scope.Valid() ||
			!scope.HasCapability(s.Capabilities, scope.CapabilityEnvironment) ||
			!AgentEnvGatewayAllows(s.AgentEnvGateway, tool.Name) {
			return &Refusal{Tool: tool.Name, Reason: "the session is not granted this AgentEnv gateway tool"}
		}
		return nil
	case !s.grants(tool.Name):
		return &Refusal{Tool: tool.Name, Reason: "the session is not granted this tool"}
	case s.Scoped && !s.Scope.Valid():
		return &Refusal{Tool: tool.Name, Reason: "the session's scope is not a valid identity"}
	// Older troubleshooting presets include group tools at every scope.
	// Keep accepting the preset, but only offer and run tools with a target.
	case s.Scoped && s.Scope.Kind != scope.KindResourceGroup &&
		(tool.Name == string(appv1.ToolDescribeGroup) || tool.Name == string(appv1.ToolListGroupResources)):
		return &Refusal{Tool: tool.Name, Reason: fmt.Sprintf("this session has %s scope. Group queries require a ResourceGroup session", s.Scope.Kind)}
	case s.Scoped && !s.capabilityAllows(tool):
		return &Refusal{Tool: tool.Name, Reason: s.capabilityReason(tool)}
	case s.Scoped && !s.environmentAllows(tool):
		return &Refusal{Tool: tool.Name, Reason: s.environmentCapabilityReason(tool)}
	case !s.modeAllows(tool.Tier):
		return &Refusal{
			Tool:   tool.Name,
			Reason: fmt.Sprintf("a %s session may not call a tool in the %s tier", s.Mode, tool.Tier),
		}
	case name == appv1.ToolRequestCreateDeployment && !s.Scoped:
		return &Refusal{Tool: tool.Name, Reason: "a Deployment creation request requires a scoped session"}
	case needsSandbox && (s.namespaceScope() || s.Mode != ModeSandbox):
		return &Refusal{Tool: tool.Name, Reason: "this tool requires a resource-group session with a live sandbox"}
	case needsSandbox && s.SandboxNamespaceUID == "":
		return &Refusal{Tool: tool.Name, Reason: "the session has no current sandbox authorization"}
	case needsSandbox && !s.SandboxExpiresAt.IsZero() && !time.Now().Before(s.SandboxExpiresAt):
		return &Refusal{Tool: tool.Name, Reason: "the sandbox expired"}
	}

	return nil
}

// capabilityAllows applies the session's capability list and the scope
// level's capability ceiling. A session-control tool names no capability, so
// it is bounded only by the scope ceiling.
func (s Session) capabilityAllows(tool Tool) bool {
	capability, known := scope.ToolCapability(appv1.ToolName(tool.Name))
	if !known {
		return false
	}
	if !scope.ScopeAllowsTool(s.Scope.Kind, appv1.ToolName(tool.Name)) {
		return false
	}
	if capability != "" && !scope.HasCapability(s.Capabilities, capability) {
		return false
	}
	return true
}

// environmentAllows applies the environment capability narrowing the session
// recorded. The group's live environment policy is checked by the platform's
// execution handler; this is the session's own half of the ceiling.
func (s Session) environmentAllows(tool Tool) bool {
	capability, ok := EnvironmentCapabilityForTool(tool.Name)
	if !ok {
		return true
	}
	if len(s.EnvironmentCapabilities) == 0 {
		return true
	}
	for _, allowed := range s.EnvironmentCapabilities {
		if allowed == capability {
			return true
		}
	}
	return false
}

func (s Session) environmentCapabilityReason(tool Tool) string {
	capability, _ := EnvironmentCapabilityForTool(tool.Name)
	return fmt.Sprintf("the session is not granted the environment capability %s", capability)
}

// capabilityReason says which of the capability rules refused a tool, so a
// model can tell asking for a capability from asking for a wider scope.
func (s Session) capabilityReason(tool Tool) string {
	capability, known := scope.ToolCapability(appv1.ToolName(tool.Name))
	if !known {
		return fmt.Sprintf("%s names no capability", tool.Name)
	}
	if !scope.ScopeAllowsTool(s.Scope.Kind, appv1.ToolName(tool.Name)) {
		return fmt.Sprintf("a %s scope does not allow %s", s.Scope.Kind, tool.Name)
	}
	return fmt.Sprintf("the session is not granted the %s capability", capability)
}

func (s Session) grants(name string) bool {
	for _, granted := range s.Tools {
		if granted == name {
			return true
		}
		// Retain the legacy group family grant alongside exact tool grants.
		if s.Scoped && granted == string(appv1.ToolAgentEnvironment) && scope.IsEnvironmentTool(name) {
			return true
		}
	}
	return false
}

// modeAllows keeps the tiers a mode may reach. An unknown mode allows nothing,
// so a mode this server does not know cannot become a way in.
//
// A readonly session may reach the submit tier: asking for scope and handing a
// change to a person produce no write, and refusing them would force a write
// session to be opened for the whole approval wait. It may not reach the
// sandbox-write tier, which is what readonly means here, and it may not reach
// the environment-write tier: a side effect inside a selected environment is a
// write even though it is not a write to a group member.
//
// A sandbox is not what grants environment access. A session may hold an
// environment capability without any sandbox — that is the environment
// development shortcut's shape, and the group's environment policy plus the
// session's environment capabilities are its ceiling — so the environment-write
// tier is reachable in both modes and the tier itself is not the sandbox gate.
func (s Session) modeAllows(tier Tier) bool {
	// A scoped session's authority is its scope, capabilities and tool
	// allowlist. The legacy mode is kept in the token for old readers, but it
	// must not become a second, accidental ceiling on a direct operation or a
	// sandbox a new session was explicitly granted.
	if s.Scoped {
		return true
	}
	switch s.Mode {
	case ModeReadOnly:
		return tier == TierRead || tier == TierPropose || tier == TierSubmit
	case ModeSandbox:
		return tier == TierRead || tier == TierPropose || tier == TierSandboxWrite ||
			tier == TierOperation || tier == TierSubmit || tier == TierEnvironmentWrite
	default:
		return false
	}
}
