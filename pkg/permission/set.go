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

package permission

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// Membership answers whether one object is a member of a group.
//
// A baseline authorization is not a stored list of objects: it names the group,
// and the group's membership is read when the question is asked. Storing the
// members instead would make the authorization a snapshot that goes stale the
// moment a member loses its label.
type Membership interface {
	Contains(ctx context.Context, groupUID string, target Target) bool
}

// Grant is one authorization, assembled for a decision.
type Grant struct {
	// Name is the object the grant came from, so a refusal can name it.
	Name string

	// UID is the UID of the AgentPermission object the grant came from. It is
	// carried into a Decision so the audit record can name the exact
	// authorization, even if an object of the same name is later recreated.
	UID string

	// Effect is Allow or Deny.
	Effect appv1.PermissionEffect

	// Scope is which objects it reaches. A baseline carries no scope: it
	// delegates to Membership instead.
	Scope Scope

	// Tools are the group-reading tools it allows. A baseline carries all of
	// them; a manual authorization carries the subset a person chose.
	Tools []appv1.ToolName

	// Operations are the actions the authorization grants. A grant that names
	// operations is evaluated by action; one that names only legacy tools keeps
	// its tool spelling.
	Operations []appv1.PermissionOperation

	// Execution is where a mutating operation may run. Only direct is accepted
	// by the direct operation tools; the sandbox and change-request paths keep
	// their existing tools.
	Execution appv1.PermissionExecutionMode

	// Constraints carry per-operation limits for the allowed call.
	Constraints appv1.PermissionConstraints

	// ExpiresAt is when it stops applying. A zero value means no expiry.
	ExpiresAt time.Time

	// Baseline marks the authorization a session gets from its group. It is
	// evaluated against live membership rather than against Scope.
	Baseline bool

	// GroupUID is the group a baseline belongs to.
	GroupUID string

	// Cluster the authorization was written for. A grant for another cluster
	// does not match a target whose cluster is known.
	Cluster string
}

// grants reports whether this grant covers one tool.
func (g Grant) grants(tool appv1.ToolName) bool {
	if g.Baseline {
		return IsAuthorizable(tool)
	}
	for _, name := range g.Tools {
		if name == tool {
			return true
		}
	}
	return false
}

// grantsOperation reports whether the grant names an operation. A legacy grant
// with no operation list keeps its original tool spelling; the mapping makes
// that spelling readable as an operation without widening it.
func (g Grant) grantsOperation(operation appv1.PermissionOperation) bool {
	if g.Baseline {
		return IsReadOperation(operation)
	}
	if len(g.Operations) == 0 {
		for _, tool := range ToolsForOperation(operation) {
			for _, granted := range g.Tools {
				if granted == tool {
					return true
				}
			}
		}
		return false
	}
	for _, granted := range g.Operations {
		if granted == operation {
			return true
		}
	}
	return false
}

// expired reports whether the grant has run out at one instant.
func (g Grant) expired(now time.Time) bool {
	return !g.ExpiresAt.IsZero() && now.After(g.ExpiresAt)
}

// Set is the authorization state of one request.
type Set struct {
	// Grants are the authorizations in force.
	Grants []Grant

	// Members answers membership for baselines. A nil one refuses every
	// baseline: a baseline whose membership cannot be read is not a baseline
	// that allows everything.
	Members Membership

	// Kinds is the group's resource-type policy. It bounds every operation in
	// the session, including an explicit grant.
	Kinds KindPolicy

	// Scope is the session's three-level scope. Scoped is false for a legacy
	// session, whose GroupRef keeps its old meaning and is not reinterpreted.
	Scope  scope.Session
	Scoped bool

	// Selection is the session's own resource range. It applies before the
	// baseline, manual grants and approved requests.
	Selection scope.Selection

	// Capabilities are the tool families the session was granted. A scoped
	// session with an empty list reaches no capability-gated tool; a legacy
	// session is not narrowed by this field.
	Capabilities []scope.Capability

	// Permissions is the session's own operation switch and object rules. A nil
	// value keeps the legacy behavior. An individual addition still needs the
	// owner's delegable authority, which is checked through Live below.
	Permissions *appv1.SessionPermissions

	// Namespaces is the live boundary resolved for a tenant or project scope.
	// Empty means no namespace boundary (a resource group is bounded by its
	// membership instead).
	Namespaces []string

	// basicReads is derived per request. It is never a persisted group grant.
	basicReads []appv1.PermissionOperation

	// Protection reads the target's group protection, which a tenant or
	// project session can meet on a target outside its own group.
	Protection TargetProtectionFunc

	// Approvals is the approval rule of a grant that matched. A nil one leaves
	// an allowed grant immediately allowed, which is the legacy behavior.
	Approvals ApprovalResolver

	// Live checks the session owner's real permission at execution time.
	Live LiveAuthorizer

	// ReadPolicy is the session group's default read policy. It narrows the
	// baseline only; a manual or request-derived grant remains an independent
	// authorization. The zero value with no contents keeps the legacy baseline.
	ReadPolicy appv1.ReadPolicy

	// OperationLimits are the session group's operation ceilings. They are
	// applied to every decision, including a legacy session.
	OperationLimits []appv1.OperationLimit

	// EnvironmentPolicy is the session group's environment capability ceiling.
	EnvironmentPolicy appv1.EnvironmentPolicy

	// EnvironmentCapabilities are the session's own environment narrowing.
	EnvironmentCapabilities []appv1.EnvironmentCapability
}

// ApprovalResolver applies the session's approval rules to a grant that
// matched. It returns the unified outcome and an optional reason.
type ApprovalResolver interface {
	Resolve(ctx context.Context, operation appv1.PermissionOperation, target Target) (Outcome, string)
}

// ApprovalResolverFunc adapts a function to ApprovalResolver.
type ApprovalResolverFunc func(ctx context.Context, operation appv1.PermissionOperation, target Target) (Outcome, string)

// Resolve calls the function.
func (f ApprovalResolverFunc) Resolve(ctx context.Context, operation appv1.PermissionOperation, target Target) (Outcome, string) {
	return f(ctx, operation, target)
}

// Decide answers whether one resource tool may act on one target.
//
// The order is the one the design fixes: a deny that matches is a refusal
// wherever it sits, then any allow that matches grants the call, and a baseline
// is consulted last because it is the widest and least specific authorization a
// session has.
func (s Set) Decide(ctx context.Context, tool appv1.ToolName, target Target) Decision {
	class := ClassOf(tool)
	if class != ClassResource && class != ClassOperation {
		return Decision{
			Outcome: OutcomeDenied,
			Reason:  fmt.Sprintf("%s is decided by the session rather than by an authorization, so no grant applies to it", tool),
		}
	}
	operation, ok := OperationForTool(tool)
	if !ok {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("%s names no authorization operation", tool)}
	}
	return s.DecideOperation(ctx, operation, target)
}

// DecideOperation answers whether one operation may act on one target.
//
// The order is the one the design fixes: a deny that matches is a refusal
// wherever it sits, then any allow that matches grants the call, and a baseline
// is consulted last because it is the widest and least specific authorization a
// session has. A mutating allow must name the direct execution mode; the
// sandbox and change-request paths keep their own tools.
func (s Set) DecideOperation(ctx context.Context, operation appv1.PermissionOperation, target Target) Decision {

	if target.Secret {
		return Decision{Outcome: OutcomeDenied, Reason: "a Secret's content is never readable by an agent, in a sandbox or out of one"}
	}
	if !resourcegroup.IsAnchor(target.GVK.GroupKind()) && s.Kinds.RefusesTarget(target) {
		return deniedKind(target.GVK, "the group's kind or object policy does not allow")
	}

	protection := TargetProtection{}
	if s.Protection != nil {
		var err error
		protection, err = s.Protection(ctx, target)
		if err != nil {
			return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("reading the target's group protection: %s", err)}
		}
	}

	sessionOperation := string(operation)
	if operation == appv1.OperationApply {
		// A generic apply is the union of create and update. The session
		// permission table carries the precise operation, so use the object's
		// UID to say which one this apply is. Knative-like create-with-UID
		// callers still name the existing instance and therefore update.
		if target.UID == "" {
			sessionOperation = string(appv1.ApprovalOperationCreate)
		} else {
			sessionOperation = string(appv1.ApprovalOperationUpdate)
		}
	}

	sessionAllowed, added := scope.SessionOperationAllowed(s.Permissions, target.Cluster, target.GVK.Group,
		target.GVK.Kind, target.Namespace, target.Name, target.UID, sessionOperation)
	if !sessionAllowed {
		return Decision{
			Outcome: OutcomeDenied,
			Reason:  fmt.Sprintf("the session's permissions do not allow the operation %s on this target", sessionOperation),
		}
	}
	if operation == appv1.OperationList && target.UID != "" && s.Permissions != nil {
		// A list must not disclose an object whose get the session prohibits.
		// The per-object decision lives here so every list path that filters
		// through DecideOperation gets the same answer.
		getAllowed, _ := scope.SessionOperationAllowed(s.Permissions, target.Cluster, target.GVK.Group,
			target.GVK.Kind, target.Namespace, target.Name, target.UID, string(appv1.OperationGet))
		if !getAllowed {
			return Decision{
				Outcome: OutcomeDenied,
				Reason:  "the session's permissions do not allow viewing this object, so it is excluded from the list",
			}
		}
	}

	if decision, ok := s.gate(ctx, operation, &target, protection, added); !ok {
		return decision
	}

	now := time.Now()

	for _, grant := range s.Grants {
		if grant.Effect != appv1.PermissionEffectDeny || !grant.grantsOperation(operation) || grant.expired(now) {
			continue
		}
		if grant.Cluster != "" && target.Cluster != "" && grant.Cluster != target.Cluster {
			continue
		}
		if grant.Baseline {
			// A baseline is assembled from the group's own members and is always
			// an Allow; a Deny that claims to be one is refused rather than
			// guessed at.
			continue
		}
		if grant.Scope.Matches(target) {
			return Decision{
				Outcome:  OutcomeDenied,
				Reason:   fmt.Sprintf("the authorization %s refuses this object", grant.Name),
				Grant:    grant.Name,
				GrantUID: grant.UID,
			}
		}
	}

	best := Decision{}
	bestRank := -2
	found := false

	for _, grant := range s.Grants {
		if grant.Effect != appv1.PermissionEffectAllow || !grant.grantsOperation(operation) || grant.expired(now) {
			continue
		}
		if grant.Cluster != "" && target.Cluster != "" && grant.Cluster != target.Cluster {
			continue
		}
		if grant.Baseline && !s.readPolicyAllows(operation) {
			continue
		}
		if IsMutatingOperation(operation) && grant.Execution != appv1.ExecutionDirect {
			continue
		}

		rank := grant.Scope.Specificity()
		if grant.Baseline {
			// A baseline is the widest authorization a session has, so it is
			// named only when nothing narrower matched.
			rank = -1
		}
		if found && rank <= bestRank {
			continue
		}

		if grant.Baseline {
			if s.Members == nil || !s.Members.Contains(ctx, grant.GroupUID, target) {
				continue
			}
			best = Decision{
				Allowed:     true,
				Reason:      fmt.Sprintf("the object is a member of the group %s", grant.GroupUID),
				Grant:       grant.Name,
				GrantUID:    grant.UID,
				Constraints: constraintsOf(grant),
			}
			bestRank = rank
			found = true
			continue
		}

		if !grant.Scope.Matches(target) {
			continue
		}
		best = Decision{
			Allowed:     true,
			Reason:      fmt.Sprintf("the authorization %s reaches this object", grant.Name),
			Grant:       grant.Name,
			GrantUID:    grant.UID,
			Constraints: constraintsOf(grant),
		}
		bestRank = rank
		found = true
	}

	// An explicit resource write in the session matrix needs no second
	// positive grant. The scope, selection and explicit denies above still apply.
	if !found && !added && s.Scoped && s.Permissions != nil && s.Permissions.Operations != nil &&
		(operation == appv1.OperationApply || operation == appv1.OperationDelete) {
		found = true
		if s.Scope.Kind == scope.KindResourceGroup {
			ref := s.Scope.Ref
			if operation == appv1.OperationApply && target.UID == "" {
				found = target.Namespace == ref.Namespace && target.Labels[resourcegroup.Label] == ref.UID
			} else {
				found = s.Members != nil && s.Members.Contains(ctx, ref.UID, target)
			}
		}
		best = Decision{Grant: "session-permissions", Reason: "the session matrix allows this resource write"}
	}

	if !found && target.BasicView && s.basicReadAllows(operation, target) &&
		(Set{ReadPolicy: protection.ReadPolicy}).readPolicyAllows(operation) {
		// Denies and object selection have already run. Keep the result subject
		// to operation ceilings, approvals and the live authorizer below.
		best = Decision{
			Grant:        "scope-metadata",
			Reason:       "the scoped session can read basic object metadata",
			MetadataOnly: true,
		}
		found = true
	}
	if !found && added {
		// An addition is only an exact object rule. It does not prove that the
		// session owner may delegate the operation, so a live authority must
		// be available to confirm that ceiling. The live check itself runs
		// after the approval flow, like every other allowed decision.
		if s.Live == nil {
			return Decision{
				Outcome: OutcomeDenied,
				Reason:  "the session addition has no verifiable delegable authority",
			}
		}
		best = Decision{
			Grant:  "session-permissions",
			Reason: "the session's explicit addition allows this operation on the object",
		}
		found = true
	}
	if !found {
		return Decision{
			Outcome: OutcomePermissionRequired,
			Reason:  "no authorization of this session reaches the object, so it can be asked for",
			Hint:    true,
		}
	}

	// Session approval rules may narrow the grant, group operation limits are a
	// ceiling over them, and the live check proves the owner still holds the
	// permission the final flow needs. All three run after matching and before
	// anything is returned as allowed.
	sessionOutcome := OutcomeAllowed
	sessionReason := ""
	if s.Approvals != nil {
		outcome, reason := s.Approvals.Resolve(ctx, operation, target)
		switch outcome {
		case "", OutcomeAllowed:
		case OutcomeApprovalRequired, OutcomeChangeRequired, OutcomePermissionRequired, OutcomeDenied:
			sessionOutcome = outcome
			sessionReason = reason
		default:
			sessionOutcome = OutcomeDenied
			sessionReason = fmt.Sprintf("the approval rule answered the unknown outcome %q", outcome)
		}
	}
	groupOutcome, groupReason := operationLimitOutcome(operation, s.OperationLimits, protection.OperationLimits)
	if operation == appv1.OperationApply {
		specific, reason := approvalOutcomeForOperation(appv1.ApprovalOperation(sessionOperation), s.OperationLimits, protection.OperationLimits)
		groupOutcome, groupReason = stricterOutcome(groupOutcome, groupReason, specific, reason)
	}
	finalOutcome, finalReason := stricterOutcome(sessionOutcome, sessionReason, groupOutcome, groupReason)
	if finalOutcome != OutcomeAllowed {
		best.Allowed = false
		best.Outcome = finalOutcome
		if finalReason != "" {
			best.Reason = finalReason
		}
		return best
	}
	if s.Live != nil {
		allowed, reason := s.Live.Allow(ctx, operation, target)
		if !allowed {
			best.Allowed = false
			best.Outcome = OutcomeDenied
			if reason != "" {
				best.Reason = reason
			} else {
				best.Reason = "the session owner no longer holds the permission this operation needs"
			}
			return best
		}
	}

	best.Allowed = true
	best.Outcome = OutcomeAllowed
	return best
}

// PolicyAllowsTool is the discovery predicate: it applies the group and session
// ceilings that do not need an object, so a handler can hide a tool that no
// call could use. A read tool whose content the group's explicit read policy
// excludes stays hidden unless a manual or request-derived grant names that
// operation.
func (s Set) PolicyAllowsTool(tool appv1.ToolName) Decision {
	if decision, ok := s.toolGate(tool); !ok {
		return decision
	}
	if operation, ok := OperationForTool(tool); ok {
		if s.Permissions != nil && s.Permissions.Operations != nil && !sessionOperationInTable(s.Permissions, string(operation)) {
			return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the session's permissions table does not enable %s for any type", operation)}
		}
		if isContentRead(operation) {
			if len(s.ReadPolicy.Contents) > 0 && !s.readPolicyAllows(operation) && !s.hasAllowGrantForOperation(operation) {
				return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the resource group's read policy does not include %s", operation)}
			}
		}
	}
	if outcome, reason := toolOperationLimitOutcome(tool, s.OperationLimits); outcome != OutcomeAllowed {
		return Decision{Outcome: outcome, Reason: reason}
	}
	return Decision{Outcome: OutcomeAllowed, Allowed: true, Reason: fmt.Sprintf("the session may use %s", tool)}
}

// sessionOperationInTable reports whether any type in the explicit operation
// table lists an operation. A nil table keeps the legacy behavior and is not a
// discovery narrowing.
func sessionOperationInTable(p *appv1.SessionPermissions, operation string) bool {
	if p == nil || p.Operations == nil {
		return true
	}
	wanted := []string{operation}
	if operation == string(appv1.OperationApply) {
		// The tool is the generic apply; the table stores the precise create
		// and update operations.
		wanted = []string{string(appv1.ApprovalOperationCreate), string(appv1.ApprovalOperationUpdate)}
	}
	for _, entry := range *p.Operations {
		for _, allowed := range entry.Operations {
			for _, want := range wanted {
				if allowed == want {
					return true
				}
			}
		}
	}
	return false
}

// DecideTool is the unified entry for every tool class. Resource and operation
// tools are decided against the target; session, submission and sandbox tools
// are decided by the session's scope and capabilities. Mode and the tool
// allowlist are checked by the MCP session gate before a call reaches it.
func (s Set) DecideTool(ctx context.Context, tool appv1.ToolName, target Target) Decision {
	class := ClassOf(tool)
	switch class {
	case ClassResource, ClassOperation:
		return s.Decide(ctx, tool, target)
	case ClassSession, ClassSubmit, ClassSandboxWrite:
		if decision, ok := s.toolGate(tool); !ok {
			return decision
		}
		if outcome, reason := toolOperationLimitOutcome(tool, s.OperationLimits); outcome != OutcomeAllowed {
			return Decision{Outcome: outcome, Reason: reason}
		}
		return Decision{Outcome: OutcomeAllowed, Allowed: true, Reason: fmt.Sprintf("the session may use %s", tool)}
	default:
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("%s is not a known tool", tool)}
	}
}

// gate applies the facts that bound every operation before any grant is read.
func (s Set) gate(ctx context.Context, operation appv1.PermissionOperation, target *Target, protection TargetProtection, added bool) (Decision, bool) {
	if protection.Denied {
		reason := protection.Reason
		if reason == "" {
			reason = "the target's resource group forbids this object"
		}
		return Decision{Outcome: OutcomeDenied, Reason: reason}, false
	}
	if !resourcegroup.IsAnchor(target.GVK.GroupKind()) && protection.Kinds.RefusesTarget(*target) {
		return deniedKind(target.GVK, "the target group's kind or object policy does not allow"), false
	}
	if protection.EnvironmentOwned && scope.IsMutatingOperation(operation) {
		return Decision{Outcome: OutcomeDenied, Reason: "the target belongs to an agent environment, and an environment is managed as a whole rather than by a generic write"}, false
	}
	if decision, refused := operationLimitDenied(operation, s.OperationLimits, protection.OperationLimits); refused {
		return decision, false
	}

	if target.Protected && scope.IsMutatingOperation(operation) {
		return Decision{Outcome: OutcomeDenied, Reason: "the target belongs to a protected environment or derived member"}, false
	}
	if scope.IsMutatingOperation(operation) && s.environmentOwned(ctx, *target) {
		return Decision{Outcome: OutcomeDenied, Reason: "the target belongs to an agent environment, and an environment is managed as a whole rather than by a generic write"}, false
	}

	if !s.Scoped {
		return Decision{}, true
	}
	if !s.Scope.Valid() {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the session scope %s/%s is not a valid identity", s.Scope.Kind, s.Scope.Ref.Name)}, false
	}
	if err := s.Selection.Validate(); err != nil {
		return Decision{Outcome: OutcomeDenied, Reason: err.Error()}, false
	}
	if s.Scope.Ref.Cluster != "" && target.Cluster != "" && target.Cluster != s.Scope.Ref.Cluster {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the target cluster %q is outside the %s scope", target.Cluster, s.Scope.Kind)}, false
	}
	if added {
		// An addition is only delegable inside the session's own cluster and
		// its verifiable project boundary. A group member is already inside the
		// group's own delegated range; an object outside the group needs the
		// project namespace boundary, and a missing boundary is refused rather
		// than read as an unbounded cluster.
		if target.Cluster == "" || target.Cluster != s.Scope.Ref.Cluster {
			return Decision{Outcome: OutcomeDenied, Reason: "an added object must name the session's cluster"}, false
		}
		member := s.Scope.Kind == scope.KindResourceGroup && s.Members != nil &&
			s.Members.Contains(ctx, s.Scope.Ref.UID, *target)
		if !member && (target.Namespace == "" || !contains(s.Namespaces, target.Namespace)) {
			return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the added object's namespace %q has no verifiable delegable boundary in the %s scope", target.Namespace, s.Scope.Kind)}, false
		}
	}
	if s.Scope.Kind == scope.KindTenant || s.Scope.Kind == scope.KindProject {
		if !contains(s.Namespaces, target.Namespace) {
			return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the target namespace %q is outside the %s scope", target.Namespace, s.Scope.Kind)}, false
		}
	}
	if !added && !s.selectionAllows(ctx, *target) {
		return Decision{Outcome: OutcomeDenied, Reason: "the target is outside the session's selected resources"}, false
	}
	capability, known := scope.OperationCapability(operation)
	if !known {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the operation %s names no capability", operation)}, false
	}
	if capability != "" && !scope.HasCapability(s.Capabilities, capability) {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the session is not granted the %s capability", capability)}, false
	}
	return Decision{}, true
}

// toolGate applies scope, capability and capability-ceiling rules to a tool.
func (s Set) toolGate(tool appv1.ToolName) (Decision, bool) {
	if !s.Scoped {
		return Decision{}, true
	}
	if !s.Scope.Valid() {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the session scope %s/%s is not a valid identity", s.Scope.Kind, s.Scope.Ref.Name)}, false
	}
	if !scope.ScopeAllowsTool(s.Scope.Kind, tool) {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("a %s scope does not allow %s", s.Scope.Kind, tool)}, false
	}
	capability, known := scope.ToolCapability(tool)
	if !known {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the tool %s names no capability", tool)}, false
	}
	if capability != "" && !scope.HasCapability(s.Capabilities, capability) {
		return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the session is not granted the %s capability", capability)}, false
	}
	if environmentCapability, ok := scope.EnvironmentCapabilityForTool(string(tool)); ok {
		if !s.EnvironmentPolicy.Allows(environmentCapability) {
			return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the resource group's environment policy does not allow %s", environmentCapability)}, false
		}
		if len(s.EnvironmentCapabilities) > 0 && !containsEnvironmentCapability(s.EnvironmentCapabilities, environmentCapability) {
			return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("the session is not granted the environment capability %s", environmentCapability)}, false
		}
	}
	return Decision{}, true
}

// selectionAllows applies the session's own resource range. An explicit or
// dynamic selection in a resource-group scope must also still be a member of
// the group: unbinding an environment takes it out of the session immediately.
func (s Set) selectionAllows(ctx context.Context, target Target) bool {
	selection := s.Selection.Normalized()
	switch selection.Mode {
	case scope.SelectionInherit:
		return true
	case scope.SelectionExplicit:
		if !containsObject(selection.Resources, target) {
			return false
		}
	case scope.SelectionDynamic:
		if !dynamicMatches(selection, target) {
			return false
		}
	default:
		return false
	}

	if s.Scope.Kind == scope.KindResourceGroup {
		if s.Members == nil || !s.Members.Contains(ctx, s.Scope.Ref.UID, target) {
			return false
		}
	}
	return true
}

// dynamicMatches applies a dynamic selection. Every set condition has to hold;
// an entirely empty condition matches nothing rather than everything.
func dynamicMatches(selection scope.Selection, target Target) bool {
	kinds := selection.Kinds
	labels := selection.MatchLabels
	if selection.Dynamic != nil {
		if len(kinds) == 0 {
			kinds = selection.Dynamic.Kinds
		}
		if len(labels) == 0 {
			labels = selection.Dynamic.MatchLabels
		}
	}

	conditions := 0
	if len(kinds) > 0 {
		conditions++
		parsed, err := ParseKinds(kinds)
		if err != nil || !containsKind(parsed, target.GVK) {
			return false
		}
	}
	if len(labels) > 0 {
		conditions++
		if !hasAll(target.Labels, labels) {
			return false
		}
	}
	return conditions > 0
}

// approvalOperationOf maps a permission operation to the approval vocabulary
// the group operation limits use.
func approvalOperationOf(operation appv1.PermissionOperation) (appv1.ApprovalOperation, bool) {
	switch operation {
	case appv1.OperationGet:
		return appv1.ApprovalOperationGet, true
	case appv1.OperationList:
		return appv1.ApprovalOperationList, true
	case appv1.OperationEvents:
		return appv1.ApprovalOperationEvents, true
	case appv1.OperationLogs:
		return appv1.ApprovalOperationLogs, true
	case appv1.OperationApply:
		return appv1.ApprovalOperationApply, true
	case appv1.OperationDelete:
		return appv1.ApprovalOperationDelete, true
	case appv1.OperationExec:
		return appv1.ApprovalOperationExec, true
	case appv1.OperationRender:
		return appv1.ApprovalOperationRender, true
	case appv1.OperationValidate:
		return appv1.ApprovalOperationValidate, true
	case appv1.OperationChartVersions:
		return appv1.ApprovalOperationChartVersions, true
	default:
		return "", false
	}
}

// approvalOperationForTool is the operation name a tool exercises for the
// group's operation ceilings. It includes the environment tools whose
// capability maps to a named approval operation.
func approvalOperationForTool(tool appv1.ToolName) (appv1.ApprovalOperation, bool) {
	if operation, ok := OperationForTool(tool); ok {
		return approvalOperationOf(operation)
	}
	if capability, ok := scope.EnvironmentCapabilityForTool(string(tool)); ok {
		return approvalOperationForEnvironmentCapability(capability)
	}
	switch tool {
	case appv1.ToolRequestScaleWorkload:
		return appv1.ApprovalOperationScale, true
	case appv1.ToolRequestSetContainerImage:
		return appv1.ApprovalOperationSetImage, true
	case appv1.ToolRequestRestartWorkload:
		return appv1.ApprovalOperationRestart, true
	case appv1.ToolRequestDeleteWorkload:
		return appv1.ApprovalOperationDelete, true
	case appv1.ToolRequestCreateDeployment:
		return appv1.ApprovalOperationApply, true
	case appv1.ToolProposeChange:
		return "", false
	default:
		return "", false
	}
}

// approvalOperationForEnvironmentCapability maps one environment capability to
// the operation name the group's limits speak in.
func approvalOperationForEnvironmentCapability(capability appv1.EnvironmentCapability) (appv1.ApprovalOperation, bool) {
	return scope.ApprovalOperationForEnvironmentCapability(capability)
}

// operationLimitDenied reports an explicit group prohibition before any grant
// is read. A group Deny is a refusal, not an approval level.
func operationLimitDenied(operation appv1.PermissionOperation, limitSets ...[]appv1.OperationLimit) (Decision, bool) {
	approvalOperation, ok := approvalOperationOf(operation)
	if !ok {
		return Decision{}, false
	}
	for _, limits := range limitSets {
		for _, limit := range limits {
			if limit.Operation == approvalOperation && limit.Action == appv1.ApprovalActionDeny {
				return Decision{
					Outcome: OutcomeDenied,
					Reason:  fmt.Sprintf("the resource group forbids the operation %s", approvalOperation),
				}, true
			}
		}
	}
	return Decision{}, false
}

// operationLimitOutcome is the approval level the group limits force after a
// grant matched. Auto does not narrow a session rule; Manual and ChangeRequest
// are ceilings, and Deny was already refused in the gate.
func operationLimitOutcome(operation appv1.PermissionOperation, limitSets ...[]appv1.OperationLimit) (Outcome, string) {
	approvalOperation, ok := approvalOperationOf(operation)
	if !ok {
		return OutcomeAllowed, ""
	}
	return approvalOutcomeForOperation(approvalOperation, limitSets...)
}

func toolOperationLimitOutcome(tool appv1.ToolName, limitSets ...[]appv1.OperationLimit) (Outcome, string) {
	approvalOperation, ok := approvalOperationForTool(tool)
	if !ok {
		return OutcomeAllowed, ""
	}
	return approvalOutcomeForOperation(approvalOperation, limitSets...)
}

func approvalOutcomeForOperation(operation appv1.ApprovalOperation, limitSets ...[]appv1.OperationLimit) (Outcome, string) {
	// The combination rule lives in the shared scope vocabulary so the
	// environment execution decision cannot force a different flow for the
	// same group limits.
	return scope.OutcomeForOperationLimits(operation, limitSets...)
}

// stricterOutcome combines a session approval answer with a group operation
// ceiling. Deny wins over ChangeRequest, which wins over Manual, which wins
// over an allowed or permission-required answer.
func stricterOutcome(sessionOutcome Outcome, sessionReason string, groupOutcome Outcome, groupReason string) (Outcome, string) {
	if outcomeRank(groupOutcome) > outcomeRank(sessionOutcome) {
		return groupOutcome, groupReason
	}
	return sessionOutcome, sessionReason
}

func outcomeRank(outcome Outcome) int {
	return outcome.Rank()
}

// readPolicyAllows applies the group's default read policy to the baseline.
// An empty content list keeps the legacy baseline. A non-empty list is the
// exact set of read classes the baseline carries, and AllowMembers has to be
// on for a member read at all. A manual or request-derived grant is an
// independent authorization and is not narrowed by this default.
func (s Set) readPolicyAllows(operation appv1.PermissionOperation) bool {
	switch operation {
	case appv1.OperationGet, appv1.OperationList:
		if len(s.ReadPolicy.Contents) == 0 {
			return true
		}
		if !s.ReadPolicy.AllowMembers {
			return false
		}
		return readPolicyHas(s.ReadPolicy, appv1.ReadContentBasic) || readPolicyHas(s.ReadPolicy, appv1.ReadContentYAML)
	case appv1.OperationEvents:
		if len(s.ReadPolicy.Contents) == 0 {
			return true
		}
		if !s.ReadPolicy.AllowMembers {
			return false
		}
		return readPolicyHas(s.ReadPolicy, appv1.ReadContentEvents)
	case appv1.OperationLogs:
		if len(s.ReadPolicy.Contents) == 0 {
			return true
		}
		if !s.ReadPolicy.AllowMembers {
			return false
		}
		return readPolicyHas(s.ReadPolicy, appv1.ReadContentLogs)
	default:
		return true
	}
}

func readPolicyHas(policy appv1.ReadPolicy, want appv1.ReadContent) bool {
	for _, content := range policy.Contents {
		if content == want {
			return true
		}
	}
	return false
}

// ReadPolicyAllowsYAML reports whether a group's read policy grants the full
// YAML view. A legacy empty content list does not grant it; an explicit yaml
// entry does. A handler that returns a full object can use this to decide
// whether to return the whole document or the basic view.
func ReadPolicyAllowsYAML(policy appv1.ReadPolicy) bool {
	return readPolicyHas(policy, appv1.ReadContentYAML)
}

func containsEnvironmentCapability(capabilities []appv1.EnvironmentCapability, want appv1.EnvironmentCapability) bool {
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}

func isContentRead(operation appv1.PermissionOperation) bool {
	switch operation {
	case appv1.OperationGet, appv1.OperationList, appv1.OperationEvents, appv1.OperationLogs:
		return true
	default:
		return false
	}
}

// hasAllowGrantForOperation reports whether an allow grant other than a
// policy-narrowed baseline names the operation. It is used only by discovery;
// a real decision still has to match the target and the live membership.
func (s Set) hasAllowGrantForOperation(operation appv1.PermissionOperation) bool {
	now := time.Now()
	for _, grant := range s.Grants {
		if grant.Effect != appv1.PermissionEffectAllow || !grant.grantsOperation(operation) || grant.expired(now) {
			continue
		}
		if grant.Baseline {
			if s.readPolicyAllows(operation) {
				return true
			}
			continue
		}
		return true
	}
	return false
}

// environmentOwned asks the membership for the optional environment answer.
func (s Set) environmentOwned(ctx context.Context, target Target) bool {
	type environmentMembership interface {
		EnvironmentOwned(ctx context.Context, groupUID string, target Target) bool
	}
	membership, ok := s.Members.(environmentMembership)
	if !ok {
		return false
	}
	groupUID := ""
	if s.Scoped {
		groupUID = s.Scope.Ref.UID
	}
	return membership.EnvironmentOwned(ctx, groupUID, target)
}

// deniedKind builds the consistent refusal for a kind policy.
func deniedKind(gvk schema.GroupVersionKind, prefix string) Decision {
	kind := gvk.Kind
	if gvk.Group != "" {
		kind = gvk.Group + "/" + kind
	}
	return Decision{Outcome: OutcomeDenied, Reason: fmt.Sprintf("%s %s", prefix, kind)}
}

func constraintsOf(grant Grant) *appv1.PermissionConstraints {
	if grant.Constraints.Exec == nil {
		return nil
	}
	constraints := grant.Constraints
	constraints.Exec = grant.Constraints.Exec.DeepCopy()
	return &constraints
}
