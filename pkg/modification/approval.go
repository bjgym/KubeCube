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

package modification

import (
	"fmt"
	"sort"
	"strings"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// OwnerRequested distinguishes an owner's explicit decision to share a request
// with target administrators from legacy, automatic escalation records.
const OwnerRequested = "OwnerRequested"

// ApprovalTarget is the identity a session or group approval rule matches.
type ApprovalTarget struct {
	Cluster    string
	Namespace  string
	APIVersion string
	Kind       string
	UID        string
	Name       string
}

// ApprovalConstraints is the complete ordered input to DecideApproval. The
// boolean layers are the explicit prohibitions the design fixes above every
// rule; GroupLimits are the group's ceilings; Session carries the session's
// own kind and resource exceptions. The rule types are the API's own so the
// resolver cannot disagree with what was stored.
type ApprovalConstraints struct {
	SystemForbidden  bool
	ParentForbidden  bool
	GroupForbidden   bool
	SessionForbidden bool

	// GroupLimits are the group's operation ceilings. A group cannot be relaxed
	// by a session: Deny forbids, Manual and ChangeRequest force that level.
	GroupLimits []appv1.OperationLimit

	// ForceChange and ForceManual are platform-forced levels that no session
	// rule may lower.
	ForceChange bool
	ForceManual bool

	// Session is the session's own approval configuration. Nil means no
	// session-specific rule set.
	Session *appv1.SessionApproval

	// Default is the inherited administrator default, applied when neither an
	// explicit rule nor the session's own default decides. It is the lowest
	// layer, so a session that may write this target and states a rule for it
	// can relax an administrator Reject. Empty is treated as Manual.
	Default appv1.ApprovalAction
}

// ApprovalDecision is the resolved outcome and the layer that produced it. The
// snapshot rule keeps the reason durable on the request.
type ApprovalDecision struct {
	Action appv1.ApprovalAction
	Reason string
	Source string
	Rule   *appv1.ApprovalRuleSnapshot
}

// Allowed reports whether the decision lets the operation proceed without a
// person. It is the only permissive outcome.
func (d ApprovalDecision) Allowed() bool {
	return d.Action == appv1.ApprovalActionAuto
}

// DecideApproval applies the fixed priority order:
//
//	system forbid > parent forbid > group forbid > session forbid > effective deny >
//	group forced change > group forced manual > forced change > forced manual >
//	resource+operation > resource > kind+operation > kind > session default >
//	inherited administrator default > platform default (Manual)
//
// Explicit Deny rules win over every more specific allow. Group limits are
// ceilings: a session rule cannot lower ChangeRequest or Manual, and cannot
// override Deny. Ordinary Manual and Auto rules are resolved by specificity; a
// tie is resolved conservatively. An administrator's default action sits below
// the session's own rules, so the session owner's explicit decision prevails
// there; every prohibition above it stays absolute.
func DecideApproval(constraints ApprovalConstraints, target ApprovalTarget, operation appv1.ApprovalOperation) (decision ApprovalDecision) {
	// Old non-Helm change policies keep requiring human consent.
	defer func() {
		if target.Kind != "HelmRelease" && (decision.Action == appv1.ApprovalActionChangeRequest || decision.Action == appv1.ApprovalActionChange) {
			decision.Action = appv1.ApprovalActionManual
			decision.Reason = "manual approval required"
		}
	}()
	if constraints.SystemForbidden {
		return ApprovalDecision{Action: appv1.ApprovalActionDeny, Source: "system", Reason: "the platform forbids this modification"}
	}
	if constraints.ParentForbidden {
		return ApprovalDecision{Action: appv1.ApprovalActionDeny, Source: "parent", Reason: "a parent scope forbids this modification"}
	}
	if constraints.GroupForbidden {
		return ApprovalDecision{Action: appv1.ApprovalActionDeny, Source: "group", Reason: "the resource group forbids this modification"}
	}
	if constraints.SessionForbidden {
		return ApprovalDecision{Action: appv1.ApprovalActionDeny, Source: "session", Reason: "the session forbids this modification"}
	}

	groupChange, groupManual := false, false
	for i := range constraints.GroupLimits {
		limit := constraints.GroupLimits[i]
		if !operationMatchesOperation(limit.Operation, operation) {
			continue
		}
		switch limit.Action {
		case appv1.ApprovalActionDeny, appv1.ApprovalActionForbidden:
			return ApprovalDecision{Action: appv1.ApprovalActionDeny, Source: "group-limit", Reason: fmt.Sprintf("the group forbids the operation %s", operation)}
		case appv1.ApprovalActionChangeRequest, appv1.ApprovalActionChange:
			groupChange = true
		case appv1.ApprovalActionManual:
			groupManual = true
		}
	}
	matched := sessionRuleMatches(constraints.Session, target, operation)
	for i := range matched {
		if matched[i].action == appv1.ApprovalActionDeny || matched[i].action == appv1.ApprovalActionForbidden {
			rule := matched[i].snapshot()
			return ApprovalDecision{Action: appv1.ApprovalActionDeny, Source: rule.Source, Reason: "a matching approval rule forbids this modification", Rule: &rule}
		}
	}
	fallback := appv1.ApprovalActionManual
	source := "default"
	if constraints.Session != nil && constraints.Session.DefaultAction != "" {
		fallback = constraints.Session.DefaultAction
		source = "session-default"
	} else if constraints.Default != "" {
		fallback = constraints.Default
	}
	if len(matched) == 0 && (fallback == appv1.ApprovalActionDeny || fallback == appv1.ApprovalActionForbidden) {
		return ApprovalDecision{Action: appv1.ApprovalActionDeny, Source: source, Reason: "the approval default forbids this modification"}
	}

	if groupChange {
		return ApprovalDecision{Action: appv1.ApprovalActionChangeRequest, Source: "group-limit", Reason: fmt.Sprintf("the group requires a change request for %s", operation)}
	}
	if groupManual {
		return ApprovalDecision{Action: appv1.ApprovalActionManual, Source: "group-limit", Reason: fmt.Sprintf("the group requires a person to approve %s", operation)}
	}
	if constraints.ForceChange {
		return ApprovalDecision{Action: appv1.ApprovalActionChangeRequest, Source: "forced", Reason: "the platform requires a change request for this modification"}
	}
	if constraints.ForceManual {
		return ApprovalDecision{Action: appv1.ApprovalActionManual, Source: "forced", Reason: "the platform requires a person to approve this modification"}
	}

	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].specificity != matched[j].specificity {
			return matched[i].specificity > matched[j].specificity
		}
		return actionRank(matched[i].action) < actionRank(matched[j].action)
	})
	if len(matched) > 0 {
		rule := matched[0].snapshot()
		return ApprovalDecision{
			Action: matched[0].action,
			Source: rule.Source,
			Reason: fmt.Sprintf("a matching %s rule sets %s to %s", matched[0].scope, operation, matched[0].action),
			Rule:   &rule,
		}
	}

	return ApprovalDecision{Action: fallback, Source: source, Reason: fmt.Sprintf("the approval default is %s", fallback)}
}

type sessionRuleMatch struct {
	action      appv1.ApprovalAction
	specificity int
	scope       string
	source      string
	kind        string
	resourceUID string
	operations  []appv1.ApprovalOperation
}

func (m sessionRuleMatch) snapshot() appv1.ApprovalRuleSnapshot {
	return appv1.ApprovalRuleSnapshot{
		Source:      m.source,
		Kind:        m.kind,
		ResourceUID: m.resourceUID,
		Operations:  m.operations,
		Action:      m.action,
	}
}

func sessionRuleMatches(session *appv1.SessionApproval, target ApprovalTarget, operation appv1.ApprovalOperation) []sessionRuleMatch {
	if session == nil {
		return nil
	}
	matches := make([]sessionRuleMatch, 0, len(session.ResourceRules)+len(session.KindRules))
	for i := range session.ResourceRules {
		rule := session.ResourceRules[i]
		if !resourceRuleMatches(rule, target) {
			continue
		}
		if !OperationListMatches(rule.Operations, operation) {
			continue
		}
		specificity := 3
		if len(rule.Operations) > 0 {
			specificity++
		}
		matches = append(matches, sessionRuleMatch{
			action:      rule.Action,
			specificity: specificity,
			scope:       "resource rule",
			source:      "session",
			kind:        rule.Kind,
			resourceUID: rule.UID,
			operations:  rule.Operations,
		})
	}
	for i := range session.KindRules {
		rule := session.KindRules[i]
		if !kindRuleMatches(rule, target) {
			continue
		}
		if !OperationListMatches(rule.Operations, operation) {
			continue
		}
		specificity := 1
		if len(rule.Operations) > 0 {
			specificity++
		}
		matches = append(matches, sessionRuleMatch{
			action:      rule.Action,
			specificity: specificity,
			scope:       "kind rule",
			source:      "session",
			kind:        rule.Kind,
			operations:  rule.Operations,
		})
	}
	return matches
}

func resourceRuleMatches(rule appv1.ResourceApprovalRule, target ApprovalTarget) bool {
	if rule.UID == "" || rule.UID != target.UID {
		return false
	}
	if rule.Cluster != "" && rule.Cluster != target.Cluster {
		return false
	}
	if rule.Namespace != "" && rule.Namespace != target.Namespace {
		return false
	}
	if rule.Name != "" && rule.Name != target.Name {
		return false
	}
	if rule.Kind != "" && !kindMatches(rule.Kind, target) {
		return false
	}
	if rule.APIVersion != "" && rule.APIVersion != target.APIVersion {
		return false
	}
	return true
}

func kindRuleMatches(rule appv1.KindApprovalRule, target ApprovalTarget) bool {
	return kindMatches(rule.Kind, target)
}

func kindMatches(ruleKind string, target ApprovalTarget) bool {
	ruleKind = strings.TrimSpace(ruleKind)
	if ruleKind == "" {
		return false
	}
	if ruleKind == target.Kind {
		return true
	}
	return ruleKind == target.APIVersion+"/"+target.Kind
}

// OperationListMatches checks an approval rule, including the apply shorthand.
func OperationListMatches(operations []appv1.ApprovalOperation, operation appv1.ApprovalOperation) bool {
	if len(operations) == 0 {
		return true
	}
	for _, candidate := range operations {
		if operationMatchesOperation(candidate, operation) {
			return true
		}
	}
	return false
}

// operationMatchesOperation compares a rule's operation (left) with the
// operation actually being performed (right). Only the legacy generic apply rule
// covers the split operations: a rule naming create or update matches that one
// alone, so a single narrow rule never auto-approves an unresolved apply.
func operationMatchesOperation(rule, actual appv1.ApprovalOperation) bool {
	left, right := NormalizeOperation(string(rule)), NormalizeOperation(string(actual))
	if left == right {
		return true
	}
	return left == string(appv1.ApprovalOperationApply) &&
		(right == string(appv1.ApprovalOperationCreate) || right == string(appv1.ApprovalOperationUpdate))
}

func actionRank(action appv1.ApprovalAction) int {
	switch action {
	case appv1.ApprovalActionDeny, appv1.ApprovalActionForbidden:
		return 0
	case appv1.ApprovalActionChangeRequest, appv1.ApprovalActionChange:
		return 1
	case appv1.ApprovalActionManual:
		return 2
	case appv1.ApprovalActionAuto:
		return 3
	default:
		return 2
	}
}

// NormalizeOperation folds the spellings the API, the request tools and direct
// writers use into one name, so a rule written for "scale" matches the request
// tool "request_scale_workload" and an apply that detected the same field
// change. The API's own operation names are the canonical set.
//
// Creation and modification are distinct operations. A patch is a modification;
// "apply" stays the generic historical spelling and matches either, while
// request_create_deployment is a creation. Callers that know whether the target
// exists resolve a generic apply through ResolveApplyOperation.
func NormalizeOperation(operation string) string {
	trimmed := strings.ToLower(strings.TrimSpace(operation))
	switch trimmed {
	case "request_scale_workload", "scale", "scaling", "replicas":
		return string(appv1.ApprovalOperationScale)
	case "request_set_container_image", "set_container_image", "set-container-image", "set_image", "image", "update_image":
		return string(appv1.ApprovalOperationSetImage)
	case "request_restart_workload", "restart", "restart_workload":
		return string(appv1.ApprovalOperationRestart)
	case "request_delete_workload", "delete", "delete_workload", "resource_delete":
		return string(appv1.ApprovalOperationDelete)
	case "request_create_deployment":
		return string(appv1.ApprovalOperationCreate)
	case "patch", "update":
		return string(appv1.ApprovalOperationUpdate)
	case "resource_apply", "apply":
		return string(appv1.ApprovalOperationApply)
	case "pod_exec", "exec":
		return string(appv1.ApprovalOperationExec)
	default:
		return trimmed
	}
}

// ResolveApplyOperation resolves the generic apply spelling against the target's
// existence, which is the one fact that decides whether an apply creates or
// modifies. A non-apply operation is returned normalized and unchanged.
func ResolveApplyOperation(operation appv1.ApprovalOperation, exists bool) appv1.ApprovalOperation {
	if NormalizeOperation(string(operation)) != string(appv1.ApprovalOperationApply) {
		return appv1.ApprovalOperation(NormalizeOperation(string(operation)))
	}
	if !exists {
		return appv1.ApprovalOperationCreate
	}
	return appv1.ApprovalOperationUpdate
}

// ApprovalOperationForTool is the operation name a tool performs. It is the
// bridge between the tool catalogue and the approval rules.
func ApprovalOperationForTool(tool appv1.ToolName) (appv1.ApprovalOperation, bool) {
	switch tool {
	case appv1.ToolRequestScaleWorkload:
		return appv1.ApprovalOperationScale, true
	case appv1.ToolRequestSetContainerImage:
		return appv1.ApprovalOperationSetImage, true
	case appv1.ToolRequestRestartWorkload:
		return appv1.ApprovalOperationRestart, true
	case appv1.ToolRequestDeleteWorkload, appv1.ToolResourceDelete:
		return appv1.ApprovalOperationDelete, true
	case appv1.ToolRequestCreateDeployment:
		return appv1.ApprovalOperationCreate, true
	case appv1.ToolResourceApply:
		// The generic apply tool is resolved against the target's existence by
		// ResolveApplyOperation; it stays the historical apply spelling here.
		return appv1.ApprovalOperationApply, true
	case appv1.ToolPodExec:
		return appv1.ApprovalOperationExec, true
	case appv1.ToolGetResource:
		return appv1.ApprovalOperationGet, true
	case appv1.ToolListResources:
		return appv1.ApprovalOperationList, true
	case appv1.ToolGetEvents:
		return appv1.ApprovalOperationEvents, true
	case appv1.ToolGetLogs:
		return appv1.ApprovalOperationLogs, true
	case appv1.ToolRenderMember:
		return appv1.ApprovalOperationRender, true
	case appv1.ToolValidateChange:
		return appv1.ApprovalOperationValidate, true
	case appv1.ToolListChartVersions:
		return appv1.ApprovalOperationChartVersions, true
	default:
		return "", false
	}
}

// ValidateApproval checks the shared rule shape for sessions and administrator policies.
func ValidateApproval(approval *appv1.SessionApproval) error {
	if approval == nil {
		return nil
	}
	if approval.DefaultAction != "" && !validSessionApprovalAction(approval.DefaultAction) {
		return fmt.Errorf("the approval default action %q is not Auto, Manual, ChangeRequest or Deny", approval.DefaultAction)
	}
	if err := ValidateDecisionTimeout(approval.DecisionTimeout); err != nil {
		return err
	}
	kindSeen := make(map[string]appv1.ApprovalAction, len(approval.KindRules))
	for i, rule := range approval.KindRules {
		if rule.Kind == "" {
			return fmt.Errorf("approval kind rule %d names no kind", i)
		}
		if !validSessionApprovalAction(rule.Action) {
			return fmt.Errorf("approval kind rule for %q has the unknown action %q", rule.Kind, rule.Action)
		}
		if err := ValidateApprovalOperations(rule.Operations); err != nil {
			return err
		}
		key := rule.Kind + "|" + sessionApprovalOperationsKey(rule.Operations)
		if previous, ok := kindSeen[key]; ok {
			if previous != rule.Action {
				return fmt.Errorf("approval rules for kind %q and operations %q disagree: %s and %s",
					rule.Kind, sessionApprovalOperationsKey(rule.Operations), previous, rule.Action)
			}
			return fmt.Errorf("the approval rules list kind %q and operations %q more than once",
				rule.Kind, sessionApprovalOperationsKey(rule.Operations))
		}
		kindSeen[key] = rule.Action
	}
	resourceSeen := make(map[string]appv1.ApprovalAction, len(approval.ResourceRules))
	for i, rule := range approval.ResourceRules {
		if rule.UID == "" {
			return fmt.Errorf("approval resource rule %d names no UID", i)
		}
		if !validSessionApprovalAction(rule.Action) {
			return fmt.Errorf("approval resource rule for %s has the unknown action %q", rule.UID, rule.Action)
		}
		if err := ValidateApprovalOperations(rule.Operations); err != nil {
			return err
		}
		key := rule.UID + "|" + sessionApprovalOperationsKey(rule.Operations)
		if previous, ok := resourceSeen[key]; ok {
			if previous != rule.Action {
				return fmt.Errorf("approval rules for resource %q and operations %q disagree: %s and %s",
					rule.UID, sessionApprovalOperationsKey(rule.Operations), previous, rule.Action)
			}
			return fmt.Errorf("the approval rules list resource %q and operations %q more than once",
				rule.UID, sessionApprovalOperationsKey(rule.Operations))
		}
		resourceSeen[key] = rule.Action
	}
	return nil
}

// sessionApprovalOperationsKey names the operation set an approval rule
// covers, in a stable order, so two rules can be compared as the same rule.
func sessionApprovalOperationsKey(operations []appv1.ApprovalOperation) string {
	if len(operations) == 0 {
		return "*"
	}
	values := make([]string, 0, len(operations))
	for _, operation := range operations {
		values = append(values, string(operation))
	}
	sort.Strings(values)
	return strings.Join(values, ",")
}

func validSessionApprovalAction(action appv1.ApprovalAction) bool {
	switch action {
	case appv1.ApprovalActionAuto, appv1.ApprovalActionManual,
		appv1.ApprovalActionChangeRequest, appv1.ApprovalActionDeny,
		"Change", "Forbidden":
		return true
	default:
		return false
	}
}

func ValidateApprovalOperations(operations []appv1.ApprovalOperation) error {
	seen := make(map[appv1.ApprovalOperation]bool, len(operations))
	for _, operation := range operations {
		if strings.TrimSpace(string(operation)) == "" {
			return fmt.Errorf("an approval rule lists an empty operation")
		}
		if seen[operation] {
			return fmt.Errorf("an approval rule lists the operation %q more than once", operation)
		}
		seen[operation] = true
	}
	return nil
}
