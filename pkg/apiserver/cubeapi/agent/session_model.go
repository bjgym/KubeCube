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

package agent

import (
	"fmt"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	permscope "github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// sessionRequestMode resolves the mode a create request asks for. A new
// session may omit mode and state sandbox.enabled instead; a legacy request
// keeps naming mode directly.
func sessionRequestMode(spec appv1.AgentSessionSpec) appv1.SessionMode {
	if spec.Mode != "" {
		return spec.Mode
	}
	if spec.Sandbox.Enabled != nil {
		if *spec.Sandbox.Enabled {
			return appv1.SessionModeSandbox
		}
		return appv1.SessionModeReadOnly
	}
	return ""
}

// sessionNeedsExplicitScope reports whether a request carries one of the
// three-level fields that require scope semantics. Approval alone is not a
// scope: an old session may carry a modification policy and stay legacy.
func sessionNeedsExplicitScope(spec appv1.AgentSessionSpec) bool {
	return spec.Scope != nil ||
		spec.Selection != nil ||
		len(spec.Capabilities) > 0
}

// normalizedSessionSelection returns a copy of the API selection with the
// older "Inherit" spelling folded into All. The shared scope vocabulary names
// the inherited mode All, and a stored session should not depend on which
// spelling its creator used.
func normalizedSessionSelection(selection *appv1.SessionSelection) *appv1.SessionSelection {
	if selection == nil {
		return nil
	}
	copy := selection.DeepCopy()
	if copy.Mode == "Inherit" {
		copy.Mode = appv1.SessionSelectionModeAll
	}
	return copy
}

// canonicalResourceGroupScope is the scope one resource group session is
// bound to. The group's stored namespace is the pivot address, which is what
// the legacy groupRef records too.
func canonicalResourceGroupScope(group *appv1.ResourceGroup) appv1.SessionScope {
	if group == nil {
		return appv1.SessionScope{}
	}
	return appv1.SessionScope{
		Kind: appv1.SessionScopeKindResourceGroup,
		Ref: appv1.ScopeRef{
			Name:      group.Name,
			UID:       string(group.UID),
			Cluster:   group.Spec.Cluster,
			Namespace: group.Namespace,
		},
	}
}

// validateResourceGroupScope refuses a requested scope that names another
// group. An empty UID is filled from the resolved group by the caller; a UID
// that is present has to be the same identity.
func validateResourceGroupScope(requested *appv1.SessionScope, group *appv1.ResourceGroup, memberNamespace string) error {
	if requested == nil {
		return nil
	}
	if requested.Kind != "" && requested.Kind != appv1.SessionScopeKindResourceGroup {
		return fmt.Errorf("this route creates a resource-group session, and the request names scope kind %q", requested.Kind)
	}
	if group == nil {
		return fmt.Errorf("the request names no resource group")
	}
	if requested.Ref.Name != "" && requested.Ref.Name != group.Name {
		return fmt.Errorf("the request names group %q and the route names %q", requested.Ref.Name, group.Name)
	}
	if requested.Ref.UID != "" && requested.Ref.UID != string(group.UID) {
		return fmt.Errorf("the request names group UID %q and the group is %q", requested.Ref.UID, group.UID)
	}
	if requested.Ref.Cluster != "" && requested.Ref.Cluster != group.Spec.Cluster {
		return fmt.Errorf("the request names cluster %q and the group lives in %q", requested.Ref.Cluster, group.Spec.Cluster)
	}
	if requested.Ref.Namespace != "" && requested.Ref.Namespace != group.Namespace && requested.Ref.Namespace != memberNamespace {
		return fmt.Errorf("the request names namespace %q and the group lives in %q", requested.Ref.Namespace, group.Namespace)
	}
	return nil
}

// validateScopedSessionFields checks the parts of the three-level model that
// are not already an API enum. The webhook repeats these facts at admission;
// checking here answers a person with the request they wrote instead of an
// object the API server refused.
func validateScopedSessionFields(spec *appv1.AgentSessionSpec) error {
	if spec == nil {
		return nil
	}
	if err := mcp.ValidateGatewaySpec(spec); err != nil {
		return err
	}
	if err := validateSessionSelection(spec.Selection); err != nil {
		return err
	}
	if err := validateSessionCapabilities(spec.Capabilities); err != nil {
		return err
	}
	if err := validateSessionApprovalShape(spec.Approval); err != nil {
		return err
	}
	return nil
}

func validateSessionSelection(selection *appv1.SessionSelection) error {
	if selection == nil {
		return nil
	}
	switch selection.Mode {
	case "", appv1.SessionSelectionModeAll, "Inherit":
		return nil
	case appv1.SessionSelectionModeExplicit:
		if len(selection.Resources) == 0 {
			return fmt.Errorf("an explicit selection with no resource selects nothing; name at least one resource or use All")
		}
		seen := make(map[string]bool, len(selection.Resources))
		for i, resource := range selection.Resources {
			if resource.UID == "" || resource.Kind == "" || resource.Name == "" {
				return fmt.Errorf("selection resource %d has to name its kind, name and UID", i)
			}
			if seen[resource.UID] {
				return fmt.Errorf("the explicit selection lists UID %q more than once", resource.UID)
			}
			seen[resource.UID] = true
		}
		return nil
	case appv1.SessionSelectionModeDynamic:
		if len(selection.Kinds) == 0 && len(selection.MatchLabels) == 0 {
			return fmt.Errorf("a dynamic selection needs a kind or a label condition")
		}
		return nil
	default:
		return fmt.Errorf("the selection mode %q is not All, Explicit or Dynamic", selection.Mode)
	}
}

func validateSessionCapabilities(capabilities []appv1.SessionCapability) error {
	seen := make(map[appv1.SessionCapability]bool, len(capabilities))
	for _, capability := range capabilities {
		switch capability {
		case appv1.SessionCapabilityKubernetes, appv1.SessionCapabilityEnvironment,
			appv1.SessionCapabilityHelm, appv1.SessionCapabilitySandbox,
			appv1.SessionCapabilityDatabase, appv1.SessionCapabilityNetwork,
			appv1.SessionCapabilityPipeline:
		default:
			return fmt.Errorf("%q is not a capability this platform offers", capability)
		}
		if seen[capability] {
			return fmt.Errorf("the capability %q is listed more than once", capability)
		}
		seen[capability] = true
	}
	return nil
}

func validateSessionApprovalShape(approval *appv1.SessionApproval) error {
	if approval == nil {
		return nil
	}
	if approval.DefaultAction != "" && !validSessionApprovalAction(approval.DefaultAction) {
		return fmt.Errorf("the approval default action %q is not Auto, Manual, ChangeRequest or Deny", approval.DefaultAction)
	}
	kindSeen := make(map[string]appv1.ApprovalAction, len(approval.KindRules))
	for i, rule := range approval.KindRules {
		if rule.Kind == "" {
			return fmt.Errorf("approval kind rule %d names no kind", i)
		}
		if !validSessionApprovalAction(rule.Action) {
			return fmt.Errorf("approval kind rule for %q has the unknown action %q", rule.Kind, rule.Action)
		}
		if err := validateSessionApprovalOperations(rule.Operations); err != nil {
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
		if err := validateSessionApprovalOperations(rule.Operations); err != nil {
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

func validateSessionApprovalOperations(operations []appv1.ApprovalOperation) error {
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

// validateSpecTTL checks a session's own lifetime against the group's ceiling.
// A nil request is the platform default. The ceiling is the same one the
// legacy sandbox TTL was bounded by; an absent group leaves the platform cap.
func validateSpecTTL(ttl, groupMax *metav1.Duration) error {
	if ttl == nil {
		return nil
	}
	if ttl.Duration <= 0 {
		return fmt.Errorf("the session asks for a ttl that is not positive")
	}
	if groupMax != nil && groupMax.Duration > 0 && ttl.Duration > groupMax.Duration {
		return fmt.Errorf("the session asks to live for %s, and its group allows at most %s", ttl.Duration, groupMax.Duration)
	}
	if ttl.Duration > maxSessionTTL {
		return fmt.Errorf("the session asks to live for %s, and the platform allows at most %s", ttl.Duration, maxSessionTTL)
	}
	return nil
}

// defaultScopedSessionTools derives the tool allowlist a new scoped session
// gets when it does not name one. Session-control tools are always available;
// a capability-gated tool is offered only for a capability in the session's
// list and only when the scope level allows it. An empty capability list
// therefore selects session control alone rather than every tool.
func defaultScopedSessionTools(kind appv1.SessionScopeKind, capabilities []appv1.SessionCapability) []appv1.ToolName {
	granted := make(map[appv1.SessionCapability]bool, len(capabilities))
	for _, capability := range capabilities {
		granted[capability] = true
	}
	scopeKind := permscope.Kind(kind)
	out := make([]appv1.ToolName, 0, len(appv1.ToolNames()))
	for _, name := range appv1.ToolNames() {
		capability, known := permscope.ToolCapability(name)
		if !known {
			continue
		}
		if !permscope.ScopeAllowsTool(scopeKind, name) {
			continue
		}
		if capability != "" && !granted[appv1.SessionCapability(capability)] {
			continue
		}
		out = append(out, name)
	}
	return out
}

// sessionToolNames is the wire spelling of a tool list.
func sessionToolNames(tools []appv1.ToolName) []string {
	out := make([]string, 0, len(tools))
	for _, tool := range tools {
		out = append(out, string(tool))
	}
	sort.Strings(out)
	return out
}
