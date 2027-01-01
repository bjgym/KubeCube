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
	"context"
	replica "github.com/kubecube-io/kubecube/pkg/sandbox"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// sessionSummary is the session half of an effective-permission answer. It
// carries the configuration a reader needs to interpret the decisions and
// never a credential.
type sessionSummary struct {
	Namespace               string                        `json:"namespace,omitempty"`
	Name                    string                        `json:"name,omitempty"`
	UID                     string                        `json:"uid,omitempty"`
	Owner                   string                        `json:"owner,omitempty"`
	Client                  string                        `json:"client,omitempty"`
	Mode                    string                        `json:"mode,omitempty"`
	Phase                   string                        `json:"phase,omitempty"`
	Scope                   *appv1.SessionScope           `json:"scope,omitempty"`
	Selection               *appv1.SessionSelection       `json:"selection,omitempty"`
	Capabilities            []string                      `json:"capabilities,omitempty"`
	AgentEnvGateway         *appv1.AgentEnvGateway        `json:"agentEnvGateway,omitempty"`
	EnvironmentCapabilities []appv1.EnvironmentCapability `json:"environmentCapabilities,omitempty"`
	Tools                   []string                      `json:"tools,omitempty"`
	Approval                *appv1.SessionApproval        `json:"approval,omitempty"`
	TTL                     string                        `json:"ttl,omitempty"`
	ExpiresAt               *metav1.Time                  `json:"expiresAt,omitempty"`
}

// effectiveOperationDecision is one operation evaluated against one resource.
type effectiveOperationDecision struct {
	Operation string `json:"operation"`
	Tool      string `json:"tool,omitempty"`
	Outcome   string `json:"outcome"`
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason,omitempty"`
	Grant     string `json:"grant,omitempty"`
	GrantUID  string `json:"grantUID,omitempty"`
}

// effectiveResourceView is one resource and the operations the session may use
// on it now or through the named flow.
type effectiveResourceView struct {
	Namespace  string                       `json:"namespace,omitempty"`
	APIVersion string                       `json:"apiVersion"`
	Kind       string                       `json:"kind"`
	Name       string                       `json:"name"`
	UID        string                       `json:"uid,omitempty"`
	Operations []effectiveOperationDecision `json:"operations"`
}

// effectivePermissionPreview is the structured per-operation verdict a preview
// answers with. It is the same decision the resource rows are built from, so a
// reader never has to infer an outcome from a label or a tool name. The target
// identity is optional because an operation may be reported for a type without
// a concrete object.
type effectivePermissionPreview struct {
	Group      string               `json:"group"`
	APIVersion string               `json:"apiVersion,omitempty"`
	Kind       string               `json:"kind"`
	Operation  string               `json:"operation"`
	Outcome    string               `json:"outcome"`
	Reason     string               `json:"reason,omitempty"`
	UID        string               `json:"uid,omitempty"`
	Name       string               `json:"name,omitempty"`
	Action     appv1.ApprovalAction `json:"action,omitempty"`
}

// effectiveGroupPolicy is the group ceiling the session is read against. It is
// a statement of the policy, not of the objects, so it can be shown without
// reading the member cluster.
type effectiveGroupPolicy struct {
	Scope          appv1.Scope            `json:"scope,omitempty"`
	ReadPolicy     appv1.ReadPolicy       `json:"readPolicy,omitempty"`
	OperationLimit []appv1.OperationLimit `json:"operationLimits,omitempty"`
	TemplatePolicy appv1.TemplatePolicy   `json:"templatePolicy,omitempty"`
	MaxSessionTTL  *metav1.Duration       `json:"maxSessionTTL,omitempty"`
}

// effectivePermissionsView is what both the pre-create preview and the live
// effective-permission route answer with. It is produced by the same decision
// the handlers use, so a preview cannot promise something an execution will
// refuse.
type effectivePermissionsView struct {
	Replicas                []replica.Replica             `json:"replicas,omitempty"`
	Preview                 bool                          `json:"preview,omitempty"`
	Session                 sessionSummary                `json:"session"`
	Scope                   *appv1.SessionScope           `json:"scope,omitempty"`
	Selection               *appv1.SessionSelection       `json:"selection,omitempty"`
	Capabilities            []string                      `json:"capabilities,omitempty"`
	AgentEnvGateway         *appv1.AgentEnvGateway        `json:"agentEnvGateway,omitempty"`
	EnvironmentCapabilities []appv1.EnvironmentCapability `json:"environmentCapabilities,omitempty"`
	Tools                   []string                      `json:"tools"`
	Operations              []string                      `json:"operations,omitempty"`
	Approval                *appv1.SessionApproval        `json:"approval,omitempty"`
	GroupPolicy             *effectiveGroupPolicy         `json:"groupPolicy,omitempty"`
	Baseline                *permission.ScopeBaseline     `json:"baseline,omitempty"`
	Namespaces              []string                      `json:"namespaces,omitempty"`
	Resources               []effectiveResourceView       `json:"resources"`
	Permissions             []effectivePermissionPreview  `json:"permissions"`
	Truncated               bool                          `json:"truncated"`
	GeneratedAt             string                        `json:"generatedAt"`

	// evaluatedTargets keeps the live object targets computeEffectivePermissions
	// already evaluated, including labels and annotations, so a later preview
	// decision can reuse the same facts instead of a label-less identity.
	evaluatedTargets map[string]permission.Target
}

// sessionSummaryOf builds the non-secret summary of one session.
func sessionSummaryOf(session *appv1.AgentSession) sessionSummary {
	if session == nil {
		return sessionSummary{}
	}
	mode := appv1.SessionModeReadOnly
	if session.WantsSandbox() {
		mode = appv1.SessionModeSandbox
	}
	summary := sessionSummary{
		Namespace:               session.Namespace,
		Name:                    session.Name,
		UID:                     string(session.UID),
		Owner:                   session.Spec.Owner.User,
		Client:                  session.Spec.Owner.Client,
		Mode:                    string(mode),
		Phase:                   string(session.Status.Phase),
		Scope:                   session.Spec.Scope.DeepCopy(),
		Selection:               session.Spec.Selection.DeepCopy(),
		Approval:                session.Spec.Approval.DeepCopy(),
		ExpiresAt:               session.Status.ExpiresAt.DeepCopy(),
		Capabilities:            sessionCapabilityNames(session.Spec.Capabilities),
		AgentEnvGateway:         session.Spec.AgentEnvGateway.DeepCopy(),
		EnvironmentCapabilities: append([]appv1.EnvironmentCapability(nil), session.Spec.EnvironmentCapabilities...),
		Tools:                   sessionToolNames(session.Spec.Tools),
	}
	if session.Spec.TTL != nil {
		summary.TTL = session.Spec.TTL.Duration.String()
	}
	return summary
}

func sessionCapabilityNames(capabilities []appv1.SessionCapability) []string {
	out := make([]string, 0, len(capabilities))
	for _, capability := range capabilities {
		out = append(out, string(capability))
	}
	return out
}

// candidateOperations is the operation set a session can exercise. It is
// derived from the tool allowlist and keeps the session-control tools out,
// because they have no object-level decision.
func candidateOperations(session *appv1.AgentSession) []appv1.PermissionOperation {
	if session == nil {
		return nil
	}
	seen := make(map[appv1.PermissionOperation]bool)
	for _, tool := range session.Spec.Tools {
		operation, ok := permission.OperationForTool(tool)
		if !ok {
			continue
		}
		seen[operation] = true
	}
	out := make([]appv1.PermissionOperation, 0, len(seen))
	for operation := range seen {
		out = append(out, operation)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// computeEffectivePermissions evaluates the same resolver the handlers use for
// every candidate operation against every member the scope holds. A resource
// with no reachable operation is omitted, which is what makes an explicit
// selection hide the rest of the group rather than only annotate it.
func computeEffectivePermissions(
	ctx context.Context,
	session *appv1.AgentSession,
	group *appv1.ResourceGroup,
	resolver permission.Resolver,
	objects []*unstructured.Unstructured,
) effectivePermissionsView {
	if session.WantsSandbox() {
		session = session.DeepCopy()
		session.Spec.Approval = nil
		tools := session.Spec.Tools
		session.Spec.Tools = nil
		for _, t := range tools {
			if mcp.SandboxToolAllowed(t, mcp.SandboxExternalRead(&session.Spec)) {
				session.Spec.Tools = append(session.Spec.Tools, t)
			}
		}
	}
	view := effectivePermissionsView{
		Session:                 sessionSummaryOf(session),
		Scope:                   session.Spec.Scope.DeepCopy(),
		Selection:               session.Spec.Selection.DeepCopy(),
		Approval:                session.Spec.Approval.DeepCopy(),
		Tools:                   sessionToolNames(session.Spec.Tools),
		Capabilities:            sessionCapabilityNames(session.Spec.Capabilities),
		AgentEnvGateway:         session.Spec.AgentEnvGateway.DeepCopy(),
		EnvironmentCapabilities: append([]appv1.EnvironmentCapability(nil), session.Spec.EnvironmentCapabilities...),
		Resources:               make([]effectiveResourceView, 0),
		Permissions:             make([]effectivePermissionPreview, 0),
		GeneratedAt:             time.Now().UTC().Format(time.RFC3339),
		evaluatedTargets:        make(map[string]permission.Target),
	}
	// Keep session.tools as the requested set and tools as the effective catalogue.
	view.Tools = mcp.PreviewTools(session, group, view.Tools)
	for _, operation := range candidateOperations(session) {
		view.Operations = append(view.Operations, string(operation))
	}

	if set, ok := resolver.(permission.Set); ok {
		view.Namespaces = set.ScopeNamespaces()
		if set.ControlPlaneScope() {
			baseline := set.ReadBaseline()
			view.Baseline = &baseline
		}
	}

	if group != nil {
		view.GroupPolicy = &effectiveGroupPolicy{
			Scope:          *group.Spec.Scope.DeepCopy(),
			ReadPolicy:     *group.Spec.ReadPolicy.DeepCopy(),
			OperationLimit: append([]appv1.OperationLimit(nil), group.Spec.OperationLimits...),
			TemplatePolicy: *group.Spec.TemplatePolicy.DeepCopy(),
			MaxSessionTTL:  group.Spec.Agent.MaxSessionTTL.DeepCopy(),
		}
	}

	groupUID := session.ScopeUID()
	if groupUID == "" && group != nil {
		groupUID = string(group.UID)
	}
	inventory := resourcegroup.TakeInventory(objects, groupUID)
	objectsByRef := make(map[resourcegroup.Ref]*unstructured.Unstructured, len(objects))
	for _, object := range objects {
		if object != nil {
			objectsByRef[resourcegroup.RefOf(object)] = object
		}
	}

	operations := candidateOperations(session)
	const maxEffectiveResources = 500
	for _, member := range inventory.Members() {
		object := objectsByRef[member]
		if object == nil {
			continue
		}
		target := permission.Target{
			Cluster:         sessionScopeCluster(session),
			Namespace:       object.GetNamespace(),
			UID:             string(object.GetUID()),
			GVK:             object.GroupVersionKind(),
			Name:            object.GetName(),
			ResourceVersion: object.GetResourceVersion(),
			Labels:          object.GetLabels(),
			Annotations:     object.GetAnnotations(),
		}
		if session.WantsSandbox() && !selectedExternal(session, target) {
			continue
		}
		view.evaluatedTargets[previewTargetKey(target)] = target
		decisions := make([]effectiveOperationDecision, 0, len(operations))
		reachable := false
		for _, operation := range operations {
			decision := resolver.DecideOperation(ctx, operation, target)
			outcome := decisionOutcome(decision)
			item := effectiveOperationDecision{
				Operation: string(operation),
				Outcome:   string(outcome),
				Allowed:   decision.Allowed,
				Reason:    decision.Reason,
				Grant:     decision.Grant,
				GrantUID:  decision.GrantUID,
			}
			if tool, ok := sessionToolForOperation(operation, session); ok {
				item.Tool = string(tool)
			}
			if outcome == permission.OutcomeAllowed || outcome == permission.OutcomeApprovalRequired ||
				outcome == permission.OutcomeChangeRequired {
				reachable = true
			}
			decisions = append(decisions, item)

		}
		if !reachable {
			continue
		}
		view.Resources = append(view.Resources, effectiveResourceView{
			Namespace:  target.Namespace,
			APIVersion: target.GVK.GroupVersion().String(),
			Kind:       target.GVK.Kind,
			Name:       target.Name,
			UID:        target.UID,
			Operations: decisions,
		})
		if len(view.Resources) >= maxEffectiveResources {
			view.Truncated = true
			break
		}
	}

	return view
}

// sessionToolForOperation names the session tool that carries one operation,
// when the session has one.
func sessionToolForOperation(operation appv1.PermissionOperation, session *appv1.AgentSession) (appv1.ToolName, bool) {
	for _, tool := range session.Spec.Tools {
		if mapped, ok := permission.OperationForTool(tool); ok && mapped == operation {
			return tool, true
		}
	}
	return "", false
}

// decisionOutcome reads the unified outcome of one decision, filling it for a
// resolver that only set Allowed or Hint.
func decisionOutcome(decision permission.Decision) permission.Outcome {
	if decision.Outcome != "" {
		return decision.Outcome
	}
	if decision.Allowed {
		return permission.OutcomeAllowed
	}
	if decision.Hint {
		return permission.OutcomePermissionRequired
	}
	return permission.OutcomeDenied
}

func (view *effectivePermissionsView) previewOperations(ctx context.Context, s *appv1.AgentSession, group *appv1.ResourceGroup, resolver permission.Resolver, rows []appv1.SessionKindPermission) {
	p := s.Spec.Permissions
	rows, versions := view.permissionRowsWithVersions(s, group, rows)
	if len(rows) == 0 && p == nil {
		return
	}
	policies, err := loadModificationPolicies(ctx)
	if err != nil {
		view.Truncated = true
		return
	}
	sc, _ := s.EffectiveScope()
	constraints := modification.ApprovalConstraints{Session: effectiveSessionApproval(s)}
	if group != nil {
		constraints.GroupLimits = group.Spec.OperationLimits
	}
	fixed, pinned := mcp.FixedEnvironment(s.Spec.Selection)
	pinned = pinned && sc.Kind != appv1.SessionScopeKindResourceGroup
	var selected []appv1.TargetObject
	if s.Spec.Selection != nil && s.Spec.Selection.Mode == appv1.SessionSelectionModeExplicit {
		selected = s.Spec.Selection.Resources
	}
	kindVersion := func(group, kind string) string {
		return versions[group+"\x00"+kind]
	}
	targetScopes := map[string]struct {
		scope modificationTargetScope
		known bool
	}{}
	targetScopeOf := func(t modification.ApprovalTarget) (modificationTargetScope, bool) {
		if t.Namespace == "" {
			return modificationTargetScope{}, false
		}
		cluster := t.Cluster
		if cluster == "" {
			cluster = sc.Ref.Cluster
		}
		key := cluster + "\x00" + t.Namespace
		if cached, ok := targetScopes[key]; ok {
			return cached.scope, cached.known
		}
		scope, err := memberScope(ctx, cluster, t.Namespace)
		known := err == nil
		targetScopes[key] = struct {
			scope modificationTargetScope
			known bool
		}{scope: scope, known: known}
		return scope, known
	}
	scopedPolicies := false
	for i := range policies {
		switch policies[i].Spec.Scope {
		case appv1.ModificationPolicyScopeTenant, appv1.ModificationPolicyScopeProject:
			scopedPolicies = true
		}
	}
	resolveFor := func(t modification.ApprovalTarget) (modification.PolicyResolution, []appv1.ResourceApprovalRule, bool) {
		match := modification.PolicyMatch{Owner: s.Spec.Owner.User, SessionUID: string(s.UID)}
		scope, known := targetScopeOf(t)
		if known {
			match.Tenant = scope.Tenant
			match.Project = scope.Project
		}
		resolution := modification.ResolvePolicies(policies, match)
		var exceptions []appv1.ResourceApprovalRule
		if rules := s.Spec.Approval; rules != nil {
			exceptions = append(exceptions, rules.ResourceRules...)
		}
		for i := range policies {
			if modification.Matches(&policies[i], match) {
				exceptions = append(exceptions, policies[i].Spec.ResourceRules...)
			}
		}
		return resolution, exceptions, known
	}
	needsTarget := func(t modification.ApprovalTarget, op appv1.ApprovalOperation, exceptions []appv1.ResourceApprovalRule) bool {
		for _, rule := range exceptions {
			if rule.Kind != "" && !previewRuleKindMatches(rule.Kind, t.Kind, t.APIVersion) {
				continue
			}
			if rule.APIVersion != "" && t.APIVersion != "" && rule.APIVersion != t.APIVersion {
				continue
			}
			if modification.OperationListMatches(rule.Operations, op) {
				return true
			}
		}
		return false
	}

	enabled := make(map[[3]string]bool)
	for _, tool := range view.Tools {
		g, kind, op := mcp.EnvironmentToolPermission(tool)
		enabled[[3]string{g, kind, op}] = true
	}
	readAccess, readAccessErr := memberAccessForRead(sessionScopeCluster(s), s.Spec.Owner.User, string(s.UID))
	basicView := readAccessErr == nil && readAccess != nil && readAccess.readAsOwner(s)
	seen := map[[8]string]bool{}
	add := func(g, kind, raw string, t modification.ApprovalTarget) {
		key := [8]string{g, kind, raw, t.Cluster, t.Namespace, t.Name, t.UID, t.APIVersion}
		if seen[key] {
			return
		}
		if len(view.Permissions) >= 500 {
			view.Truncated = true
			return
		}
		seen[key] = true
		row := effectivePermissionPreview{Group: g, APIVersion: t.APIVersion, Kind: kind, Operation: raw, UID: t.UID, Name: t.Name, Outcome: "PermissionRequired"}
		ok, _ := scope.SessionOperationAllowed(p, t.Cluster, g, kind, t.Namespace, t.Name, t.UID, raw)
		op := appv1.ApprovalOperation(raw)
		if cap, known := scope.EnvironmentCapabilityForTool(raw); known && g == appv1.GroupVersion.Group && kind == "AgentEnvironment" {
			if mapped, found := scope.ApprovalOperationForEnvironmentCapability(cap); found {
				op = mapped
			} else if modification.IsDirectTool(appv1.ToolName(raw)) {
				op = appv1.ApprovalOperationUpdate
			}
		}
		read := permission.IsReadOperation(appv1.PermissionOperation(raw))
		if s.WantsSandbox() && (!read || !mcp.SandboxExternalRead(&s.Spec)) {
			return
		}
		var requestTools []appv1.ToolName
		hasTool, otherTool := false, false
		for _, name := range view.Tools {
			tool := appv1.ToolName(name)
			if !previewToolApplicable(tool, g, kind, raw, op) {
				continue
			}
			hasTool = true
			if modification.IsRequestTool(tool) {
				requestTools = append(requestTools, tool)
			} else {
				otherTool = true
			}
		}
		native := g == "agentenv.kubecube.io" && (kind == "ProjectRepo" || kind == "PipelineRun" || kind == "ApplicationEnvironment" || kind == "ApplicationBlueprint") || g == appv1.GroupVersion.Group && kind == "AgentEnvironment"
		helmRelease := g == "helm.sh" && kind == "HelmRelease"
		if !ok {
			row.Outcome, row.Action = "Denied", appv1.ApprovalActionDeny
		} else if native && !enabled[[3]string{g, kind, raw}] {
			row.Outcome, row.Reason = "Denied", "tool-unavailable"
		} else if native && (read || scope.IsEnvironmentTool(raw) && !modification.IsDirectTool(appv1.ToolName(raw))) {
			row.Reason = "target-required"
		} else if helmRelease && raw == "install" {
			row.Outcome, row.Action, row.Reason = "Denied", appv1.ApprovalActionDeny, "helm-install-disabled"
		} else if !hasTool && !native && !helmRelease && helmCapabilityListed(*s) && !s.WantsSandbox() && (raw == "get" || raw == "list" || raw == "create" || raw == "update" || raw == "delete" || raw == "set_image" || raw == "scale" || raw == "restart") {
			row.Reason = "target-required"
		} else if !hasTool && (helmRelease || read || toolForModificationOperation(op) != "") && !native {
			row.Outcome, row.Reason = "Denied", "tool-unavailable"
		} else {
			// Only concrete Kubernetes targets can establish a grant and a group ceiling.
			manual, checked := false, false
			if !native && !helmRelease && (read || raw == "exec" || raw == "create" || raw == "update" || raw == "delete") {
				operation := appv1.PermissionOperation(raw)
				if raw == "update" || raw == "create" {
					operation = appv1.OperationApply
				}
				if t.UID == "" {
					row.Reason = "target-required"
					if raw == "create" && len(selected) > 0 {
						row.Outcome, row.Reason = "Denied", "outside explicit selection"
					}
					view.Permissions = append(view.Permissions, row)
					return
				}
				target, found := view.permissionTargetFor(ctx, t, readAccess)
				if !found {
					row.Reason = "target-required"
					view.Permissions = append(view.Permissions, row)
					return
				}
				target.BasicView = basicView
				if applyPreviewDecision(resolver.DecideOperation(ctx, operation, target), &row) || read {
					view.Permissions = append(view.Permissions, row)
					return
				}
				manual = row.Outcome == "ApprovalRequired"
				// A workload update can also change scale, images or restart annotations.
				checked = raw != "update" || !workloadKind(t.APIVersion, kind)
			}
			if helmRelease {
				if raw == "chart_versions" {
					row.Reason = "target-required"
					view.Permissions = append(view.Permissions, row)
					return
				}
				t.APIVersion = "helm.sh/v3"
				if group != nil {
					t.Namespace, _ = helmGroupNamespace(group)
				}
			}
			resolution, exceptions, knownScope := resolveFor(t)
			if t.UID == "" && needsTarget(t, op, exceptions) || !knownScope && scopedPolicies {
				row.Outcome, row.Reason = "PermissionRequired", "target-required"
			} else {
				constraints.Default = resolution.InheritedAction(t, op)
				constraints.SessionForbidden = previewSessionForbidden(requestTools, otherTool, resolution)
				decision := modification.DecideApproval(constraints, t, op)
				if manual && decision.Action == appv1.ApprovalActionAuto {
					decision.Action, decision.Reason = appv1.ApprovalActionManual, row.Reason
				}
				row.Action, row.Reason = decision.Action, decision.Reason
				switch decision.Action {
				case appv1.ApprovalActionAuto:
					row.Outcome = "Allowed"
					if !checked {
						row.Outcome, row.Action, row.Reason = "PermissionRequired", "", "target-required"
					}
				case appv1.ApprovalActionDeny:
					row.Outcome = "Denied"
				case appv1.ApprovalActionManual:
					row.Outcome = "ApprovalRequired"
				case appv1.ApprovalActionChangeRequest:
					row.Outcome = "ChangeRequired"
				}
			}
		}
		view.Permissions = append(view.Permissions, row)
	}
	for _, k := range rows {
		for _, op := range k.Operations {
			target := modification.ApprovalTarget{Cluster: sc.Ref.Cluster, Kind: k.Kind, APIVersion: kindVersion(k.Group, k.Kind)}
			if pinned && k.Kind == "ApplicationEnvironment" && k.Group == "agentenv.kubecube.io" {
				target.APIVersion, target.Namespace, target.Name, target.UID = businessAPI, s.Namespace, fixed.Name, "ApplicationEnvironment/"+fixed.Name
			}
			// An explicit object can match UID rules that a kind-only target cannot.
			matched := false
			if op != "create" && op != "list" && target.UID == "" {
				for _, object := range selected {
					gv, err := schema.ParseGroupVersion(object.APIVersion)
					if err != nil || gv.Group != k.Group || object.Kind != k.Kind || object.UID == "" {
						continue
					}
					target.APIVersion, target.Namespace, target.Name, target.UID = object.APIVersion, object.Namespace, object.Name, object.UID
					add(k.Group, k.Kind, op, target)
					matched = true
				}
			}
			if !matched {
				add(k.Group, k.Kind, op, target)
			}
		}
	}
	if p != nil {
		for _, rules := range [][]appv1.SessionObjectPermission{p.Additions, p.Restrictions} {
			for _, r := range rules {
				t := r.Target
				gv, err := schema.ParseGroupVersion(t.APIVersion)
				if err != nil {
					continue
				}
				for _, op := range r.Operations {
					add(gv.Group, t.Kind, op, modification.ApprovalTarget{Cluster: r.Cluster, Kind: t.Kind, Namespace: t.Namespace, APIVersion: t.APIVersion, Name: t.Name, UID: t.UID})
				}
			}
		}
	}
}

// permissionRowsWithVersions returns the candidate rows together with the real
// API version each discovered (or explicitly selected) type carries. Callers
// use the map instead of guessing a version from the group name.
func (view *effectivePermissionsView) permissionRowsWithVersions(s *appv1.AgentSession, group *appv1.ResourceGroup, requested []appv1.SessionKindPermission) ([]appv1.SessionKindPermission, map[string]string) {
	versions := map[string]string{}
	kindKey := func(group, kind string) string { return group + "\x00" + kind }
	if s.Spec.AgentEnvGateway != nil {
		return requested, versions
	}
	var rows []appv1.SessionKindPermission
	seen := map[[3]string]bool{}
	add := func(g, k string, ops ...string) {
		var names []string
		for _, op := range ops {
			if g == "helm.sh" && k == "HelmRelease" && op != "chart_versions" {
				continue
			}
			if g == appv1.GroupVersion.Group && k == resourcegroup.AnchorKind && op == "update" {
				continue
			}
			key := [3]string{g, k, op}
			if seen[key] {
				continue
			}
			if len(seen) >= 500 {
				view.Truncated = true
				break
			}
			seen[key] = true
			names = append(names, op)
		}
		if len(names) > 0 {
			rows = append(rows, appv1.SessionKindPermission{Group: g, Kind: k, Operations: names})
		}
	}
	// A resource-group preview rebuilds its candidates from the configured
	// tools, the saved permission table and the same restricted discovery as
	// the live effective-permission answer. It must not accept the wizard's
	// requested general-type list as a route to re-inject a disabled type.
	if group == nil {
		for _, row := range requested {
			add(row.Group, row.Kind, row.Operations...)
		}
	}
	if p := s.Spec.Permissions; p != nil && p.Operations != nil {
		for _, row := range *p.Operations {
			add(row.Group, row.Kind, row.Operations...)
		}
	}
	if s.Spec.Selection != nil && s.Spec.Selection.Mode == appv1.SessionSelectionModeExplicit {
		for _, object := range s.Spec.Selection.Resources {
			if object.APIVersion == "" || object.Kind == "" {
				continue
			}
			gv, err := schema.ParseGroupVersion(object.APIVersion)
			if err != nil {
				continue
			}
			versions[kindKey(gv.Group, object.Kind)] = object.APIVersion
		}
	}
	verbs := []string{"create", "update", "delete", "get", "list"}
	ordinary := verbs
	kubernetes := false
	for _, cap := range s.Spec.Capabilities {
		switch cap {
		case appv1.SessionCapabilityKubernetes, appv1.SessionCapabilitySandbox:
			kubernetes = true
		case appv1.SessionCapabilityHelm:
			if group != nil && !s.WantsSandbox() {
				for _, b := range group.Spec.HelmBindings {
					for _, r := range b.Resources {
						gv, err := schema.ParseGroupVersion(r.APIVersion)
						if err != nil {
							continue
						}
						versions[kindKey(gv.Group, r.Kind)] = r.APIVersion
						add(gv.Group, r.Kind, verbs...)
						if workloadKind(r.APIVersion, r.Kind) {
							add(gv.Group, r.Kind, "scale", "set_image", "restart")
						}
					}
				}
			}
		case appv1.SessionCapabilityEnvironment:
			g, k := appv1.GroupVersion.Group, resourcegroup.AnchorKind
			add(g, k, "get", "list")
			if group == nil {
				add(g, k, "create")
			}
			for _, tool := range mcp.EnvironmentToolNames() {
				if !strings.HasPrefix(tool, "verification_") {
					add(g, k, mcp.EnvironmentSessionOperation(nil, tool))
				}
			}
		}
	}
	for _, name := range s.Spec.Tools {
		if g, k, _ := mcp.EnvironmentToolPermission(string(name)); g == "agentenv.kubecube.io" {
			if k == "PipelineRun" {
				add(g, k, "get", "logs", "update")
			} else {
				add(g, k, verbs...)
			}
		}
		switch name {
		case appv1.ToolGetEvents, appv1.ToolRenderMember, appv1.ToolValidateChange:
			if op, ok := permission.OperationForTool(name); ok {
				ordinary = append(ordinary, string(op))
			}
		case appv1.ToolListChartVersions:
			add("helm.sh", "HelmRelease", "chart_versions")
		}
	}
	// Both the POST preview and the GET effective answer discover against the
	// same restricted resource set. A missing or partial discovery is flagged
	// so neither path can present an incomplete candidate list as complete.
	if kubernetes {
		if group == nil {
			group = &appv1.ResourceGroup{}
		}
		access, err := memberAccessForRead(sessionScopeCluster(s), s.Spec.Owner.User, string(s.UID))
		if err != nil || access.discovery == nil {
			view.Truncated = true
			return rows, versions
		}
		lists, err := access.discovery.ServerPreferredNamespacedResources()
		if err != nil || len(lists) == 0 {
			view.Truncated = true
		}
		kinds, _ := permissionOptionResources(lists, group, nil)
		for _, res := range kinds {
			key := kindKey(res.gvr.Group, res.kind)
			if versions[key] == "" {
				versions[key] = res.gvr.GroupVersion().String()
			}
		}
		kindSet, narrowed := previewSelectionKindSet(s)
		allowedKinds := map[schema.GroupKind]bool{}
		for _, res := range kinds {
			if res.kind == "AgentEnvironment" && res.gvr.Group == appv1.GroupVersion.Group {
				continue
			}
			gk := schema.GroupKind{Group: res.gvr.Group, Kind: res.kind}
			if narrowed && !kindSet[gk] {
				continue
			}
			allowedKinds[gk] = true
			add(res.gvr.Group, res.kind, ordinary...)
		}
		for _, special := range []struct {
			group, kind string
			operations  []string
		}{
			{"", "Pod", []string{"exec", "logs"}},
			{"apps", "Deployment", []string{"scale", "restart", "set_image"}},
			{"apps", "StatefulSet", []string{"scale", "restart", "set_image"}},
			{"apps", "DaemonSet", []string{"restart", "set_image"}},
		} {
			if !allowedKinds[schema.GroupKind{Group: special.group, Kind: special.kind}] {
				continue
			}
			add(special.group, special.kind, special.operations...)
		}
	}
	return rows, versions
}

// previewSelectionKindSet returns the explicit or dynamic kinds a session
// narrows its discovery candidates to. A label-only dynamic selection cannot
// narrow by kind, so it returns false and leaves the discovered set intact.
func previewSelectionKindSet(s *appv1.AgentSession) (map[schema.GroupKind]bool, bool) {
	if s == nil || s.Spec.Selection == nil {
		return nil, false
	}
	selection := s.Spec.Selection
	switch selection.Mode {
	case appv1.SessionSelectionModeExplicit:
		if len(selection.Resources) == 0 {
			return nil, false
		}
		set := make(map[schema.GroupKind]bool, len(selection.Resources))
		for _, object := range selection.Resources {
			if object.APIVersion == "" || object.Kind == "" {
				return nil, false
			}
			gvk, err := permission.ParseKind(object.APIVersion + "/" + object.Kind)
			if err != nil {
				return nil, false
			}
			set[gvk.GroupKind()] = true
		}
		return set, len(set) > 0
	case appv1.SessionSelectionModeDynamic:
		if len(selection.Kinds) == 0 {
			return nil, false
		}
		gvks, err := permission.ParseKinds(selection.Kinds)
		if err != nil || len(gvks) == 0 {
			return nil, false
		}
		set := make(map[schema.GroupKind]bool, len(gvks))
		for _, gvk := range gvks {
			set[gvk.GroupKind()] = true
		}
		return set, true
	default:
		return nil, false
	}
}

// previewRuleKindMatches accepts a bare kind or the qualified
// apiVersion/Kind spelling a kind approval rule may already carry.
func previewRuleKindMatches(ruleKind, kind, apiVersion string) bool {
	trimmed := strings.TrimSpace(ruleKind)
	if trimmed == "" {
		return false
	}
	if trimmed == kind {
		return true
	}
	return apiVersion != "" && trimmed == apiVersion+"/"+kind
}

func previewToolApplicable(tool appv1.ToolName, group, kind, raw string, op appv1.ApprovalOperation) bool {
	switch tool {
	case appv1.ToolHelmInstall:
		return group == "helm.sh" && kind == "HelmRelease" && raw == "install"
	case appv1.ToolHelmUpgrade:
		return group == "helm.sh" && kind == "HelmRelease" && raw == "upgrade"
	case appv1.ToolHelmRollback:
		return group == "helm.sh" && kind == "HelmRelease" && raw == "rollback"
	case appv1.ToolHelmUninstall:
		return group == "helm.sh" && kind == "HelmRelease" && raw == "uninstall"
	case appv1.ToolPodExec, appv1.ToolGetLogs:
		if group != "" || kind != "Pod" {
			return false
		}
	case appv1.ToolListChartVersions:
		if group != "helm.sh" || kind != "HelmRelease" {
			return false
		}
	}
	if kinds, ok := modification.KindsFor(tool); ok {
		if group != "apps" || !slices.Contains(kinds, kind) {
			return false
		}
	}
	mapped, ok := modification.ApprovalOperationForTool(tool)
	if !ok {
		readOp, found := permission.OperationForTool(tool)
		return found && string(readOp) == raw
	}
	return previewToolOperationMatches(mapped, op)
}

func previewToolOperationMatches(mapped, op appv1.ApprovalOperation) bool {
	return mapped == op || (mapped == appv1.ApprovalOperationApply &&
		(op == appv1.ApprovalOperationCreate || op == appv1.ApprovalOperationUpdate))
}

func previewSessionForbidden(requestTools []appv1.ToolName, hasOtherTool bool, resolution modification.PolicyResolution) bool {
	if len(requestTools) == 0 || hasOtherTool {
		return false
	}
	for _, tool := range requestTools {
		if modification.AllowedTool(tool, resolution) {
			return false
		}
	}
	return true
}

func previewTargetKey(t permission.Target) string {
	return strings.Join([]string{
		t.Cluster, t.Namespace, t.GVK.Group, t.GVK.Version, t.GVK.Kind, t.Name, t.UID,
	}, "\x00")
}

func (view *effectivePermissionsView) permissionTargetFor(ctx context.Context, t modification.ApprovalTarget, access *memberAccess) (permission.Target, bool) {
	gv, err := schema.ParseGroupVersion(t.APIVersion)
	if err != nil {
		return permission.Target{}, false
	}
	target := permission.Target{
		Cluster: t.Cluster, Namespace: t.Namespace, Name: t.Name, UID: t.UID,
		GVK: gv.WithKind(t.Kind),
	}
	if evaluated, ok := view.evaluatedTargets[previewTargetKey(target)]; ok {
		return evaluated, true
	}
	if access == nil || access.dynamic == nil || t.Cluster != access.cluster || !slices.Contains(view.Namespaces, t.Namespace) {
		return permission.Target{}, false
	}
	_, gvr, err := access.resolve(t.APIVersion, t.Kind)
	if err != nil {
		return permission.Target{}, false
	}
	obj, err := access.dynamic.Resource(gvr).Namespace(t.Namespace).Get(ctx, t.Name, metav1.GetOptions{})
	if err != nil || string(obj.GetUID()) != t.UID || obj.GetDeletionTimestamp() != nil {
		return permission.Target{}, false
	}
	target.Labels, target.Annotations, target.ResourceVersion = obj.GetLabels(), obj.GetAnnotations(), obj.GetResourceVersion()
	view.evaluatedTargets[previewTargetKey(target)] = target
	return target, true
}

// A manual ceiling still allows a stricter approval policy to refuse the call.
func applyPreviewDecision(decision permission.Decision, row *effectivePermissionPreview) bool {
	outcome := decisionOutcome(decision)
	row.Outcome, row.Reason = string(outcome), decision.Reason
	switch outcome {
	case permission.OutcomePermissionRequired, permission.OutcomeDenied, permission.OutcomeChangeRequired:
		if outcome == permission.OutcomeDenied {
			row.Action = appv1.ApprovalActionDeny
		} else if outcome == permission.OutcomeChangeRequired {
			row.Action = appv1.ApprovalActionChangeRequest
		}
		return true
	default:
		return false
	}
}
