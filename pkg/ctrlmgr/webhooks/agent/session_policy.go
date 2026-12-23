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
	"fmt"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// maxSessionLifetime mirrors the platform's hard ceiling on a session and on
// its sandbox, independent of what a resource group asks for.
const maxSessionLifetime = 24 * time.Hour

func validApprovalAction(action appv1.ApprovalAction) bool {
	switch action {
	case appv1.ApprovalActionAuto, appv1.ApprovalActionManual, appv1.ApprovalActionChangeRequest, appv1.ApprovalActionDeny, "Change", "Forbidden":
		return true
	default:
		return false
	}
}

func validSessionScopeKind(kind appv1.SessionScopeKind) bool {
	switch kind {
	case appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject, appv1.SessionScopeKindResourceGroup:
		return true
	default:
		return false
	}
}

func validateSessionScopeValue(scope appv1.SessionScope) error {
	if !validSessionScopeKind(scope.Kind) {
		return fmt.Errorf("the session scope kind %q is not Tenant, Project or ResourceGroup", scope.Kind)
	}
	if scope.Ref.Name == "" || scope.Ref.UID == "" {
		return fmt.Errorf("a session scope names its object by name and UID")
	}
	if scope.Kind == appv1.SessionScopeKindResourceGroup && (scope.Ref.Cluster == "" || scope.Ref.Namespace == "") {
		return fmt.Errorf("a resource-group session scope has to name the group's cluster and namespace")
	}
	return nil
}

func validateSessionScope(session *appv1.AgentSession) error {
	scope, explicit := session.EffectiveScope()
	if !explicit {
		if session.Spec.GroupRef.UID == "" || session.Spec.GroupRef.Namespace == "" || session.Spec.GroupRef.Cluster == "" {
			return fmt.Errorf("a session has to name its group by UID, namespace and cluster, or carry an explicit scope")
		}
		return nil
	}
	if err := validateSessionScopeValue(scope); err != nil {
		return err
	}
	// A session that carries both forms must agree: the legacy groupRef is a
	// read path for old clients, not a second scope they may point elsewhere.
	if session.Spec.GroupRef.UID != "" {
		if scope.Kind != appv1.SessionScopeKindResourceGroup {
			return fmt.Errorf("a session with a groupRef has a ResourceGroup scope, not %q", scope.Kind)
		}
		if scope.Ref.UID != session.Spec.GroupRef.UID || scope.Ref.Name != session.Spec.GroupRef.Name ||
			scope.Ref.Cluster != session.Spec.GroupRef.Cluster || scope.Ref.Namespace != session.Spec.GroupRef.Namespace {
			return fmt.Errorf("the session's scope and legacy groupRef name different groups")
		}
	}
	return nil
}

func validateSessionScopeUpdate(old, current *appv1.AgentSession) error {
	oldScope, _ := old.EffectiveScope()
	newScope, _ := current.EffectiveScope()
	if oldScope.Kind != newScope.Kind || oldScope.Ref.UID != newScope.Ref.UID {
		return fmt.Errorf("a session's scope cannot change: it is (%s, %s) and this update makes it (%s, %s)",
			oldScope.Kind, oldScope.Ref.UID, newScope.Kind, newScope.Ref.UID)
	}
	if old.Spec.GroupRef.UID != current.Spec.GroupRef.UID {
		return fmt.Errorf("a session is scoped to one group for its life")
	}
	return nil
}

func validateSessionSelection(selection *appv1.SessionSelection) error {
	if selection == nil {
		return nil
	}
	mode := selection.Mode
	if mode == "" {
		mode = appv1.SessionSelectionModeAll
	}
	switch mode {
	case appv1.SessionSelectionModeAll, "Inherit":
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
		case appv1.SessionCapabilityKubernetes, appv1.SessionCapabilityEnvironment, appv1.SessionCapabilityHelm,
			appv1.SessionCapabilitySandbox, appv1.SessionCapabilityDatabase, appv1.SessionCapabilityNetwork,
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

func validateEnvironmentCapabilities(capabilities []appv1.EnvironmentCapability, label string) error {
	seen := make(map[appv1.EnvironmentCapability]bool, len(capabilities))
	for _, capability := range capabilities {
		switch capability {
		case appv1.EnvironmentCapabilityStatus, appv1.EnvironmentCapabilityAccess,
			appv1.EnvironmentCapabilityFileRead, appv1.EnvironmentCapabilityFileWrite,
			appv1.EnvironmentCapabilityShell, appv1.EnvironmentCapabilityProcess,
			appv1.EnvironmentCapabilityBrowser, appv1.EnvironmentCapabilityMiddlewareStatus,
			appv1.EnvironmentCapabilityMiddlewareQuery, appv1.EnvironmentCapabilityMiddlewareMount,
			appv1.EnvironmentCapabilityReset, appv1.EnvironmentCapabilityDelete,
			appv1.EnvironmentCapabilityExposePort:
		default:
			return fmt.Errorf("%q is not an environment capability this platform offers", capability)
		}
		if seen[capability] {
			return fmt.Errorf("the %s list names %q more than once", label, capability)
		}
		seen[capability] = true
	}
	return nil
}

func validateApprovalOperations(operations []appv1.ApprovalOperation) error {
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

func approvalOperationsKey(operations []appv1.ApprovalOperation) string {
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

func validateSessionApproval(approval *appv1.SessionApproval) error {
	if approval == nil {
		return nil
	}
	if approval.DefaultAction != "" && !validApprovalAction(approval.DefaultAction) {
		return fmt.Errorf("the approval default action %q is not Auto, Manual, ChangeRequest or Deny", approval.DefaultAction)
	}

	kindSeen := make(map[string]appv1.ApprovalAction, len(approval.KindRules))
	for i, rule := range approval.KindRules {
		if rule.Kind == "" {
			return fmt.Errorf("approval kind rule %d names no kind", i)
		}
		if !validApprovalAction(rule.Action) {
			return fmt.Errorf("approval kind rule for %q has the unknown action %q", rule.Kind, rule.Action)
		}
		if err := validateApprovalOperations(rule.Operations); err != nil {
			return err
		}
		key := rule.Kind + "|" + approvalOperationsKey(rule.Operations)
		if previous, ok := kindSeen[key]; ok {
			if previous != rule.Action {
				return fmt.Errorf("approval rules for kind %q and operations %q disagree: %s and %s",
					rule.Kind, approvalOperationsKey(rule.Operations), previous, rule.Action)
			}
			return fmt.Errorf("the approval rules list kind %q and operations %q more than once", rule.Kind, approvalOperationsKey(rule.Operations))
		}
		kindSeen[key] = rule.Action
	}

	resourceSeen := make(map[string]appv1.ApprovalAction, len(approval.ResourceRules))
	for i, rule := range approval.ResourceRules {
		if rule.UID == "" {
			return fmt.Errorf("approval resource rule %d names no UID", i)
		}
		if !validApprovalAction(rule.Action) {
			return fmt.Errorf("approval resource rule for %s has the unknown action %q", rule.UID, rule.Action)
		}
		if err := validateApprovalOperations(rule.Operations); err != nil {
			return err
		}
		key := rule.UID + "|" + approvalOperationsKey(rule.Operations)
		if previous, ok := resourceSeen[key]; ok {
			if previous != rule.Action {
				return fmt.Errorf("approval rules for resource %q and operations %q disagree: %s and %s",
					rule.UID, approvalOperationsKey(rule.Operations), previous, rule.Action)
			}
			return fmt.Errorf("the approval rules list resource %q and operations %q more than once", rule.UID, approvalOperationsKey(rule.Operations))
		}
		resourceSeen[key] = rule.Action
	}
	return nil
}

// checkSessionTTL enforces the two independent lifetimes. Neither may exceed
// the group's maximum, and the sandbox TTL is not a session TTL: a sandbox that
// ends early leaves its session readable.
func checkSessionTTL(ctx context.Context, client client.Client, session *appv1.AgentSession) error {
	if session.Spec.TTL != nil && session.Spec.TTL.Duration <= 0 {
		return fmt.Errorf("a session TTL of %s expires before it is read", session.Spec.TTL.Duration)
	}
	if session.Spec.Sandbox.TTL != nil && session.Spec.Sandbox.TTL.Duration <= 0 {
		return fmt.Errorf("a sandbox TTL of %s expires before it is read", session.Spec.Sandbox.TTL.Duration)
	}
	if session.Spec.TTL != nil && session.Spec.TTL.Duration > maxSessionLifetime {
		return fmt.Errorf("a session TTL of %s is longer than the platform allows (%s)", session.Spec.TTL.Duration, maxSessionLifetime)
	}
	if session.Spec.Sandbox.TTL != nil && session.Spec.Sandbox.TTL.Duration > maxSessionLifetime {
		return fmt.Errorf("a sandbox TTL of %s is longer than the platform allows (%s)", session.Spec.Sandbox.TTL.Duration, maxSessionLifetime)
	}
	if client == nil {
		return nil
	}
	scope, _ := session.EffectiveScope()
	if scope.Kind != appv1.SessionScopeKindResourceGroup {
		return nil
	}
	if scope.Ref.Name == "" {
		return nil
	}
	namespace := scope.Ref.Namespace
	if namespace == "" {
		namespace = session.Namespace
	}
	group := &appv1.ResourceGroup{}
	key := types.NamespacedName{Namespace: namespace, Name: scope.Ref.Name}
	if err := client.Get(ctx, key, group); err != nil {
		// The group is checked by the controller as well; a webhook that denied
		// creation because a cache had not synced would refuse valid work.
		return nil
	}
	max := group.Spec.Agent.MaxSessionTTL
	if max == nil {
		return nil
	}
	if session.Spec.TTL != nil && session.Spec.TTL.Duration > max.Duration {
		return fmt.Errorf("the session TTL %s is longer than the group allows (%s)", session.Spec.TTL.Duration, max.Duration)
	}
	if session.Spec.Sandbox.TTL != nil && session.Spec.Sandbox.TTL.Duration > max.Duration {
		return fmt.Errorf("the sandbox TTL %s is longer than the group allows (%s)", session.Spec.Sandbox.TTL.Duration, max.Duration)
	}
	return nil
}

// sessionGrainRestricted reports whether the session belongs to a
// namespace-grain workspace, whose sessions stay readonly. The annotation is
// authoritative for API-written objects; the cluster check covers direct
// writes that skipped the API.
func sessionGrainRestricted(session *appv1.AgentSession) bool {
	if session == nil {
		return false
	}
	if session.Annotations[constants.AgentMemberNamespaceAnnotation] != "" {
		return true
	}
	scope, _ := session.EffectiveScope()
	cluster := scope.Ref.Cluster
	if cluster == "" {
		cluster = session.Spec.GroupRef.Cluster
	}
	_, grain := agentgrain.GrainManagedNamespace(cluster)
	return grain
}

func checkSessionGrainReadOnly(session *appv1.AgentSession) error {
	if !sessionGrainRestricted(session) {
		return nil
	}
	if session.Spec.Mode == appv1.SessionModeSandbox || session.WantsSandbox() {
		return fmt.Errorf("a namespace-grain workspace supports readonly sessions only; a sandbox session has no sandbox namespace and no member-side write webhook")
	}
	disallowed := agentgrain.GrainDisallowedTools(session.Spec.Tools)
	if len(disallowed) > 0 {
		names := make([]string, 0, len(disallowed))
		for _, tool := range disallowed {
			names = append(names, string(tool))
		}
		return fmt.Errorf("namespace-grain sessions support readonly tools only; the tool(s) %s are not available in this workspace",
			strings.Join(names, ", "))
	}
	return nil
}

func validateTargetObjects(label string, objects []appv1.TargetObject) error {
	seen := make(map[string]bool, len(objects))
	for i, object := range objects {
		if object.UID == "" || object.Kind == "" || object.Name == "" {
			return fmt.Errorf("%s entry %d has to name its kind, name and UID", label, i)
		}
		key := object.UID
		if seen[key] {
			return fmt.Errorf("%s lists UID %q more than once", label, key)
		}
		seen[key] = true
	}
	return nil
}

func validateResourceGroupPolicies(group *appv1.ResourceGroup) error {
	if err := validateTargetObjects("scope.allowedObjects", group.Spec.Scope.AllowedObjects); err != nil {
		return err
	}
	if err := validateTargetObjects("scope.deniedObjects", group.Spec.Scope.DeniedObjects); err != nil {
		return err
	}
	if err := validateEnvironmentCapabilities(group.Spec.EnvironmentPolicy.AllowedCapabilities, "allowed capabilities"); err != nil {
		return err
	}
	if err := validateEnvironmentCapabilities(group.Spec.EnvironmentPolicy.DeniedCapabilities, "denied capabilities"); err != nil {
		return err
	}
	allowedCaps := make(map[appv1.EnvironmentCapability]bool, len(group.Spec.EnvironmentPolicy.AllowedCapabilities))
	for _, capability := range group.Spec.EnvironmentPolicy.AllowedCapabilities {
		allowedCaps[capability] = true
	}
	for _, capability := range group.Spec.EnvironmentPolicy.DeniedCapabilities {
		if allowedCaps[capability] {
			return fmt.Errorf("the environment policy both allows and denies %q", capability)
		}
	}

	seenOperations := make(map[appv1.ApprovalOperation]bool, len(group.Spec.OperationLimits))
	for i, limit := range group.Spec.OperationLimits {
		if strings.TrimSpace(string(limit.Operation)) == "" {
			return fmt.Errorf("operation limit %d names no operation", i)
		}
		if !validApprovalAction(limit.Action) {
			return fmt.Errorf("operation %q has the unknown action %q", limit.Operation, limit.Action)
		}
		if seenOperations[limit.Operation] {
			return fmt.Errorf("the operation limit for %q is written more than once", limit.Operation)
		}
		seenOperations[limit.Operation] = true
	}

	for i, content := range group.Spec.ReadPolicy.Contents {
		switch content {
		case appv1.ReadContentBasic, appv1.ReadContentEvents, appv1.ReadContentLogs, appv1.ReadContentYAML:
		default:
			return fmt.Errorf("read content %d is %q, which is not basic, events, logs or yaml", i, content)
		}
		for j := 0; j < i; j++ {
			if group.Spec.ReadPolicy.Contents[j] == content {
				return fmt.Errorf("read content %q is listed more than once", content)
			}
		}
	}

	for i, binding := range group.Spec.HelmBindings {
		if binding.Cluster == "" || binding.Namespace == "" || binding.Name == "" {
			return fmt.Errorf("Helm binding %d has to name its cluster, namespace and release", i)
		}
		if binding.Revision < 0 {
			return fmt.Errorf("Helm binding %d has a negative revision", i)
		}
		for j, resource := range binding.Resources {
			if resource.Kind == "" || resource.Name == "" {
				return fmt.Errorf("Helm binding %d resource %d has to name its kind and name", i, j)
			}
		}
	}
	return nil
}

// ValidateChangeApprovalPolicy checks the singleton policy's shape.
func ValidateChangeApprovalPolicy(policy *appv1.ChangeApprovalPolicy) error {
	if policy == nil {
		return fmt.Errorf("a change approval policy is required")
	}
	if policy.Name != appv1.ChangeApprovalPolicyName {
		return fmt.Errorf("the change approval policy is a singleton named %q", appv1.ChangeApprovalPolicyName)
	}
	for environment, count := range policy.Spec.RequiredApprovers {
		switch environment {
		case appv1.EnvironmentDev, appv1.EnvironmentStaging, appv1.EnvironmentProd:
		default:
			return fmt.Errorf("the change approval policy names the unknown environment %q", environment)
		}
		if count < 0 || count > appv1.MaxChangeApprovers {
			return fmt.Errorf("the change approval policy asks for %d approvers in %s; it must be between 0 and %d",
				count, environment, appv1.MaxChangeApprovers)
		}
	}
	return nil
}

// ValidateChangeApprovalPolicyUpdate keeps the singleton's identity fixed.
func ValidateChangeApprovalPolicyUpdate(old, current *appv1.ChangeApprovalPolicy) error {
	if old.Name != current.Name {
		return fmt.Errorf("the change approval policy's name cannot change")
	}
	return ValidateChangeApprovalPolicy(current)
}

// ValidateChangeApprovalPolicySingleton refuses a second policy object. A nil
// client skips the read for unit tests that exercise the shape only.
func ValidateChangeApprovalPolicySingleton(ctx context.Context, client client.Client, policy *appv1.ChangeApprovalPolicy) error {
	if client == nil {
		return nil
	}
	list := &appv1.ChangeApprovalPolicyList{}
	if err := client.List(ctx, list); err != nil {
		return fmt.Errorf("listing change approval policies to enforce the singleton: %w", err)
	}
	for i := range list.Items {
		other := &list.Items[i]
		if other.Name == policy.Name && other.Namespace == policy.Namespace {
			continue
		}
		return fmt.Errorf("the change approval policy is a singleton: %q in %q already exists", other.Name, other.Namespace)
	}
	return nil
}

// validateApprovalSnapshot checks the shape a snapshot written by a controller
// or an API must have. An empty snapshot is accepted for old requests.
func validateApprovalSnapshot(snapshot *appv1.ApprovalSnapshot, kind appv1.ApprovalSnapshotKind) error {
	if snapshot == nil {
		return nil
	}
	if snapshot.Kind == "" {
		return fmt.Errorf("an approval snapshot has to say which flow it belongs to")
	}
	if snapshot.Kind != kind {
		return fmt.Errorf("an approval snapshot for %s cannot be attached to a %s", snapshot.Kind, kind)
	}
	if snapshot.RequiredApprovers < 0 || snapshot.RequiredApprovers > appv1.MaxChangeApprovers {
		return fmt.Errorf("an approval snapshot asks for %d approvers; it must be between 0 and %d", snapshot.RequiredApprovers, appv1.MaxChangeApprovers)
	}
	if snapshot.DefaultAction != "" && !validApprovalAction(snapshot.DefaultAction) {
		return fmt.Errorf("an approval snapshot has the unknown default action %q", snapshot.DefaultAction)
	}
	for i := range snapshot.Rules {
		if !validApprovalAction(snapshot.Rules[i].Action) {
			return fmt.Errorf("approval snapshot rule %d has the unknown action %q", i, snapshot.Rules[i].Action)
		}
		if err := validateApprovalOperations(snapshot.Rules[i].Operations); err != nil {
			return err
		}
	}
	return nil
}
