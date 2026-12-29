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
	"errors"
	"fmt"
	"reflect"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// ModificationImpact is one concrete effect a direct writer (apply, delete,
// exec, image update, scale, restart) is about to have on one target. Direct
// entries and the modification-request path both hand their impacts to
// DecideSessionModification, so a rule cannot be enforced on one path and
// forgotten on another.
type ModificationImpact struct {
	// Operation is the normalized operation name (scale, set_image, restart,
	// delete, apply, exec). Tool is optional and names the request tool when
	// the caller already has one.
	Operation appv1.ApprovalOperation
	Tool      appv1.ToolName

	Cluster    string
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	UID        string

	Exists bool

	// ReviewRequest distinguishes a typed submission from a direct write.
	// Only a submission may wait for owner-directed escalation after RBAC denial.
	ReviewRequest bool

	// Incomplete says the caller could not identify every effect of the write.
	// The shared decision then requires a change request rather than guessing.
	Incomplete bool

	// Object is the live target when the caller has it. It lets the decision
	// verify declared group membership for a default-approved member and the
	// session's dynamic selection labels.
	Object *unstructured.Unstructured
}

// SessionModificationDecision is the shared answer for one or more impacts.
// Allowed is true only when every impact is auto-approved and the session
// owner still holds live RBAC for it.
type SessionModificationDecision struct {
	Action     appv1.ApprovalAction
	Reason     string
	Source     string
	Resolution modification.PolicyResolution

	// Status is the HTTP status a refusal should use when the decision came
	// from a check that distinguishes a conflict from a forbidden request.
	Status int

	// DefaultApproval is set when the auto approval came from a session's
	// standing member grant.
	DefaultApproval *defaultApprovalMatch
}

// Allowed reports whether the direct writer may proceed.
func (d SessionModificationDecision) Allowed() bool {
	return d.Action == appv1.ApprovalActionAuto
}

// DecideSessionModification is the single approval predicate direct writers and
// modification submissions share. It applies the fixed priority order, the
// group's kind and operation ceilings, the session's selection boundary and the
// owner's live RBAC re-check for every auto-approved impact. When several
// impacts are present the strictest result wins: one forbidden effect forbids
// the whole write, one change-required effect sends the whole write to a change
// request.
func DecideSessionModification(ctx context.Context, session *appv1.AgentSession, impacts ...ModificationImpact) (*SessionModificationDecision, error) {
	if session == nil {
		return nil, fmt.Errorf("no session was given")
	}
	if len(impacts) == 0 {
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: "the write names no operation impact", Source: "input"}, nil
	}

	var combined *SessionModificationDecision
	for i := range impacts {
		decision, err := decideOneModificationImpact(ctx, session, impacts[i])
		if err != nil {
			return nil, err
		}
		if decision == nil {
			continue
		}
		if combined == nil || actionStricter(decision.Action, combined.Action) {
			combined = decision
		}
	}
	if combined == nil {
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: "the write has no identifiable effect", Source: "input"}, nil
	}
	return combined, nil
}

func decideOneModificationImpact(ctx context.Context, session *appv1.AgentSession, impact ModificationImpact) (*SessionModificationDecision, error) {
	cluster := impact.Cluster
	if cluster == "" {
		cluster = sessionScopeCluster(session)
	}
	if cluster == "" {
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: "the session names no cluster", Source: "scope"}, nil
	}
	if impact.Namespace == "" || impact.Kind == "" || impact.APIVersion == "" {
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: "the impact does not name a complete target", Source: "input"}, nil
	}

	target := appv1.ModificationTarget{
		Cluster:    cluster,
		APIVersion: impact.APIVersion,
		Kind:       impact.Kind,
		Namespace:  impact.Namespace,
		Name:       impact.Name,
		UID:        impact.UID,
	}
	tool := impact.Tool
	if tool == "" {
		tool = toolForModificationOperation(impact.Operation)
	}
	operation := impact.Operation
	if operation == "" {
		operation, _ = modification.ApprovalOperationForTool(tool)
	}
	// A generic apply is classified by whether the target exists: creating and
	// modifying are distinct approval operations. An unresolved apply keeps the
	// generic spelling, which only the legacy apply rule covers.
	operation = modification.ResolveApplyOperation(operation, impact.Exists)

	permissionOp := string(operation)
	if impact.Kind == "AgentEnvironment" && scope.IsEnvironmentTool(string(tool)) {
		permissionOp = mcp.EnvironmentSessionOperation(session.Spec.Permissions, string(tool))
	}
	gv, parseErr := schema.ParseGroupVersion(impact.APIVersion)
	sessionAllowed, added := scope.SessionOperationAllowed(session.Spec.Permissions, cluster, gv.Group, impact.Kind, impact.Namespace, impact.Name, impact.UID, permissionOp)
	if parseErr != nil || !sessionAllowed || (added && !permission.CanDelegateSessionObject(ctx, session.Spec.Owner.User, cluster, impact.Namespace, gv.WithKind(impact.Kind), impact.Name, permissionOp)) {
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: "the session does not permit this operation on the target", Source: "permissions"}, nil
	}
	if modification.IsRequestTool(tool) {
		if err := modification.ValidateTargetRef(tool, target); err != nil {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: err.Error(), Source: "target"}, nil
		}
	}

	targetScope, err := memberScope(ctx, cluster, impact.Namespace)
	if err != nil {
		return nil, fmt.Errorf("reading the target namespace scope: %w", err)
	}
	effective, _ := session.EffectiveScope()
	if effective.Ref.Cluster != "" && cluster != effective.Ref.Cluster {
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: fmt.Sprintf("the target %s %s/%s is outside the session's cluster %q", impact.Kind, impact.Namespace, impact.Name, effective.Ref.Cluster), Source: "scope"}, nil
	}
	switch effective.Kind {
	case appv1.SessionScopeKindResourceGroup:
		groupScope, err := memberScope(ctx, cluster, effective.Ref.Namespace)
		if err != nil {
			return nil, fmt.Errorf("reading the session group namespace scope: %w", err)
		}
		if err := sameModificationBoundary(groupScope, targetScope); err != nil {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: err.Error(), Source: "scope"}, nil
		}
	case appv1.SessionScopeKindTenant:
		if targetScope.PlatformOwned || targetScope.Tenant != effective.Ref.Name {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: fmt.Sprintf("the target %s %s/%s is outside the session's tenant %q", impact.Kind, impact.Namespace, impact.Name, effective.Ref.Name), Source: "scope"}, nil
		}
	case appv1.SessionScopeKindProject:
		if targetScope.PlatformOwned || targetScope.Project != effective.Ref.Name {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: fmt.Sprintf("the target %s %s/%s is outside the session's project %q", impact.Kind, impact.Namespace, impact.Name, effective.Ref.Name), Source: "scope"}, nil
		}
	default:
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: fmt.Sprintf("the session scope kind %q is not one the platform knows", effective.Kind), Source: "scope"}, nil
	}

	var group *appv1.ResourceGroup
	if effective.Kind == appv1.SessionScopeKindResourceGroup && effective.Ref.Name != "" {
		group, err = resourceGroupOf(ctx, effective.Ref.Namespace, effective.Ref.Name)
		if err != nil {
			return nil, fmt.Errorf("reading the session group: %w", err)
		}
		if group != nil && effective.Ref.UID != "" && string(group.UID) != effective.Ref.UID {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: "the session's resource group was replaced", Source: "scope"}, nil
		}
	}
	if group != nil {
		if refused, kind, err := scopeKindRefusal(group, impact.APIVersion, impact.Kind); err != nil {
			return nil, fmt.Errorf("reading the session group's kind policy: %w", err)
		} else if refused {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: fmt.Sprintf("the group's kind policy does not allow %s", kind), Source: "group"}, nil
		}
		if reason := groupScopeRefusal(group, impact); reason != "" {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: reason, Source: "group"}, nil
		}
	}
	if reason := sessionSelectionRefusal(session, impact); !added && reason != "" {
		return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: reason, Source: "selection"}, nil
	}

	policies, err := loadModificationPolicies(ctx)
	if err != nil {
		return nil, err
	}
	owner := session.Spec.Owner.User
	resolution := modification.ResolvePolicies(policies, modification.PolicyMatch{
		Owner: owner, SessionUID: string(session.UID), Tenant: targetScope.Tenant, Project: targetScope.Project,
	})
	// An administrator's default action is the inherited default, not a
	// prohibition above the session: a session that may write this target and
	// states an explicit rule for it may relax a Reject, because the owner
	// decided for their own session. The tool catalogue, the group ceilings,
	// the forced change request, the scope and the live RBAC below stay hard
	// constraints no session rule can lift.
	sessionForbidden := false
	if modification.IsRequestTool(tool) && !modification.AllowedTool(tool, resolution) {
		sessionForbidden = true
	}

	var groupLimits []appv1.OperationLimit
	if group != nil {
		groupLimits = group.Spec.OperationLimits
	}
	approvalTarget := modification.ApprovalTarget{
		Cluster:    cluster,
		Namespace:  impact.Namespace,
		APIVersion: impact.APIVersion,
		Kind:       impact.Kind,
		UID:        impact.UID,
		Name:       impact.Name,
	}
	constraints := modification.ApprovalConstraints{
		SessionForbidden: sessionForbidden,
		GroupLimits:      groupLimits,
		ForceChange:      impact.Incomplete,
		Session:          effectiveSessionApproval(session),
		Default:          resolution.InheritedAction(approvalTarget, operation),
	}
	decision := modification.DecideApproval(constraints, approvalTarget, operation)

	result := &SessionModificationDecision{
		Action:     decision.Action,
		Reason:     decision.Reason,
		Source:     decision.Source,
		Resolution: resolution,
	}

	// An auto approval is a standing authorization, never a substitute for live
	// facts. Whether it came from an explicit session rule or from the session's
	// own default action, resolveDefaultApproval pins it to the submitted
	// target (group cluster, declared membership and UID) and re-checks the
	// owner's live RBAC for this exact operation; a target that no longer
	// satisfies those facts is refused rather than silently downgraded to
	// manual approval.
	checkedDefaultApproval := false
	groupRequest := impact.ReviewRequest && effective.Kind == appv1.SessionScopeKindResourceGroup
	// Auto checks live membership in resolveDefaultApproval. A manual request
	// outside the sandbox needs the same check on submission and consent.
	if groupRequest && !session.WantsSandbox() && decision.Action == appv1.ApprovalActionManual {
		member, err := objectIsGroupMember(ctx, cluster, session.Spec.GroupRef.UID, impact.Object)
		if err != nil {
			return nil, fmt.Errorf("checking the submitted target's group membership: %w", err)
		}
		if !member {
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Source: "group", Reason: "the target is not a declared member of this session's resource group"}, nil
		}
	}
	if modification.IsRequestTool(tool) && decision.Action == appv1.ApprovalActionAuto && groupRequest {
		object := impact.Object
		if object == nil {
			object, err = resolveModificationTarget(ctx, cluster, &target)
			if err != nil {
				return nil, fmt.Errorf("reading the auto-approved target: %w", err)
			}
		}
		match, err := resolveDefaultApproval(ctx, session, tool, &target, object, impact.ReviewRequest)
		if err != nil {
			status := 0
			var failure *modificationFailure
			if errors.As(err, &failure) {
				status = failure.code
			}
			return &SessionModificationDecision{Action: appv1.ApprovalActionDeny, Reason: modificationFailureReason(err), Source: "default-approval", Status: status, Resolution: resolution}, nil
		}
		if match != nil {
			result.DefaultApproval = match
			checkedDefaultApproval = true
		} else {
			// The live facts no longer support automatic execution. The
			// submission may still proceed as a request needing a person, but
			// never as an auto approval.
			result.Action = appv1.ApprovalActionManual
			result.Source = "default-approval"
			result.Reason = fmt.Sprintf("the auto approval for %s %s/%s no longer holds live authority", target.Kind, target.Namespace, target.Name)
		}
	}
	if result.Action != appv1.ApprovalActionAuto || checkedDefaultApproval {
		return result, nil
	}

	// Auto approval from a session kind/resource rule or a direct-writer rule
	// is a standing authorization, not a substitute for live RBAC. The owner
	// is re-checked at the moment the write would happen. An auto approval that
	// already passed the target and membership checks above fell through here
	// only when it was not a request tool.
	allowed, err := authorizeModificationImpactRBAC(ctx, cluster, owner, impact, tool)
	if err != nil {
		return nil, fmt.Errorf("checking the session owner's live RBAC: %w", err)
	}
	if !allowed {
		if impact.ReviewRequest && modification.IsRequestTool(tool) {
			result.Action = appv1.ApprovalActionManual
			result.Source = "rbac"
			result.Reason = "the owner must decide whether to request a target administrator's approval"
			return result, nil
		}
		return &SessionModificationDecision{
			Action:     appv1.ApprovalActionDeny,
			Reason:     fmt.Sprintf("the session owner %s no longer holds live modification RBAC for this operation", owner),
			Source:     "rbac",
			Status:     403,
			Resolution: resolution,
		}, nil
	}
	return result, nil
}

func actionStricter(candidate, current appv1.ApprovalAction) bool {
	rank := func(action appv1.ApprovalAction) int {
		switch action {
		case appv1.ApprovalActionDeny:
			return 0
		case appv1.ApprovalActionChangeRequest:
			return 1
		case appv1.ApprovalActionManual:
			return 2
		case appv1.ApprovalActionAuto:
			return 3
		default:
			return 2
		}
	}
	return rank(candidate) < rank(current)
}

func toolForModificationOperation(operation appv1.ApprovalOperation) appv1.ToolName {
	switch modification.NormalizeOperation(string(operation)) {
	case string(appv1.ApprovalOperationScale):
		return appv1.ToolRequestScaleWorkload
	case string(appv1.ApprovalOperationSetImage):
		return appv1.ToolRequestSetContainerImage
	case string(appv1.ApprovalOperationRestart):
		return appv1.ToolRequestRestartWorkload
	case string(appv1.ApprovalOperationDelete):
		return appv1.ToolResourceDelete
	case string(appv1.ApprovalOperationApply), string(appv1.ApprovalOperationCreate), string(appv1.ApprovalOperationUpdate):
		return appv1.ToolResourceApply
	case string(appv1.ApprovalOperationExec):
		return appv1.ToolPodExec
	default:
		return ""
	}
}

// groupScopeRefusal applies the group's allowed/denied object lists to one
// impact. Denial wins over an allow list, matching the group type's contract.
func groupScopeRefusal(group *appv1.ResourceGroup, impact ModificationImpact) string {
	if group == nil {
		return ""
	}
	for _, object := range group.Spec.Scope.DeniedObjects {
		if targetObjectMatches(object, impact) {
			return fmt.Sprintf("the group forbids the object %s %s/%s", impact.Kind, impact.Namespace, impact.Name)
		}
	}
	if len(group.Spec.Scope.AllowedObjects) == 0 {
		return ""
	}
	for _, object := range group.Spec.Scope.AllowedObjects {
		if targetObjectMatches(object, impact) {
			return ""
		}
	}
	return fmt.Sprintf("the object %s %s/%s is outside the group's allowed objects", impact.Kind, impact.Namespace, impact.Name)
}

// sessionSelectionRefusal applies the session's own resource range. A legacy
// session with no selection inherits All; an explicit selection must name the
// object, and a dynamic selection must match its kind and labels.
func sessionSelectionRefusal(session *appv1.AgentSession, impact ModificationImpact) string {
	if session == nil || session.Spec.Selection == nil {
		return ""
	}
	selection := session.Spec.Selection
	switch selection.Mode {
	case "", appv1.SessionSelectionModeAll:
		return ""
	case appv1.SessionSelectionModeExplicit:
		for _, object := range selection.Resources {
			if targetObjectMatches(object, impact) {
				return ""
			}
			if selectedEnvironmentAnchorMatches(session, object, impact) {
				return ""
			}
		}
		if explicitBusinessTargetSelected(session, selection, impact) {
			return ""
		}
		return fmt.Sprintf("the object %s %s/%s is outside the session's explicit selection", impact.Kind, impact.Namespace, impact.Name)
	case appv1.SessionSelectionModeDynamic:
		if len(selection.Kinds) > 0 {
			matched := false
			for _, kind := range selection.Kinds {
				if kind == impact.Kind || kind == impact.APIVersion+"/"+impact.Kind {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Sprintf("the kind %s is outside the session's dynamic selection", impact.Kind)
			}
		}
		if len(selection.MatchLabels) > 0 {
			if impact.Object == nil {
				return "the session's dynamic selection needs the target labels, and the target was not read"
			}
			labels := impact.Object.GetLabels()
			for key, want := range selection.MatchLabels {
				if labels[key] != want {
					return fmt.Sprintf("the object %s %s/%s does not match the session's label selection", impact.Kind, impact.Namespace, impact.Name)
				}
			}
		}
		return ""
	default:
		return fmt.Sprintf("the session selection mode %q is not known", selection.Mode)
	}
}

func selectedEnvironmentAnchorMatches(session *appv1.AgentSession, object appv1.TargetObject, impact ModificationImpact) bool {
	if impact.APIVersion != businessAPI || impact.Kind != "ApplicationEnvironment" || impact.UID == "" {
		return false
	}
	if object.Kind != "AgentEnvironment" || object.APIVersion != appv1.GroupVersion.String() || object.UID == "" {
		return false
	}
	return object.Namespace != "" && impact.Namespace == session.Namespace && object.Name == impact.Name && impact.UID == "ApplicationEnvironment/"+object.Name
}

func explicitBusinessTargetSelected(session *appv1.AgentSession, selection *appv1.SessionSelection, impact ModificationImpact) bool {
	if session == nil || session.Spec.AgentEnvGateway != nil || impact.APIVersion != businessAPI ||
		impact.Tool == "" || !mcp.IsBusinessTool(impact.Tool) {
		return false
	}
	onlyKubernetes := false
	for _, object := range selection.Resources {
		if object.Kind == "AgentEnvironment" || object.APIVersion == businessAPI {
			return false
		}
		onlyKubernetes = true
	}
	if !onlyKubernetes {
		return false
	}
	for _, tool := range mcp.BusinessTools(&session.Spec) {
		if tool.Name == string(impact.Tool) {
			return true
		}
	}
	return false
}

func targetObjectMatches(object appv1.TargetObject, impact ModificationImpact) bool {
	if object.UID != "" && object.UID != impact.UID {
		return false
	}
	if object.APIVersion != "" && object.APIVersion != impact.APIVersion {
		return false
	}
	if object.Kind != "" && object.Kind != impact.Kind {
		return false
	}
	if object.Namespace != "" && object.Namespace != impact.Namespace {
		return false
	}
	if object.Name != "" && object.Name != impact.Name {
		return false
	}
	return object.UID != "" || object.Name != "" || object.Kind != ""
}

// authorizeModificationImpactRBAC checks the exact member action one impact
// needs. Request tools use the modification catalogue's action; a direct apply
// resolves the target's GVR through the member's REST mapper so an arbitrary
// kind is checked against its real resource name.
func authorizeModificationImpactRBAC(ctx context.Context, cluster, user string, impact ModificationImpact, tool appv1.ToolName) (bool, error) {
	if modification.IsRequestTool(tool) {
		return namedTargetRBAC(ctx, cluster, user, tool, impact.Kind, impact.Namespace, impact.Name)
	}
	if tool == "env_create" || tool == "app_env_create" {
		return authorizeModificationRBAC(ctx, cluster, user, "create", "apps", "v1", "deployments", "", impact.Namespace)
	}
	if impact.APIVersion == businessAPI && modification.IsDirectTool(tool) {
		return businessAccess(ctx, user, impact.Namespace)
	}
	gv, err := schema.ParseGroupVersion(impact.APIVersion)
	if err != nil {
		return false, err
	}
	gvk := gv.WithKind(impact.Kind)
	mapper, err := memberMapperOf(cluster)
	if err != nil {
		return false, err
	}
	mapping, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return false, err
	}
	verb := "patch"
	subresource := ""
	operation := modification.NormalizeOperation(string(impact.Operation))
	// The generic apply keeps its own RBAC branch below; the split create and
	// update operations are the classified form of the same write.
	switch operation {
	case string(appv1.ApprovalOperationDelete):
		verb = "delete"
	case string(appv1.ApprovalOperationExec):
		verb = "create"
		subresource = "exec"
	case string(appv1.ApprovalOperationCreate):
		verb = "create"
	case string(appv1.ApprovalOperationApply):
		if !impact.Exists {
			verb = "create"
		}
	default:
		verb = "patch"
	}
	return authorizeModificationRBAC(ctx, cluster, user, verb, mapping.Resource.Group, mapping.Resource.Version, mapping.Resource.Resource, subresource, impact.Namespace)
}

// ModificationImpactsForApply derives the concrete operations a direct apply
// performs by comparing the live object with the desired manifest. It reports
// complete=false when the comparison finds a change outside the operations the
// approval rules know; the caller must then require a change request rather
// than treating the write as a known auto-approved operation.
func ModificationImpactsForApply(existing, desired *unstructured.Unstructured) (impacts []ModificationImpact, complete bool) {
	if desired == nil {
		return nil, false
	}
	apiVersion := desired.GetAPIVersion()
	kind := desired.GetKind()
	namespace := desired.GetNamespace()
	name := desired.GetName()
	base := ModificationImpact{
		APIVersion: apiVersion,
		Kind:       kind,
		Namespace:  namespace,
		Name:       name,
		Exists:     existing != nil,
	}
	if existing != nil {
		base.UID = string(existing.GetUID())
	}
	if existing == nil {
		// Creating an object has effects the closed operation catalogue cannot
		// fully describe. It belongs in a change request.
		base.Operation = appv1.ApprovalOperationCreate
		base.Incomplete = true
		return []ModificationImpact{base}, false
	}

	existingCopy := existing.DeepCopy()
	desiredCopy := desired.DeepCopy()
	known := false

	oldReplicas, oldHasReplicas, _ := unstructured.NestedInt64(existingCopy.Object, "spec", "replicas")
	newReplicas, newHasReplicas, _ := unstructured.NestedInt64(desiredCopy.Object, "spec", "replicas")
	if oldHasReplicas || newHasReplicas {
		if oldReplicas != newReplicas || oldHasReplicas != newHasReplicas {
			impacts = append(impacts, withOperation(base, appv1.ApprovalOperationScale))
			known = true
		}
		unstructured.RemoveNestedField(existingCopy.Object, "spec", "replicas")
		unstructured.RemoveNestedField(desiredCopy.Object, "spec", "replicas")
	}

	oldImages := containerImages(existingCopy)
	newImages := containerImages(desiredCopy)
	if !reflect.DeepEqual(oldImages, newImages) {
		impacts = append(impacts, withOperation(base, appv1.ApprovalOperationSetImage))
		known = true
	}
	removeContainerImages(existingCopy)
	removeContainerImages(desiredCopy)

	oldRestart := restartAnnotation(existingCopy)
	newRestart := restartAnnotation(desiredCopy)
	if oldRestart != newRestart {
		impacts = append(impacts, withOperation(base, appv1.ApprovalOperationRestart))
		known = true
	}
	removeRestartAnnotation(existingCopy)
	removeRestartAnnotation(desiredCopy)

	if !reflect.DeepEqual(existingCopy.Object, desiredCopy.Object) {
		// Something outside the known operations changed. It may be a label, a
		// probe, a volume or a whole new container; none of those can be
		// expressed by a one-shot modification rule.
		base.Operation = appv1.ApprovalOperationUpdate
		base.Incomplete = true
		impacts = append(impacts, base)
		return impacts, false
	}
	if !known {
		return nil, true
	}
	return impacts, true
}

func withOperation(base ModificationImpact, operation appv1.ApprovalOperation) ModificationImpact {
	base.Operation = operation
	base.Incomplete = false
	return base
}

func containerImages(object *unstructured.Unstructured) map[string]string {
	images := map[string]string{}
	containers, found, _ := unstructured.NestedSlice(object.Object, "spec", "template", "spec", "containers")
	if !found {
		return images
	}
	for i := range containers {
		container, ok := containers[i].(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := container["name"].(string)
		image, _ := container["image"].(string)
		images[name] = image
	}
	return images
}

func removeContainerImages(object *unstructured.Unstructured) {
	containers, found, _ := unstructured.NestedSlice(object.Object, "spec", "template", "spec", "containers")
	if !found {
		return
	}
	for i := range containers {
		if container, ok := containers[i].(map[string]interface{}); ok {
			delete(container, "image")
		}
	}
	_ = unstructured.SetNestedSlice(object.Object, containers, "spec", "template", "spec", "containers")
}

func restartAnnotation(object *unstructured.Unstructured) string {
	annotations, found, _ := unstructured.NestedStringMap(object.Object, "spec", "template", "metadata", "annotations")
	if !found {
		return ""
	}
	return annotations[modification.RestartAnnotationKey]
}

func removeRestartAnnotation(object *unstructured.Unstructured) {
	annotations, found, _ := unstructured.NestedStringMap(object.Object, "spec", "template", "metadata", "annotations")
	if !found {
		return
	}
	delete(annotations, modification.RestartAnnotationKey)
	if len(annotations) == 0 {
		unstructured.RemoveNestedField(object.Object, "spec", "template", "metadata", "annotations")
		return
	}
	_ = unstructured.SetNestedStringMap(object.Object, annotations, "spec", "template", "metadata", "annotations")
}
