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
	"sort"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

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
	Preview                 bool                          `json:"preview,omitempty"`
	Session                 sessionSummary                `json:"session"`
	Scope                   *appv1.SessionScope           `json:"scope,omitempty"`
	Selection               *appv1.SessionSelection       `json:"selection,omitempty"`
	Capabilities            []string                      `json:"capabilities,omitempty"`
	AgentEnvGateway         *appv1.AgentEnvGateway        `json:"agentEnvGateway,omitempty"`
	EnvironmentCapabilities []appv1.EnvironmentCapability `json:"environmentCapabilities,omitempty"`
	Tools                   []string                      `json:"tools,omitempty"`
	Operations              []string                      `json:"operations,omitempty"`
	Approval                *appv1.SessionApproval        `json:"approval,omitempty"`
	GroupPolicy             *effectiveGroupPolicy         `json:"groupPolicy,omitempty"`
	Baseline                *permission.ScopeBaseline     `json:"baseline,omitempty"`
	Namespaces              []string                      `json:"namespaces,omitempty"`
	Resources               []effectiveResourceView       `json:"resources"`
	Truncated               bool                          `json:"truncated"`
	GeneratedAt             string                        `json:"generatedAt"`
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
		GeneratedAt:             time.Now().UTC().Format(time.RFC3339),
	}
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
			Namespace:       object.GetNamespace(),
			UID:             string(object.GetUID()),
			GVK:             object.GroupVersionKind(),
			Name:            object.GetName(),
			ResourceVersion: object.GetResourceVersion(),
			Labels:          object.GetLabels(),
			Annotations:     object.GetAnnotations(),
		}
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
