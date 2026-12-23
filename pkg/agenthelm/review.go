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

package agenthelm

import (
	"fmt"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Policy is the group's boundary for Helm changes. A group covers one cluster
// and one namespace; Helm may still try to create an object in another
// namespace or a cluster-scoped object, and every such object is outside the
// group unless the caller explicitly allows it.
type Policy struct {
	Cluster   string
	Namespace string

	// AllowedKinds, when set, is the only set of kinds a Helm change may
	// touch. Empty means every kind outside the deny and protected lists.
	AllowedKinds []schema.GroupKind

	// DeniedKinds is refused even when the allow list is empty.
	DeniedKinds []schema.GroupKind

	// ProtectedKinds is refused regardless of the allow list. It is for
	// objects the platform treats as sensitive even when a group allows the
	// kind in general.
	ProtectedKinds []schema.GroupKind

	// AllowedResources, when non-empty, is the session's explicit resource
	// selection. An object outside it is refused even when its kind and
	// namespace are allowed.
	AllowedResources []ResourceRef

	// AllowClusterScoped permits cluster-scoped objects. It is false by
	// default: a resource group is namespace-scoped, and a Helm chart silently
	// creating a ClusterRole is the case this boundary exists to stop.
	AllowClusterScoped bool
}

// Check answers whether one object is inside the group's scope. The zero
// Policy allows every namespaced kind and refuses every cluster-scoped object,
// which is the narrow reading of an unset group boundary.
func (p Policy) Check(ref ResourceRef) error {
	if ref.Kind == "" || ref.Name == "" {
		return fmt.Errorf("the object has no kind or name, so its scope cannot be determined")
	}
	if ref.Namespace == "" {
		if !p.AllowClusterScoped {
			return fmt.Errorf("%s is cluster-scoped, and this group's Helm changes are namespace-scoped", ref)
		}
	} else if p.Namespace != "" && ref.Namespace != p.Namespace {
		return fmt.Errorf("%s is outside the group namespace %q", ref, p.Namespace)
	}

	gk := ref.GroupKind()
	for _, denied := range p.DeniedKinds {
		if denied == gk {
			return fmt.Errorf("%s is refused by the group's kind policy", ref)
		}
	}
	if len(p.AllowedKinds) > 0 {
		allowed := false
		for _, kind := range p.AllowedKinds {
			if kind == gk {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%s is not one of the kinds this group allows", ref)
		}
	}
	protected := make([]schema.GroupKind, 0, len(p.ProtectedKinds)+10)
	protected = append(protected, p.ProtectedKinds...)
	protected = append(protected, PlatformProtectedKinds()...)
	for _, kind := range protected {
		if kind == gk {
			return fmt.Errorf("%s is a protected object and may not be changed by an agent", ref)
		}
	}
	if len(p.AllowedResources) > 0 {
		selected := false
		for _, allowed := range p.AllowedResources {
			if !allowed.SameObject(ref) {
				continue
			}
			if allowed.UID != "" && ref.UID != "" && allowed.UID != ref.UID {
				continue
			}
			selected = true
			break
		}
		if !selected {
			return fmt.Errorf("%s is outside the session's explicit resource selection", ref)
		}
	}
	return nil
}

// PlatformProtectedKinds are the platform's own objects that a Helm change
// may never touch, whatever a group's kind allow list says. They are the
// control-plane records that decide who may use the agent, not application
// resources a chart should own.
func PlatformProtectedKinds() []schema.GroupKind {
	return []schema.GroupKind{
		{Group: "app.kubecube.io", Kind: "ResourceGroup"},
		{Group: "app.kubecube.io", Kind: "AgentSession"},
		{Group: "app.kubecube.io", Kind: "AgentPermission"},
		{Group: "app.kubecube.io", Kind: "AgentEnvironment"},
		{Group: "app.kubecube.io", Kind: "PermissionRequest"},
		{Group: "app.kubecube.io", Kind: "ModificationRequest"},
		{Group: "app.kubecube.io", Kind: "ChangeRequest"},
		{Group: "app.kubecube.io", Kind: "AgentSandboxNetworkPolicy"},
		{Group: "app.kubecube.io", Kind: "ChangeApprovalPolicy"},
		{Group: "app.kubecube.io", Kind: "ModificationApprovalPolicy"},
	}
}

// IsSensitiveResource reports whether an object is one a reviewer should see
// explicitly called out. It is a classification, not a refusal: the group's
// policy decides whether the object may be touched at all.
func IsSensitiveResource(ref ResourceRef) bool {
	switch ref.Kind {
	case "Secret", "ServiceAccount", "Role", "RoleBinding", "ClusterRole",
		"ClusterRoleBinding", "CustomResourceDefinition", "MutatingWebhookConfiguration",
		"ValidatingWebhookConfiguration", "APIService", "Namespace", "Node",
		"PersistentVolume", "StorageClass", "PriorityClass", "RuntimeClass":
		return true
	default:
		return false
	}
}

// SessionState is the live session fact an execution must re-check. A token
// that verified when a change was submitted is not enough: the session can be
// revoked or reach its expiry while the change waits for a person.
type SessionState struct {
	UID             string
	Owner           string
	Phase           string
	ExpiresAt       time.Time
	Revoked         bool
	TokenJTI        string
	CurrentTokenJTI string
}

// Validate is case 14's Helm-side check: a revoked, expired or replaced
// session invalidates every Helm read and write, just as it invalidates the
// Kubernetes and environment tools.
func (s SessionState) Validate(now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	if s.UID == "" {
		return fmt.Errorf("the session has no UID")
	}
	if s.Revoked {
		return fmt.Errorf("the session was revoked")
	}
	if !strings.EqualFold(s.Phase, "Ready") {
		return fmt.Errorf("the session is %q, and only a Ready session may use Helm", s.Phase)
	}
	if s.ExpiresAt.IsZero() {
		return fmt.Errorf("the session has no expiry, and a session without one is not trusted")
	}
	if now.After(s.ExpiresAt) {
		return fmt.Errorf("the session expired at %s", s.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if s.CurrentTokenJTI != "" && s.TokenJTI != s.CurrentTokenJTI {
		return fmt.Errorf("the session's current token id changed, so this token is no longer current")
	}
	return nil
}

func sameBinding(a, b ReleaseBinding) bool {
	if a.Cluster != b.Cluster || a.Namespace != b.Namespace || a.Name != b.Name ||
		a.ReleaseUID != b.ReleaseUID || a.Version != b.Version || a.ChartVersion != b.ChartVersion {
		return false
	}
	if len(a.Resources) != len(b.Resources) {
		return false
	}
	left := a.ResourceSet()
	right := b.ResourceSet()
	for key, leftRef := range left {
		rightRef, ok := right[key]
		if !ok {
			return false
		}
		if leftRef.UID != "" && rightRef.UID != "" && leftRef.UID != rightRef.UID {
			return false
		}
	}
	return true
}

// Finding is one reason a Helm review allows or refuses a change. A fatal
// finding refuses the whole change; a non-fatal one is something a reviewer
// must see.
type Finding struct {
	Code    string       `json:"code"`
	Message string       `json:"message"`
	Ref     *ResourceRef `json:"ref,omitempty"`
	Fatal   bool         `json:"fatal"`
}

// ReviewInput is everything the platform knows about one proposed Helm write.
type ReviewInput struct {
	Operation Operation
	Binding   ReleaseBinding

	// Policy is the group's boundary. The handler converts the group's kind
	// policy into it; the review itself never invents a wider one.
	Policy Policy

	// Bindings is the group's complete binding list. When it is non-empty the
	// input binding must be one of them; an unbound release is never reviewed.
	Bindings []ReleaseBinding

	Current *Release
	Target  *Release

	// Session is required. A review without a live session state is refused,
	// because a Helm change is executable authority, not a stored preference.
	Session *SessionState

	// Plan is the plan the caller computed, when it has one. ReviewChange
	// re-plans from Current and Target and refuses a review whose supplied
	// plan is not the one those inputs produce, so a caller cannot hand the
	// executor a plan that describes other content.
	// +optional
	Plan *Plan

	// Now is the review clock. Zero means time.Now.
	Now time.Time

	// Approved and ApprovalRef are the change-request facts an executor
	// requires. ReviewChange itself ignores them so a proposal can be reviewed
	// before a person has approved it; Executor refuses to run without them.
	Approved    bool
	ApprovalRef string
}

// ReviewResult is the complete answer: whether the change may proceed, what
// its exact plan is and every reason it cannot.
type ReviewResult struct {
	Allowed        bool      `json:"allowed"`
	RequiresChange bool      `json:"requiresChange"`
	Plan           *Plan     `json:"plan,omitempty"`
	PlanDigest     string    `json:"planDigest,omitempty"`
	Findings       []Finding `json:"findings,omitempty"`
}

// Refusal returns the fatal findings as one error, or nil when the change may
// proceed.
func (r ReviewResult) Refusal() error {
	var reasons []string
	for _, finding := range r.Findings {
		if finding.Fatal {
			reasons = append(reasons, finding.Message)
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	return fmt.Errorf("the Helm change was refused: %s", strings.Join(reasons, "; "))
}

// ReviewChange computes the full plan and reviews every object in it. It is
// the single decision used by submission, by the reviewer's preview and by the
// executor's final re-check.
//
// Any object outside the group's scope refuses the whole change. There is no
// partial apply: the plan is reviewed as one unit because Helm executes it as
// one unit.
func ReviewChange(input ReviewInput) ReviewResult {
	now := input.Now
	if now.IsZero() {
		now = time.Now()
	}
	result := ReviewResult{
		RequiresChange: input.Operation.RequiresChange(),
	}
	add := func(code, message string, ref *ResourceRef, fatal bool) {
		result.Findings = append(result.Findings, Finding{
			Code:    code,
			Message: message,
			Ref:     ref,
			Fatal:   fatal,
		})
	}
	refPointer := func(ref ResourceRef) *ResourceRef { return &ref }

	if input.Session == nil {
		add("session.missing", "no live session was supplied, so this Helm change cannot be reviewed", nil, true)
	} else if err := input.Session.Validate(now); err != nil {
		add("session.invalid", err.Error(), nil, true)
	}
	if !input.Operation.Valid() {
		add("operation.invalid", fmt.Sprintf("the Helm operation %q is not supported", input.Operation), nil, true)
	}
	if err := input.Binding.Validate(); err != nil {
		add("binding.invalid", err.Error(), nil, true)
	}
	if input.Policy.Cluster != "" && input.Binding.Cluster != "" && input.Policy.Cluster != input.Binding.Cluster {
		add("policy.cluster", fmt.Sprintf("the policy is for cluster %q, and the Helm release is in %q", input.Policy.Cluster, input.Binding.Cluster), nil, true)
	}
	if input.Policy.Namespace != "" && input.Binding.Namespace != "" && input.Policy.Namespace != input.Binding.Namespace {
		add("policy.namespace", fmt.Sprintf("the policy is for namespace %q, and the Helm release is in %q", input.Policy.Namespace, input.Binding.Namespace), nil, true)
	}
	if len(input.Bindings) > 0 {
		groupBinding, ok := FindBinding(input.Bindings, input.Binding.Ref())
		if !ok {
			add("binding.unknown", fmt.Sprintf("the Helm release %s is not explicitly bound to this group", input.Binding.Ref()), nil, true)
		} else if !sameBinding(groupBinding, input.Binding) {
			add("binding.mismatch", fmt.Sprintf("the Helm release %s binding changed while the change was being reviewed", input.Binding.Ref()), nil, true)
		}
	}

	plan, err := PlanChange(input.Operation, input.Binding, input.Current, input.Target)
	if err != nil {
		add("plan.invalid", err.Error(), nil, true)
		result.Allowed = false
		return result
	}
	if input.Plan != nil && input.Plan.Digest != plan.Digest {
		add("plan.mismatch", "the supplied plan is not the one the supplied revisions produce", nil, true)
	}
	result.Plan = plan
	result.PlanDigest = plan.Digest

	check := func(refs []ResourceRef, hook bool) {
		for _, ref := range refs {
			if err := input.Policy.Check(ref); err != nil {
				code := "resource.out-of-scope"
				if hook {
					code = "hook.out-of-scope"
				}
				add(code, err.Error(), refPointer(ref), true)
				continue
			}
			if IsSensitiveResource(ref) {
				message := fmt.Sprintf("%s is a sensitive object and needs the reviewer's explicit attention", ref)
				if hook {
					message = fmt.Sprintf("%s is a sensitive Helm hook and needs the reviewer's explicit attention", ref)
				}
				add("resource.sensitive", message, refPointer(ref), false)
			}
		}
	}
	check(plan.Before, false)
	check(plan.After, false)
	check(plan.HooksBefore, true)
	check(plan.HooksAfter, true)
	// The binding itself may record objects that are no longer in the live
	// release. Checking them too means a stale binding cannot smuggle an
	// out-of-scope object past this pass.
	check(input.Binding.Resources, false)

	result.Allowed = true
	for _, finding := range result.Findings {
		if finding.Fatal {
			result.Allowed = false
			break
		}
	}
	return result
}
