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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	// DefaultDecisionTimeout is the platform's default absolute decision window.
	DefaultDecisionTimeout = 15 * time.Minute

	// MinDecisionTimeout is the shortest a policy may set.
	MinDecisionTimeout = time.Minute

	// MaxDecisionTimeout is the longest a policy or request may set.
	MaxDecisionTimeout = 24 * time.Hour
)

// PolicyMatch is the target context a policy is matched against.
type PolicyMatch struct {
	Owner      string
	SessionUID string
	Tenant     string
	Project    string
}

// PolicyResolution is the combined effect of every applicable administrator
// guardrail. Every field is conservative: Reject wins, the shortest timeout
// wins, and a non-nil AllowedTools means the intersection of all policies that
// named tools. Pre-approval comes from the session's own spec.approval rules and
// is not carried here.
type PolicyResolution struct {
	defaults       []appv1.SessionApproval
	Reject         bool
	RejectedBy     *appv1.ObjectRef
	Policies       []appv1.ObjectRef
	AllowedTools   map[appv1.ToolName]bool
	ShortestPolicy time.Duration
}

// SessionDecisionTimeout returns the decision window the session owner set
// explicitly on spec.approval, or nil when the session inherits the window from
// administrator guardrails or the platform default.
func SessionDecisionTimeout(session *appv1.AgentSession) *metav1.Duration {
	if session == nil || session.Spec.Approval == nil {
		return nil
	}
	return session.Spec.Approval.DecisionTimeout
}

// ValidateDecisionTimeout checks the legal range of a decision window. The
// platform accepts one minute to twenty-four hours; a value outside that range
// would either deny by inaction or hold an approval open indefinitely.
func ValidateDecisionTimeout(timeout *metav1.Duration) error {
	if timeout == nil {
		return nil
	}
	d := timeout.Duration
	if d < MinDecisionTimeout || d > MaxDecisionTimeout {
		return fmt.Errorf("the policy decision timeout must be between %s and %s", MinDecisionTimeout, MaxDecisionTimeout)
	}
	return nil
}

// PolicyName derives the deterministic guardrail policy object name for one
// scope key.
func PolicyName(scope appv1.ModificationPolicyScope, key string) string {
	sum := sha256.Sum256([]byte(string(scope) + "\x00" + key))
	return "map-" + string(scope) + "-" + hex.EncodeToString(sum[:])[:12]
}

// PolicyKey returns the identity part of an administrator guardrail for its
// scope.
func PolicyKey(policy *appv1.ModificationApprovalPolicy) string {
	if policy == nil {
		return ""
	}
	switch policy.Spec.Scope {
	case appv1.ModificationPolicyScopeTenant:
		return policy.Spec.Tenant
	case appv1.ModificationPolicyScopeProject:
		return policy.Spec.Project
	case appv1.ModificationPolicyScopePlatform:
		return ""
	default:
		return ""
	}
}

// ValidatePolicy checks an administrator guardrail's static constraints. It
// refuses an over-broad or meaningless policy rather than guessing its intent.
func ValidatePolicy(policy *appv1.ModificationApprovalPolicy) error {
	if policy == nil {
		return fmt.Errorf("a policy is required")
	}
	spec := &policy.Spec
	switch spec.Scope {
	case appv1.ModificationPolicyScopeTenant:
		if spec.Tenant == "" || spec.Project != "" {
			return fmt.Errorf("a tenant guardrail needs only a tenant")
		}
	case appv1.ModificationPolicyScopeProject:
		if spec.Project == "" || spec.Tenant != "" {
			return fmt.Errorf("a project guardrail needs only a project")
		}
	case appv1.ModificationPolicyScopePlatform:
		if spec.Tenant != "" || spec.Project != "" {
			return fmt.Errorf("a platform guardrail names no scope identity")
		}
	default:
		return fmt.Errorf("the policy scope %q is not an administrator guardrail scope; session policies live on the AgentSession", spec.Scope)
	}
	if err := validateCommonPolicyFields(spec.DefaultAction, spec.DecisionTimeout, spec.AllowedTools); err != nil {
		return err
	}
	return ValidateApproval(&appv1.SessionApproval{KindRules: spec.KindRules, ResourceRules: spec.ResourceRules})
}

func validateCommonPolicyFields(action appv1.ModificationPolicyDefaultAction, timeout *metav1.Duration, allowedTools []appv1.ToolName) error {
	switch action {
	case "", appv1.ModificationPolicyDefaultActionManual, appv1.ModificationPolicyDefaultActionAuto, appv1.ModificationPolicyDefaultActionReject:
	default:
		return fmt.Errorf("the policy default action %q must be Manual, Auto or Reject", action)
	}
	if timeout != nil {
		if err := ValidateDecisionTimeout(timeout); err != nil {
			return err
		}
	}
	seen := make(map[appv1.ToolName]bool, len(allowedTools))
	for _, tool := range allowedTools {
		if !IsRequestTool(tool) {
			return fmt.Errorf("the policy names %q, which is not a request-only modification tool", tool)
		}
		if seen[tool] {
			return fmt.Errorf("the policy names the tool %q twice", tool)
		}
		seen[tool] = true
	}
	return nil
}

// Matches reports whether an administrator guardrail applies to one target
// and owner context.
func Matches(policy *appv1.ModificationApprovalPolicy, match PolicyMatch) bool {
	if policy == nil {
		return false
	}
	switch policy.Spec.Scope {
	case appv1.ModificationPolicyScopeTenant:
		return match.Tenant != "" && policy.Spec.Tenant == match.Tenant
	case appv1.ModificationPolicyScopeProject:
		return match.Project != "" && policy.Spec.Project == match.Project
	case appv1.ModificationPolicyScopePlatform:
		return true
	default:
		return false
	}
}

// ResolvePolicies combines every applicable administrator guardrail. The
// caller passes the guardrails stored in the platform namespace; only matches
// are considered. The session's own approval rules are not a policy object and
// are applied by the shared decision above this inherited layer.
func ResolvePolicies(guardrails []appv1.ModificationApprovalPolicy, match PolicyMatch) PolicyResolution {
	resolution := PolicyResolution{AllowedTools: map[appv1.ToolName]bool{}}
	var toolsRestricted bool

	apply := func(ref appv1.ObjectRef, action appv1.ModificationPolicyDefaultAction, timeout *metav1.Duration, allowedTools []appv1.ToolName) {
		resolution.Policies = append(resolution.Policies, ref)
		if action == appv1.ModificationPolicyDefaultActionReject && !resolution.Reject {
			resolution.Reject = true
			r := ref
			resolution.RejectedBy = &r
		}
		if timeout != nil && timeout.Duration > 0 {
			if resolution.ShortestPolicy == 0 || timeout.Duration < resolution.ShortestPolicy {
				resolution.ShortestPolicy = timeout.Duration
			}
		}
		if len(allowedTools) > 0 {
			next := make(map[appv1.ToolName]bool, len(allowedTools))
			for _, tool := range allowedTools {
				if !toolsRestricted || resolution.AllowedTools[tool] {
					next[tool] = true
				}
			}
			resolution.AllowedTools = next
			toolsRestricted = true
		}
	}

	matched := make([]appv1.ModificationApprovalPolicy, 0, len(guardrails))
	for i := range guardrails {
		policy := &guardrails[i]
		if Matches(policy, match) && ValidatePolicy(policy) == nil {
			matched = append(matched, *policy)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })
	for i := range matched {
		policy := &matched[i]
		action := appv1.ApprovalAction(policy.Spec.DefaultAction)
		if action == "Reject" {
			action = appv1.ApprovalActionDeny
		}
		resolution.defaults = append(resolution.defaults, appv1.SessionApproval{DefaultAction: action, KindRules: policy.Spec.KindRules, ResourceRules: policy.Spec.ResourceRules})
		apply(appv1.ObjectRef{Namespace: policy.Namespace, Name: policy.Name, UID: string(policy.UID)},
			policy.Spec.DefaultAction, policy.Spec.DecisionTimeout, policy.Spec.AllowedTools)
	}
	if !toolsRestricted {
		resolution.AllowedTools = nil
	}
	return resolution
}

// EffectiveDeadline returns now + the decision window that applies to a
// submission. An explicit session decision timeout replaces the window inherited
// from administrator guardrails: it may shorten or lengthen it, because the
// session owner chose it for that session. Without one, the shortest applicable
// guardrail wins; without either, the platform default applies. A request cannot
// move its own deadline, and an already stored deadline is never recomputed.
func EffectiveDeadline(now time.Time, session *metav1.Duration, resolution PolicyResolution) time.Time {
	timeout := DefaultDecisionTimeout
	if session != nil && session.Duration > 0 {
		timeout = session.Duration
	} else if resolution.ShortestPolicy > 0 {
		timeout = resolution.ShortestPolicy
	}
	if timeout > MaxDecisionTimeout {
		timeout = MaxDecisionTimeout
	}
	return now.Add(timeout)
}

// AllowedTool reports whether a policy resolution permits one request tool.
func AllowedTool(tool appv1.ToolName, resolution PolicyResolution) bool {
	if resolution.AllowedTools == nil {
		return IsRequestTool(tool)
	}
	return resolution.AllowedTools[tool]
}

// RefOf turns an administrator guardrail into the status reference recorded on
// a request.
func RefOf(policy appv1.ModificationApprovalPolicy) appv1.ObjectRef {
	return appv1.ObjectRef{Namespace: policy.Namespace, Name: policy.Name, UID: string(policy.UID)}
}

// RefKey is a compact map key for an ObjectRef.
func RefKey(ref appv1.ObjectRef) string {
	return ref.Namespace + "/" + ref.Name + "/" + ref.UID
}

// InheritedAction resolves each matching administrator policy before combining
// scopes. Explicit session rules and defaults are applied above this result.
func (r PolicyResolution) InheritedAction(target ApprovalTarget, op appv1.ApprovalOperation) appv1.ApprovalAction {
	result := appv1.ApprovalActionManual
	for i := range r.defaults {
		action := DecideApproval(ApprovalConstraints{Session: &r.defaults[i]}, target, op).Action
		if i == 0 || actionRank(action) < actionRank(result) {
			result = action
		}
	}
	return result
}
