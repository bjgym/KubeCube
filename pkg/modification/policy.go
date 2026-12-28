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

	// MaxDefaultApprovedMembers bounds a session policy's standing grants.
	MaxDefaultApprovedMembers = 32
)

// PolicyMatch is the target context a policy is matched against.
type PolicyMatch struct {
	Owner      string
	SessionUID string
	Tenant     string
	Project    string
}

// SessionPolicy is the session-embedded policy plus the identity of the
// session carrying it. There is no standalone session policy object: the
// reference recorded on a request is the AgentSession itself.
type SessionPolicy struct {
	Ref      appv1.ObjectRef
	Owner    string
	Approval *appv1.SessionModificationApproval
}

// ResolvedDefaultApproval is one standing member grant from a matched session
// policy.
type ResolvedDefaultApproval struct {
	Policy appv1.ObjectRef
	Member appv1.ModificationDefaultApproval
}

// PolicyResolution is the combined effect of every applicable policy. Every
// restrictive field is conservative: Reject wins, the shortest timeout wins,
// and a non-nil AllowedTools means the intersection of all policies that named
// tools. The only permissive field is a session policy's explicit standing
// grants, which are still subject to Reject, AllowedTools and live checks.
type PolicyResolution struct {
	Reject           bool
	RejectedBy       *appv1.ObjectRef
	Policies         []appv1.ObjectRef
	AllowedTools     map[appv1.ToolName]bool
	ShortestPolicy   time.Duration
	DefaultApprovals []ResolvedDefaultApproval
}

// SessionPolicyOf returns the embedded policy of a session, if any. The session
// metadata is its policy reference.
func SessionPolicyOf(session *appv1.AgentSession) *SessionPolicy {
	if session == nil || session.Spec.ModificationApproval == nil {
		return nil
	}
	return &SessionPolicy{
		Ref: appv1.ObjectRef{
			Namespace: session.Namespace,
			Name:      session.Name,
			UID:       string(session.UID),
		},
		Owner:    session.Spec.Owner.User,
		Approval: session.Spec.ModificationApproval,
	}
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

// SessionApprovalIsEmpty reports whether an embedded policy carries no effect:
// it is nil, or only the default Manual action with no timeout, tool
// restriction or default-approved member. The API normalizes such a value to
// nil so a cleared policy does not pretend to be configured.
func SessionApprovalIsEmpty(approval *appv1.SessionModificationApproval) bool {
	if approval == nil {
		return true
	}
	if approval.DecisionTimeout != nil || len(approval.AllowedTools) > 0 || len(approval.DefaultApprovedMembers) > 0 {
		return false
	}
	return approval.DefaultAction == "" || approval.DefaultAction == appv1.ModificationPolicyDefaultActionManual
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
	return nil
}

// ValidateSessionApproval checks the static constraints of the policy embedded
// in an AgentSession. Live facts (the session owner's RBAC, declared group
// membership and resolved member UIDs) are checked by the API before storing it.
func ValidateSessionApproval(approval *appv1.SessionModificationApproval) error {
	if approval == nil {
		return nil
	}
	if err := validateCommonPolicyFields(approval.DefaultAction, approval.DecisionTimeout, approval.AllowedTools); err != nil {
		return err
	}
	return validateDefaultApprovedMembers(approval.DefaultAction, approval.AllowedTools, approval.DefaultApprovedMembers, true)
}

// ValidateSessionApprovalRequest checks the same static rules as
// ValidateSessionApproval but tolerates a blank member UID: the API resolves
// that from the live declared member before storing the policy. The full
// validation (and the webhook) requires every stored member to carry its UID.
func ValidateSessionApprovalRequest(approval *appv1.SessionModificationApproval) error {
	if approval == nil {
		return nil
	}
	if err := validateCommonPolicyFields(approval.DefaultAction, approval.DecisionTimeout, approval.AllowedTools); err != nil {
		return err
	}
	return validateDefaultApprovedMembers(approval.DefaultAction, approval.AllowedTools, approval.DefaultApprovedMembers, false)
}

func validateCommonPolicyFields(action appv1.ModificationPolicyDefaultAction, timeout *metav1.Duration, allowedTools []appv1.ToolName) error {
	switch action {
	case "", appv1.ModificationPolicyDefaultActionManual, appv1.ModificationPolicyDefaultActionReject:
	default:
		return fmt.Errorf("the policy default action %q is neither Manual nor Reject", action)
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

func validateDefaultApprovedMembers(action appv1.ModificationPolicyDefaultAction, allowedTools []appv1.ToolName, defaultApproved []appv1.ModificationDefaultApproval, requireUID bool) error {
	if len(defaultApproved) == 0 {
		return nil
	}
	if action == appv1.ModificationPolicyDefaultActionReject {
		return fmt.Errorf("a session policy with default action Reject cannot also list default-approved members")
	}
	if len(defaultApproved) > MaxDefaultApprovedMembers {
		return fmt.Errorf("a session policy may list at most %d default-approved members", MaxDefaultApprovedMembers)
	}
	allowed := make(map[appv1.ToolName]bool, len(allowedTools))
	for _, tool := range allowedTools {
		allowed[tool] = true
	}
	members := make(map[string]bool, len(defaultApproved))
	for _, member := range defaultApproved {
		if member.Cluster == "" || member.Namespace == "" || member.Kind == "" || member.Name == "" || (requireUID && member.UID == "") {
			return fmt.Errorf("a default-approved member must name its cluster, namespace, kind, name and UID")
		}
		if member.Kind != "Deployment" && member.Kind != "StatefulSet" && member.Kind != "DaemonSet" {
			return fmt.Errorf("the default-approved member kind %q is not a supported modification target", member.Kind)
		}
		if len(member.Tools) == 0 {
			return fmt.Errorf("a default-approved member must name at least one request tool")
		}
		seenTools := make(map[appv1.ToolName]bool, len(member.Tools))
		for _, tool := range member.Tools {
			if tool == appv1.ToolRequestCreateDeployment {
				return fmt.Errorf("a new Deployment has no existing member for standing approval")
			}
			if !IsRequestTool(tool) {
				return fmt.Errorf("the default-approved member names %q, which is not a request-only modification tool", tool)
			}
			if seenTools[tool] {
				return fmt.Errorf("the default-approved member names the tool %q twice", tool)
			}
			seenTools[tool] = true
			kinds, ok := KindsFor(tool)
			if !ok {
				return fmt.Errorf("the default-approved tool %q has no target kinds", tool)
			}
			supported := false
			for _, kind := range kinds {
				if kind == member.Kind {
					supported = true
					break
				}
			}
			if !supported {
				return fmt.Errorf("the default-approved tool %q cannot target a %s", tool, member.Kind)
			}
			if len(allowed) > 0 && !allowed[tool] {
				return fmt.Errorf("the default-approved tool %q is not in the policy's allowed tools", tool)
			}
		}
		key := member.Cluster + "\x00" + member.Namespace + "\x00" + member.Kind + "\x00" + member.Name + "\x00" + member.UID
		if members[key] {
			return fmt.Errorf("the default-approved member %s/%s %s/%s is listed twice", member.Kind, member.Name, member.Cluster, member.Namespace)
		}
		members[key] = true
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

// ResolvePolicies combines the session's embedded policy (when it applies to
// the submitting session and owner) with every applicable administrator
// guardrail. The caller passes the guardrails stored in the platform namespace;
// only matches are considered. The session policy is recorded first, and its
// default-approved members are the only permissive element.
func ResolvePolicies(guardrails []appv1.ModificationApprovalPolicy, session *SessionPolicy, match PolicyMatch) PolicyResolution {
	resolution := PolicyResolution{AllowedTools: map[appv1.ToolName]bool{}}
	var toolsRestricted bool

	apply := func(ref appv1.ObjectRef, action appv1.ModificationPolicyDefaultAction, timeout *metav1.Duration, allowedTools []appv1.ToolName, members []appv1.ModificationDefaultApproval) {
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
		for _, member := range members {
			resolution.DefaultApprovals = append(resolution.DefaultApprovals, ResolvedDefaultApproval{
				Policy: ref,
				Member: member,
			})
		}
	}

	if session != nil && session.Approval != nil && match.SessionUID != "" && match.Owner != "" &&
		session.Ref.UID == match.SessionUID && session.Owner == match.Owner &&
		ValidateSessionApproval(session.Approval) == nil {
		// The session's decision window lives on the AgentSession approval
		// (spec.approval.decisionTimeout); the retired embedded modification
		// policy's timeout no longer contributes to the deadline.
		apply(session.Ref, session.Approval.DefaultAction, nil,
			session.Approval.AllowedTools, session.Approval.DefaultApprovedMembers)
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
		apply(appv1.ObjectRef{Namespace: policy.Namespace, Name: policy.Name, UID: string(policy.UID)},
			policy.Spec.DefaultAction, policy.Spec.DecisionTimeout, policy.Spec.AllowedTools, nil)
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

// DefaultApprovalFor returns the standing grant that names this tool and target
// identity (cluster, namespace, kind, name). The caller must compare the pinned
// target UID and verify live membership, RBAC and the policy resolution before
// treating the grant as effective. The first match wins; duplicate entries are
// rejected when the policy is validated.
func DefaultApprovalFor(tool appv1.ToolName, target appv1.ModificationTarget, resolution PolicyResolution) (*ResolvedDefaultApproval, bool) {
	if tool == appv1.ToolRequestCreateDeployment {
		return nil, false
	}
	for i := range resolution.DefaultApprovals {
		entry := &resolution.DefaultApprovals[i]
		if entry.Member.Cluster != target.Cluster || entry.Member.Namespace != target.Namespace ||
			entry.Member.Kind != target.Kind || entry.Member.Name != target.Name {
			continue
		}
		for _, granted := range entry.Member.Tools {
			if granted == tool {
				return entry, true
			}
		}
	}
	return nil, false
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
