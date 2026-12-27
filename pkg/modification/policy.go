/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
	// AutoApprovedKinds maps a workload kind named by the session policy's
	// resource-type switch to that session's policy reference. Only the session
	// policy can populate it; administrator guardrails cannot broaden approval.
	AutoApprovedKinds map[string]appv1.ObjectRef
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

// SessionApprovalIsEmpty reports whether an embedded policy carries no effect:
// it is nil, or only the default Manual action with no timeout, tool
// restriction or default-approved member. The API normalizes such a value to
// nil so a cleared policy does not pretend to be configured.
func SessionApprovalIsEmpty(approval *appv1.SessionModificationApproval) bool {
	if approval == nil {
		return true
	}
	if approval.DecisionTimeout != nil || len(approval.AllowedTools) > 0 || len(approval.DefaultApprovedMembers) > 0 || len(approval.AutoApprovedKinds) > 0 {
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
	if err := validateAutoApprovedKinds(approval.DefaultAction, approval.AllowedTools, approval.AutoApprovedKinds); err != nil {
		return err
	}
	if err := validateDefaultApprovedMembers(approval.DefaultAction, approval.AllowedTools, approval.DefaultApprovedMembers, true); err != nil {
		return err
	}
	return validateAutoApprovedKindOverlap(approval)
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
	if err := validateAutoApprovedKinds(approval.DefaultAction, approval.AllowedTools, approval.AutoApprovedKinds); err != nil {
		return err
	}
	if err := validateDefaultApprovedMembers(approval.DefaultAction, approval.AllowedTools, approval.DefaultApprovedMembers, false); err != nil {
		return err
	}
	return validateAutoApprovedKindOverlap(approval)
}

// validateAutoApprovedKindOverlap keeps a type switch and a per-member grant
// from naming the same kind. The two would grant different scopes (the whole
// kind versus one pinned object), so neither could be read as narrowing the
// other; a policy must choose one.
func validateAutoApprovedKindOverlap(approval *appv1.SessionModificationApproval) error {
	if approval == nil || len(approval.AutoApprovedKinds) == 0 || len(approval.DefaultApprovedMembers) == 0 {
		return nil
	}
	auto := make(map[string]bool, len(approval.AutoApprovedKinds))
	for _, kind := range approval.AutoApprovedKinds {
		auto[kind] = true
	}
	for _, member := range approval.DefaultApprovedMembers {
		if auto[member.Kind] {
			return fmt.Errorf("the resource type %s is auto-approved as a whole, so the default-approved member %s/%s is redundant; remove one of the two rules", member.Kind, member.Namespace, member.Name)
		}
	}
	return nil
}

func validateAutoApprovedKinds(action appv1.ModificationPolicyDefaultAction, allowedTools []appv1.ToolName, kinds []string) error {
	if len(kinds) == 0 {
		return nil
	}
	if action == appv1.ModificationPolicyDefaultActionReject {
		return fmt.Errorf("a session policy with default action Reject cannot also auto-approve resource types")
	}
	allowed := make(map[appv1.ToolName]bool, len(allowedTools))
	for _, tool := range allowedTools {
		allowed[tool] = true
	}
	seen := make(map[string]bool, len(kinds))
	for _, kind := range kinds {
		switch kind {
		case "Deployment", "StatefulSet", "DaemonSet":
		default:
			return fmt.Errorf("the auto-approved resource type %q is not a supported modification target", kind)
		}
		if seen[kind] {
			return fmt.Errorf("the auto-approved resource type %q is listed twice", kind)
		}
		seen[kind] = true
		compatible := false
		for _, tool := range requestTools {
			if len(allowed) > 0 && !allowed[tool] {
				continue
			}
			kindsForTool, ok := KindsFor(tool)
			if !ok {
				continue
			}
			for _, targetKind := range kindsForTool {
				if targetKind == kind {
					compatible = true
					break
				}
			}
			if compatible {
				break
			}
		}
		if !compatible {
			return fmt.Errorf("the auto-approved resource type %q has no modification tool allowed by the policy", kind)
		}
	}
	return nil
}

func validateCommonPolicyFields(action appv1.ModificationPolicyDefaultAction, timeout *metav1.Duration, allowedTools []appv1.ToolName) error {
	switch action {
	case "", appv1.ModificationPolicyDefaultActionManual, appv1.ModificationPolicyDefaultActionReject:
	default:
		return fmt.Errorf("the policy default action %q is neither Manual nor Reject", action)
	}
	if timeout != nil {
		d := timeout.Duration
		if d < MinDecisionTimeout || d > MaxDecisionTimeout {
			return fmt.Errorf("the policy decision timeout must be between %s and %s", MinDecisionTimeout, MaxDecisionTimeout)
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
	resolution := PolicyResolution{AllowedTools: map[appv1.ToolName]bool{}, AutoApprovedKinds: map[string]appv1.ObjectRef{}}
	var toolsRestricted bool

	apply := func(ref appv1.ObjectRef, action appv1.ModificationPolicyDefaultAction, timeout *metav1.Duration, allowedTools []appv1.ToolName, members []appv1.ModificationDefaultApproval, autoKinds []string) {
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
		for _, kind := range autoKinds {
			if _, exists := resolution.AutoApprovedKinds[kind]; !exists {
				resolution.AutoApprovedKinds[kind] = ref
			}
		}
	}

	if session != nil && session.Approval != nil && match.SessionUID != "" && match.Owner != "" &&
		session.Ref.UID == match.SessionUID && session.Owner == match.Owner &&
		ValidateSessionApproval(session.Approval) == nil {
		apply(session.Ref, session.Approval.DefaultAction, session.Approval.DecisionTimeout,
			session.Approval.AllowedTools, session.Approval.DefaultApprovedMembers, session.Approval.AutoApprovedKinds)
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
			policy.Spec.DefaultAction, policy.Spec.DecisionTimeout, policy.Spec.AllowedTools, nil, nil)
	}
	if !toolsRestricted {
		resolution.AllowedTools = nil
	}
	if len(resolution.AutoApprovedKinds) == 0 {
		resolution.AutoApprovedKinds = nil
	}
	return resolution
}

// EffectiveDeadline returns now + the shortest applicable timeout. A policy
// cannot lengthen the platform default; a request may only shorten it.
func EffectiveDeadline(now time.Time, requested *metav1.Duration, resolution PolicyResolution) time.Time {
	timeout := DefaultDecisionTimeout
	if resolution.ShortestPolicy > 0 && resolution.ShortestPolicy < timeout {
		timeout = resolution.ShortestPolicy
	}
	if requested != nil && requested.Duration > 0 && requested.Duration < timeout {
		timeout = requested.Duration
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

// AutoApprovedKindFor returns the session policy reference that auto-approves
// this target kind when its resource-type switch is on. The caller still
// checks live declared membership, target UID and the owner's RBAC. A stored
// policy cannot combine a type switch and a per-member grant of the same kind,
// so the two rules never compete for one target.
func AutoApprovedKindFor(tool appv1.ToolName, target appv1.ModificationTarget, resolution PolicyResolution) (appv1.ObjectRef, bool) {
	if resolution.Reject {
		return appv1.ObjectRef{}, false
	}
	ref, ok := resolution.AutoApprovedKinds[target.Kind]
	if !ok {
		return appv1.ObjectRef{}, false
	}
	kinds, ok := KindsFor(tool)
	if !ok {
		return appv1.ObjectRef{}, false
	}
	for _, kind := range kinds {
		if kind == target.Kind {
			return ref, true
		}
	}
	return appv1.ObjectRef{}, false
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
