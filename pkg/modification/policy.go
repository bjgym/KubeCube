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
)

// PolicyMatch is the target context a policy is matched against.
type PolicyMatch struct {
	Owner   string
	Tenant  string
	Project string
}

// PolicyResolution is the combined effect of every applicable policy. Every
// field is restrictive: Reject wins, the shortest timeout wins, and a non-nil
// AllowedTools means the intersection of all policies that named tools.
type PolicyResolution struct {
	Reject         bool
	RejectedBy     *appv1.ObjectRef
	Policies       []appv1.ObjectRef
	AllowedTools   map[appv1.ToolName]bool
	ShortestPolicy time.Duration
}

// PolicyName derives the deterministic policy object name for one scope key.
func PolicyName(scope appv1.ModificationPolicyScope, key string) string {
	sum := sha256.Sum256([]byte(string(scope) + "\x00" + key))
	return "map-" + string(scope) + "-" + hex.EncodeToString(sum[:])[:12]
}

// PolicyKey returns the identity part of the policy for its scope.
func PolicyKey(policy *appv1.ModificationApprovalPolicy) string {
	if policy == nil {
		return ""
	}
	switch policy.Spec.Scope {
	case appv1.ModificationPolicyScopeOwner:
		return policy.Spec.Owner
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

// ValidatePolicy checks the constraints webhook and API both accept. It
// refuses an over-broad or meaningless policy rather than guessing its intent.
func ValidatePolicy(policy *appv1.ModificationApprovalPolicy) error {
	if policy == nil {
		return fmt.Errorf("a policy is required")
	}
	spec := &policy.Spec
	switch spec.Scope {
	case appv1.ModificationPolicyScopeOwner:
		if spec.Owner == "" || spec.Tenant != "" || spec.Project != "" {
			return fmt.Errorf("an owner policy needs only an owner")
		}
	case appv1.ModificationPolicyScopeTenant:
		if spec.Tenant == "" || spec.Owner != "" || spec.Project != "" {
			return fmt.Errorf("a tenant policy needs only a tenant")
		}
	case appv1.ModificationPolicyScopeProject:
		if spec.Project == "" || spec.Owner != "" || spec.Tenant != "" {
			return fmt.Errorf("a project policy needs only a project")
		}
	case appv1.ModificationPolicyScopePlatform:
		if spec.Owner != "" || spec.Tenant != "" || spec.Project != "" {
			return fmt.Errorf("a platform policy names no scope identity")
		}
	default:
		return fmt.Errorf("the policy scope %q is not one this platform records", spec.Scope)
	}
	switch spec.DefaultAction {
	case "", appv1.ModificationPolicyDefaultActionManual, appv1.ModificationPolicyDefaultActionReject:
	default:
		return fmt.Errorf("the policy default action %q is neither Manual nor Reject", spec.DefaultAction)
	}
	if spec.DecisionTimeout != nil {
		d := spec.DecisionTimeout.Duration
		if d < MinDecisionTimeout || d > MaxDecisionTimeout {
			return fmt.Errorf("the policy decision timeout must be between %s and %s", MinDecisionTimeout, MaxDecisionTimeout)
		}
	}
	seen := make(map[appv1.ToolName]bool, len(spec.AllowedTools))
	for _, tool := range spec.AllowedTools {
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

// Matches reports whether a policy applies to one target/owner context.
func Matches(policy *appv1.ModificationApprovalPolicy, match PolicyMatch) bool {
	if policy == nil {
		return false
	}
	switch policy.Spec.Scope {
	case appv1.ModificationPolicyScopeOwner:
		return policy.Spec.Owner == match.Owner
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

// ResolvePolicies combines every policy that applies to a target. The caller
// passes all policies in the platform namespace; only matches are considered.
func ResolvePolicies(policies []appv1.ModificationApprovalPolicy, match PolicyMatch) PolicyResolution {
	matched := make([]appv1.ModificationApprovalPolicy, 0, len(policies))
	for i := range policies {
		policy := &policies[i]
		if Matches(policy, match) {
			if ValidatePolicy(policy) == nil {
				matched = append(matched, *policy)
			}
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Name < matched[j].Name })

	resolution := PolicyResolution{AllowedTools: map[appv1.ToolName]bool{}}
	var toolsRestricted bool
	for i := range matched {
		policy := &matched[i]
		ref := appv1.ObjectRef{Namespace: policy.Namespace, Name: policy.Name, UID: string(policy.UID)}
		resolution.Policies = append(resolution.Policies, ref)
		if policy.Spec.DefaultAction == appv1.ModificationPolicyDefaultActionReject && !resolution.Reject {
			resolution.Reject = true
			r := ref
			resolution.RejectedBy = &r
		}
		if policy.Spec.DecisionTimeout != nil && policy.Spec.DecisionTimeout.Duration > 0 {
			if resolution.ShortestPolicy == 0 || policy.Spec.DecisionTimeout.Duration < resolution.ShortestPolicy {
				resolution.ShortestPolicy = policy.Spec.DecisionTimeout.Duration
			}
		}
		if len(policy.Spec.AllowedTools) > 0 {
			next := make(map[appv1.ToolName]bool, len(policy.Spec.AllowedTools))
			for _, tool := range policy.Spec.AllowedTools {
				if !toolsRestricted || resolution.AllowedTools[tool] {
					next[tool] = true
				}
			}
			resolution.AllowedTools = next
			toolsRestricted = true
		}
	}
	if !toolsRestricted {
		resolution.AllowedTools = nil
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

// RefOf turns a policy into the status reference recorded on a request.
func RefOf(policy appv1.ModificationApprovalPolicy) appv1.ObjectRef {
	return appv1.ObjectRef{Namespace: policy.Namespace, Name: policy.Name, UID: string(policy.UID)}
}

// RefKey is a compact map key for an ObjectRef.
func RefKey(ref appv1.ObjectRef) string {
	return ref.Namespace + "/" + ref.Name + "/" + ref.UID
}
