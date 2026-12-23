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

package permission

import (
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/kinds"
)

// KindPolicy is a resource group's allowed/denied resource-type policy.
//
// It is the group's own boundary, so it applies to every operation a session
// carries out, not only to the baseline or to the member candidate picker. An
// environment anchor is the structural node the group holds and is exempt: the
// policy speaks about the environment's resources. The zero value allows every
// kind, which is what a group with no scope policy means.
type KindPolicy struct {
	Allowed []schema.GroupKind
	Denied  []schema.GroupKind

	// AllowedObjects, when set, is the only set of concrete objects a session
	// may reach. Denial still wins.
	AllowedObjects []appv1.TargetObject

	// DeniedObjects is refused even when AllowedObjects is empty.
	DeniedObjects []appv1.TargetObject
}

// KindPolicyOf reads a group's scope into a KindPolicy.
func KindPolicyOf(scope appv1.Scope) KindPolicy {
	return KindPolicy{
		Allowed:        parseScopeKinds(scope.AllowedKinds),
		Denied:         parseScopeKinds(scope.DeniedKinds),
		AllowedObjects: append([]appv1.TargetObject(nil), scope.AllowedObjects...),
		DeniedObjects:  append([]appv1.TargetObject(nil), scope.DeniedObjects...),
	}
}

func parseScopeKinds(values []string) []schema.GroupKind {
	out := make([]schema.GroupKind, 0, len(values))
	for _, value := range values {
		if gk := kinds.Parse(value); gk.Kind != "" {
			out = append(out, gk)
		}
	}
	return out
}

// Refuses reports whether a resource kind is outside the group's policy. The
// deny list wins over the allow list, which is the rule the declaration path
// used before; the policy can only narrow what an authorization grants.
// RefusesTarget reports whether the group's kind and object policy refuses one
// target. A deny wins over an allow, and a non-empty allow-list refuses every
// object it does not name. A policy that names no kinds and no objects allows
// what no deny names.
func (p KindPolicy) RefusesTarget(target Target) bool {
	if len(p.DeniedObjects) > 0 && containsObject(p.DeniedObjects, target) {
		return true
	}
	if len(p.AllowedObjects) > 0 && !containsObject(p.AllowedObjects, target) {
		return true
	}
	return p.Refuses(target.GVK)
}

func (p KindPolicy) Refuses(gvk schema.GroupVersionKind) bool {
	gk := gvk.GroupKind()
	for _, denied := range p.Denied {
		if denied == gk {
			return true
		}
	}
	if len(p.Allowed) == 0 {
		return false
	}
	for _, allowed := range p.Allowed {
		if allowed == gk {
			return false
		}
	}
	return true
}
