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
	"sort"

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// Matches answers whether one scope covers one target.
//
// Every condition that is set has to hold; a condition that is not set does not
// constrain. The one exception is the namespace list, which an authorization
// always states: an authorization whose namespaces were left empty would
// otherwise reach every namespace in the cluster, and that is the shape a
// half-written object has, not a decision somebody made.
func (s Scope) Matches(target Target) bool {
	// A Secret's content is never reachable, whatever an authorization says: a
	// group can be reproduced in a sandbox without handing over the credentials
	// it was configured with.
	if target.Secret {
		return false
	}

	if len(s.Namespaces) == 0 || !contains(s.Namespaces, target.Namespace) {
		return false
	}

	// An empty kind list means "every namespaced kind", which is what a manual
	// authorization written before a narrower selector existed looks like.
	if len(s.Kinds) > 0 && !containsKind(s.Kinds, target.GVK) {
		return false
	}
	if containsKind(s.ExcludeKinds, target.GVK) {
		return false
	}

	if !hasAll(target.Labels, s.MatchLabels) {
		return false
	}
	if !hasAll(target.Annotations, s.MatchAnnotations) {
		return false
	}

	if len(s.Objects) > 0 && !containsObject(s.Objects, target) {
		return false
	}
	if len(s.ExcludeObjects) > 0 && containsObject(s.ExcludeObjects, target) {
		return false
	}

	return true
}

// Covers answers whether this scope is at least as wide as another: every target
// the other reaches, this one reaches too. It is what absorption is decided on,
// and it is deliberately about reach rather than about the objects that happen
// to exist now.
func (s Scope) Covers(other Scope) bool {
	if !coversStrings(s.Namespaces, other.Namespaces) {
		return false
	}
	if !coversKinds(s.Kinds, other.Kinds) {
		return false
	}
	if !coversMap(s.MatchLabels, other.MatchLabels) {
		return false
	}
	if !coversMap(s.MatchAnnotations, other.MatchAnnotations) {
		return false
	}
	if len(s.Objects) == 0 {
		if len(s.ExcludeKinds) == 0 && len(s.ExcludeObjects) == 0 {
			return true
		}
		return len(other.ExcludeKinds) >= len(s.ExcludeKinds) && coversObjects(s.ExcludeObjects, other.ExcludeObjects)
	}
	return coversObjects(s.Objects, other.Objects)
}

// Specificity ranks how narrow a scope is: an explicit object is narrower than a
// label, which is narrower than a kind, which is narrower than a namespace.
//
// It is used for display and for choosing which authorization to name in an
// answer. It is not used to decide allow against deny: a deny that matches is a
// refusal wherever it sits, because a rule that only refuses the narrower
// authorization is a rule an author cannot reason about.
func (s Scope) Specificity() int {
	rank := 0
	if len(s.Namespaces) > 0 {
		rank += 1
	}
	if len(s.Kinds) > 0 {
		rank += 2
	}
	if len(s.MatchLabels) > 0 || len(s.MatchAnnotations) > 0 {
		rank += 4
	}
	if len(s.Objects) > 0 {
		rank += 8
	}
	return rank
}

// SortedNames returns a copy of a string list in a stable order, so a record
// built from it does not change between two runs of the same input.
func SortedNames(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsKind(kinds []schema.GroupVersionKind, want schema.GroupVersionKind) bool {
	for _, kind := range kinds {
		if kind == want {
			return true
		}
	}
	return false
}

func containsObject(objects []appv1.TargetObject, target Target) bool {
	for _, object := range objects {
		if object.Namespace != target.Namespace || object.Name != target.Name {
			continue
		}
		if object.UID != "" && object.UID != target.UID {
			continue
		}
		gvk, err := ParseKind(object.APIVersion + "/" + object.Kind)
		if err != nil {
			continue
		}
		if gvk == target.GVK {
			return true
		}
	}
	return false
}

func hasAll(have, want map[string]string) bool {
	for key, value := range want {
		if actual, present := have[key]; !present || actual != value {
			return false
		}
	}
	return true
}

func coversStrings(wider, narrower []string) bool {
	// A scope with no namespace matches nothing, so it covers nothing. A scope
	// that is the narrower side with no namespace is covered by anything.
	if len(narrower) == 0 {
		return true
	}
	if len(wider) == 0 {
		return false
	}
	for _, value := range narrower {
		if !contains(wider, value) {
			return false
		}
	}
	return true
}

func coversKinds(wider, narrower []schema.GroupVersionKind) bool {
	// An authorization that lists no kind reaches every namespaced kind, which
	// is how the matcher reads an omitted field; one that lists kinds is narrower
	// than that.
	if len(wider) == 0 {
		return true
	}
	if len(narrower) == 0 {
		return false
	}
	for _, kind := range narrower {
		if !containsKind(wider, kind) {
			return false
		}
	}
	return true
}

// coversMap answers whether the wider selector constrains no more than the
// narrower one: every key it pins is pinned to the same value in the narrower
// one, and a key it does not pin is unconstrained.
func coversMap(wider, narrower map[string]string) bool {
	for key, value := range wider {
		if narrower[key] != value {
			return false
		}
	}
	return true
}

func coversObjects(wider, narrower []appv1.TargetObject) bool {
	// The caller has already handled the case where the wider side pins no
	// object. An authorization that pins objects does not cover one that pins
	// none: the latter reaches every object its other conditions allow.
	if len(narrower) == 0 {
		return false
	}
	for _, want := range narrower {
		found := false
		for _, have := range wider {
			if have.Namespace == want.Namespace && have.Name == want.Name && have.APIVersion == want.APIVersion && have.Kind == want.Kind {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
