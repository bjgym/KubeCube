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
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// Scope is what one authorization covers: where it reaches and which objects it
// names. An unset condition constrains nothing, so the conditions are read as
// "and" between fields and as "one of" inside a list.
//
// The zero Scope is deliberately not "everything": a decision that matched an
// empty scope would turn a field somebody forgot to fill in into an
// authorization for the whole cluster. Callers refuse it, and the matcher in
// this package is written to agree.
type Scope struct {
	// Namespaces the authorization reaches. An object in another namespace is
	// outside it even when every other condition matches.
	Namespaces []string

	// Kinds are fully qualified types. A kind alone is ambiguous: two API groups
	// can carry the same kind name, and an authorization written for one of them
	// must not reach the other.
	Kinds []schema.GroupVersionKind

	// MatchLabels is a label selector. An empty map does not constrain.
	MatchLabels map[string]string

	// MatchAnnotations narrows further, after the read: Kubernetes has no
	// annotation selector, so a caller that applies this one has to say so in its
	// answer rather than claim the result is exact.
	MatchAnnotations map[string]string

	// Objects are explicit members, the most specific condition there is.
	Objects []appv1.TargetObject

	// ExcludeKinds subtracts complete types from the match.
	ExcludeKinds []schema.GroupVersionKind

	// ExcludeObjects subtracts explicit objects from the match.
	ExcludeObjects []appv1.TargetObject
}

// Empty reports whether the scope constrains nothing. A decision must refuse an
// empty scope rather than treat it as "everything", because the empty value is
// what a missing field looks like.
func (s Scope) Empty() bool {
	return len(s.Namespaces) == 0 &&
		len(s.Kinds) == 0 &&
		len(s.MatchLabels) == 0 &&
		len(s.MatchAnnotations) == 0 &&
		len(s.Objects) == 0 &&
		len(s.ExcludeKinds) == 0 &&
		len(s.ExcludeObjects) == 0
}

// ScopeOf reads one authorization's scope. A baseline is not one of these: it is
// evaluated against the group's live members, so it has no stored scope at all.
func ScopeOf(spec appv1.AgentPermissionSpec) (Scope, error) {
	kinds, err := ParseKinds(spec.Target.Kinds)
	if err != nil {
		return Scope{}, err
	}
	excludedKinds, err := ParseKinds(spec.Target.ExcludeKinds)
	if err != nil {
		return Scope{}, err
	}

	return Scope{
		Namespaces:       spec.Namespaces,
		Kinds:            kinds,
		MatchLabels:      spec.Target.MatchLabels,
		MatchAnnotations: spec.Target.MatchAnnotations,
		Objects:          spec.Target.Objects,
		ExcludeKinds:     excludedKinds,
		ExcludeObjects:   spec.Target.ExcludeObjects,
	}, nil
}

// ParseKinds reads the "apps/v1/Deployment" spelling the CRD uses for a type.
//
// It is the spelling kubectl prints, and it is parsed in one place because the
// same string is compared with a route's GVK, written into an audit record and
// shown to a reviewer; three parsers would eventually disagree about which type
// a string names.
func ParseKinds(values []string) ([]schema.GroupVersionKind, error) {
	out := make([]schema.GroupVersionKind, 0, len(values))
	for _, value := range values {
		gvk, err := ParseKind(value)
		if err != nil {
			return nil, err
		}
		out = append(out, gvk)
	}
	return out, nil
}

// ParseKind reads one "group/version/Kind" or "version/Kind" string.
func ParseKind(value string) (schema.GroupVersionKind, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return schema.GroupVersionKind{}, fmt.Errorf("an empty kind names no type")
	}

	parts := strings.Split(trimmed, "/")
	switch len(parts) {
	case 1:
		return schema.GroupVersionKind{}, fmt.Errorf("the kind %q carries no version, and a version is what identifies the type", value)
	case 2:
		// version/Kind: the core group, whose API group is the empty string
		// rather than "v1".
		if parts[0] == "" || parts[1] == "" {
			return schema.GroupVersionKind{}, fmt.Errorf("the kind %q is missing its version or its name", value)
		}
		return schema.GroupVersionKind{Group: "", Version: parts[0], Kind: parts[1]}, nil
	case 3:
		if parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return schema.GroupVersionKind{}, fmt.Errorf("the kind %q is missing its group, version or name", value)
		}
		return schema.GroupVersionKind{Group: parts[0], Version: parts[1], Kind: parts[2]}, nil
	default:
		return schema.GroupVersionKind{}, fmt.Errorf("the kind %q is not a group/version/Kind or version/Kind string", value)
	}
}

// FormatKind writes a type back in the spelling ParseKind reads.
func FormatKind(gvk schema.GroupVersionKind) string {
	if gvk.Group == "" {
		return gvk.Version + "/" + gvk.Kind
	}
	return gvk.Group + "/" + gvk.Version + "/" + gvk.Kind
}
