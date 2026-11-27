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

package permission

import (
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// Absorbed is one authorization that a wider one covers.
type Absorbed struct {
	// Grant is the narrower authorization.
	Grant Grant

	// CoveredBy names the authorization that covers it. It is the closest one
	// that does, not the widest: a chain of three is reported as two links, so a
	// person reading the list sees which authorization to remove to make the
	// narrower one matter again.
	CoveredBy string
}

// Absorb separates the authorizations that a wider one already covers.
//
// The relation is a display and a decision aid, never a widening and never a
// narrowing: the decision always evaluates every authorization in force, so an
// authorization reported here is still enforced exactly as it was. What the
// relation buys is a list a person can read — thirty grants that reduce to four
// — and the "this request is already covered" answer, which spares a reviewer a
// decision nobody needed to make.
//
// Only an Allow absorbs. A Deny is a refusal a person wrote deliberately, and
// hiding it behind a wider Allow would hide the one rule that took something
// away.
func Absorb(grants []Grant) ([]Grant, []Absorbed) {
	allow := make([]Grant, 0, len(grants))
	other := make([]Grant, 0, len(grants))
	for _, grant := range grants {
		if grant.Effect == appv1.PermissionEffectAllow && !grant.Baseline {
			allow = append(allow, grant)
			continue
		}
		other = append(other, grant)
	}

	active := make([]Grant, 0, len(allow))
	absorbed := make([]Absorbed, 0)

	for _, candidate := range allow {
		var best *Grant
		for i := range allow {
			parent := &allow[i]
			if parent.Name == candidate.Name || !covers(*parent, candidate) {
				continue
			}
			// The closest covering authorization is the narrowest one that still
			// covers this grant, which keeps the reported relation one layer deep:
			// in a chain of three, the middle grant is reported against its own
			// parent rather than against the widest one.
			if best == nil || closer(*parent, *best) {
				best = parent
			}
		}

		if best != nil {
			absorbed = append(absorbed, Absorbed{Grant: candidate, CoveredBy: best.Name})
			continue
		}
		active = append(active, candidate)
	}
	// Denies and baselines are never absorbed, and they are always active: the
	// decision reads them, so a caller that dropped them would drop a refusal.
	active = append(active, other...)

	return active, absorbed
}

// covers answers whether the wider grant covers the narrower one: its scope
// reaches at least as far, and its tools include at least the same tools.
func covers(wider, narrower Grant) bool {
	if !wider.Scope.Covers(narrower.Scope) {
		return false
	}
	return toolSetCovers(wider.Tools, narrower.Tools)
}

func toolSetCovers(wider, narrower []appv1.ToolName) bool {
	for _, tool := range narrower {
		found := false
		for _, have := range wider {
			if have == tool {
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

// CoveredBy answers whether one scope is already covered by any of the given
// grants, and which one. It is what the auto-approval rule asks when a session
// requests scope it already holds.
func CoveredBy(grants []Grant, tool appv1.ToolName, target Target) (string, bool) {
	for _, grant := range grants {
		if grant.Effect != appv1.PermissionEffectAllow || grant.Baseline {
			continue
		}
		if !grant.grants(tool) {
			continue
		}
		if grant.Scope.Matches(target) {
			return grant.Name, true
		}
	}
	return "", false
}

// closer reports whether the first grant is the closer cover of a narrower one:
// the one with the narrower scope, and among equals the one with fewer tools.
func closer(a, b Grant) bool {
	if a.Scope.Specificity() != b.Scope.Specificity() {
		return a.Scope.Specificity() > b.Scope.Specificity()
	}
	return len(a.Tools) < len(b.Tools)
}
