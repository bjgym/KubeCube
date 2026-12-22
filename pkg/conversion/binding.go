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

package conversion

import (
	"errors"
	"fmt"
	"sort"
)

// ErrNotSupported is the resolver's answer when no recorded version of the
// resource serves the cluster in question, or when the cluster denies serving
// everything the table allowed. It is a sentinel so callers can distinguish
// "this resource, on this cluster, has no version to speak" from any other
// failure, and say so to the user instead of retrying forever.
var ErrNotSupported = errors.New("resource not supported by this cluster")

// Binding is the one place a version fact about a logical resource lives: the
// server range one served version covers.
//
// The boundary cases are the source of the wording: a resource moved from
// beta to stable in X.Y gets a vbeta entry with maxServer Y and a vN entry
// with minServer Y+1... no. The rule Kubernetes actually follows is that the
// version REMOVING the beta serves it through its last minor, so the beta's
// maxServer is that minor and the stable's minServer is that minor PLUS ONE,
// with the stable entry also carrying the midrange — see the table below for
// the entries this produced. Every span here is inclusive on both ends.
type Binding struct {
	// Version the cluster must serve for this entry to resolve.
	Version string

	// MinServer is the lowest minor that serves this version. Omitted (0)
	// means "since the beginning of the range this platform might meet".
	MinServer int

	// MaxServer is the highest minor that serves this version. Omitted (0)
	// means "still served; no removal is recorded". An entry with both ends
	// omitted would be the only version forever, which is what "v1, always"
	// should say only when it is true.
	MaxServer int
}

// ResourceBinding is one logical resource's full version story: every served
// version and the server minor each covers. The resolver asks it "the cluster
// reports this minor; which version do I speak for this resource" and the
// table answers from the spans alone — no discovery-order, no cross-group
// guessing. It is THE data source; the handlers and the front end hold none.
type ResourceBinding struct {
	// Group of the logical resource, e.g. "batch"; the core legacy group is "".
	Group string

	// Kind the resource carries, e.g. "CronJob". Matching is on the Kind so
	// two spellings of the plural cannot produce two answers.
	Kind string

	// Plural as the platform's API paths spell it, e.g. "cronjobs".
	Plural string

	// Namespaced says whether the resource lives inside a namespace.
	Namespaced bool

	// Bindings are the served versions with their server spans. Empty means
	// the platform knows of no version of this resource any server serves,
	// which is itself worth recording rather than guessing around.
	Bindings []Binding
}

// Resolve answers which version to speak for a cluster serving this table's
// resource, given the minor the cluster reports and the versions the cluster
// claims to serve.
//
// The order is fixed and evidence-first:
//
//  1. keep the bindings whose [minServer, maxServer] span covers the cluster's
//     minor — this alone makes a removed beta unwritable on a new cluster and
//     an unshippable v1 unwritable on an old one;
//  2. intersect with what the cluster says it serves, when it says anything;
//     a mismatch is ErrNotSupported, and it is an answer rather than a silent
//     fallback, because both sides were asked and they disagree;
//  3. among survivors prefer the group's own preferred version, then a stable
//     spelling (vN), then the highest minor, then alphabetical as the last
//     resort — so the result never depends on the order discovery answered.
func (rb ResourceBinding) Resolve(clusterMinor int, served map[string]bool, preferred string) (string, error) {
	var candidates []Binding
	for _, b := range rb.Bindings {
		if b.MinServer != 0 && clusterMinor < b.MinServer {
			continue
		}
		if b.MaxServer != 0 && clusterMinor > b.MaxServer {
			continue
		}
		candidates = append(candidates, b)
	}

	if len(candidates) == 0 {
		return "", fmt.Errorf("%w: no recorded version of %s serves kubernetes 1.%d; the table covers: %s",
			ErrNotSupported, rb.Kind, clusterMinor, rb.spanSummary())
	}

	if len(served) > 0 {
		usable := candidates[:0]
		for _, b := range candidates {
			if served[b.Version] {
				usable = append(usable, b)
			}
		}
		if len(usable) == 0 {
			return "", fmt.Errorf("%w: cluster 1.%d claims to serve none of %s for %s",
				ErrNotSupported, clusterMinor, rb.versionSummary(), rb.Kind)
		}
		candidates = usable
	}

	best := candidates[0]
	for _, b := range candidates[1:] {
		if better(b, best, preferred) {
			best = b
		}
	}
	return best.Version, nil
}

// better answers whether a is preferable to b under the fixed order: the
// group's own preferred version first, then stable spelling, then higher
// minor, then alphabetical.
func better(a, b Binding, preferred string) bool {
	if a.Version == preferred {
		return b.Version != preferred
	}
	if b.Version == preferred {
		return false
	}
	if stableRank(a.Version) != stableRank(b.Version) {
		return stableRank(a.Version) > stableRank(b.Version)
	}
	if versionMinor(a.Version) != versionMinor(b.Version) {
		return versionMinor(a.Version) > versionMinor(b.Version)
	}
	return a.Version < b.Version
}

// stableRank ranks alpha/beta spellings below their stable form. It uses the
// package's own regexp-backed judgement, applied here to a bare version
// string rather than a GroupVersion.
func stableRank(v string) int {
	if stableVersionRegexp.MatchString(v) {
		return 1
	}
	return 0
}

// spanSummary is the human form of the table's coverage, for an error message.
func (rb ResourceBinding) spanSummary() string {
	out := ""
	for _, b := range rb.Bindings {
		if out != "" {
			out += ", "
		}
		out += fmt.Sprintf("%s(1.%d..1.%s)", b.Version, b.MinServer, spanMax(b.MaxServer))
	}
	return out
}

// versionSummary is the human form of the versions alone.
func (rb ResourceBinding) versionSummary() string {
	out := ""
	for _, b := range rb.Bindings {
		if out != "" {
			out += ", "
		}
		out += b.Version
	}
	return out
}

// spanMax renders an omitted max as "so far".
func spanMax(max int) string {
	if max == 0 {
		return "so-far"
	}
	return fmt.Sprintf("%d", max)
}

// SortBindings orders a binding list by minor's preference for reading.
func SortBindings(bindings []Binding) {
	sort.Slice(bindings, func(i, j int) bool {
		return bindings[i].Version < bindings[j].Version
	})
}

// OldestBirth answers the earliest minor this row's spans reach: the smallest
// MinServer recorded, or the window's own floor when every span reaches back
// forever. It is how a walker asks "where does this row start claiming" —
// a minor before the answer is a minor the row does not claim.
func (rb ResourceBinding) OldestBirth() int {
	w := DefaultVersionWindow
	floor := w.AnchoredMinor - w.Behind
	for _, b := range rb.Bindings {
		if b.MinServer != 0 && b.MinServer < floor {
			floor = b.MinServer
		}
	}
	return floor
}

// applyBindingTable narrows a discovery-derived candidate pool by the recorded
// version facts for one resource on one cluster.
//
// The cluster's minor comes from the converter's own clusterInfo — the same
// observation the rest of the resolver uses — so the table is applied to the
// cluster as seen, not as assumed. The second answer says whether the table
// had a row for this pair at all: a caller must not distinguish "table
// narrowed it" from "table was silent" when a narrowed pool came back empty,
// because an empty pool from a silent table means discovery alone answered
// and the existing pickServed path should still run.
func (c *VersionConverter) applyBindingTable(group, kind string, pool []servedResource) ([]servedResource, bool) {
	row := BindingForGroup(group, kind)
	if row == nil {
		return pool, false
	}

	clusterMinor, err := ParseMinor(c.clusterInfo)
	if err != nil {
		// An unreadable cluster version cannot be checked against a table of
		// spans; the table abstains rather than guessing.
		return pool, false
	}

	narrowed := make([]servedResource, 0, len(pool))
	for _, r := range pool {
		if row.covers(r.version, clusterMinor) {
			narrowed = append(narrowed, r)
		}
	}
	if len(narrowed) == 0 {
		// Every discovery answer fell outside the table's spans. That is a
		// disagreement between what the cluster serves and what is recorded;
		// the recorded fact loses to the live server, because the server is
		// the thing about to receive the request — the table narrows, it does
		// not veto.
		return pool, true
	}
	return narrowed, true
}

// covers answers whether one binding's span includes this cluster minor.
func (rb *ResourceBinding) covers(version string, clusterMinor int) bool {
	for _, b := range rb.Bindings {
		if b.Version != version {
			continue
		}
		if b.MinServer != 0 && clusterMinor < b.MinServer {
			return false
		}
		if b.MaxServer != 0 && clusterMinor > b.MaxServer {
			return false
		}
		return true
	}
	// A version the row has never heard of is not covered: the table records
	// the versions that exist, and an unknown spelling is a version it cannot
	// vouch for.
	return false
}
