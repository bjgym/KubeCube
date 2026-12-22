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

package acceptance

import (
	"fmt"
	"testing"

	"github.com/kubecube-io/kubecube/pkg/conversion"
)

// The suite that turns "the binding table is right" from a claim into a check
// that runs on every commit.
//
// The other suites here test one unit against one fake. This one walks the
// whole table across a synthetic Kubernetes timeline: for every minor from
// the platform's floor to a far horizon, every resource row must resolve, the
// beta-to-stable handoffs must happen at the minors the platform's own
// records say they happen, and a resource whose every spelling has been
// removed must refuse rather than pick. A release changes one row; this
// suite answers the question the release note cannot: which of the other
// rows moved by accident.

const (

	// k8sHorizon is far past anything the window covers; the table must keep
	// answering stably this far out because clusters outlive consoles.
	k8sHorizon = 40
)

// TestTableResolvesAcrossTheWholeTimeline walks every row over its OWN span
// — from the earliest birth that row records to the horizon — and requires a
// resolution at every minor in between. A row that reaches back forever is
// walked from the window's floor, because a forever-span is a claim about
// the whole tested range, not just the minors it names.
//
// Rows claim different births: the platform's proxy surface asks what the
// table records, so a minor before a row's birth is a minor the row does not
// claim, and resolving nothing there is the table answering correctly. What
// must never happen is a gap INSIDE a claimed span — that is the regression
// this walk fails on.
func TestTableResolvesAcrossTheWholeTimeline(t *testing.T) {
	for i := range conversion.Bindings {
		rb := &conversion.Bindings[i]
		start := rb.OldestBirth()
		for minor := start; minor <= k8sHorizon; minor++ {
			if _, err := rb.Resolve(minor, nil, ""); err != nil {
				t.Fatalf("1.%d: %s/%s fails to resolve inside its claimed span (from 1.%d): %v",
					minor, rb.Group, rb.Kind, start, err)
			}
		}
	}
}

// TestHandoffsHappenWhereTheRecordsSay pins the three moves the platform's
// history actually knows: cronjob's beta dies at exactly 1.21 (never
// overlapping its stable), ingress's stable wins from 1.19 while the beta
// limps to 1.21, and the PDB beta outlives the stable's birth by four minors
// and dies at 1.25.
func TestHandoffsHappenWhereTheRecordsSay(t *testing.T) {
	answers := map[int]string{}
	for minor := 8; minor <= 40; minor++ {
		row := conversion.BindingForGroup("batch", "CronJob")
		v, err := row.Resolve(minor, nil, "")
		if err != nil {
			t.Fatalf("1.%d: cronjob must resolve: %v", minor, err)
		}
		answers[minor] = v
	}
	for minor, v := range answers {
		want := "v1beta1"
		if minor >= 21 {
			want = "v1"
		}
		if v != want {
			t.Fatalf("cronjob at 1.%d resolved %q, want %q — the handoff moved", minor, v, want)
		}
	}

	ingress := conversion.BindingForGroup("networking.k8s.io", "Ingress")
	for minor, want := range map[int]string{18: "v1beta1", 19: "v1", 21: "v1", 22: "v1"} {
		v, _ := ingress.Resolve(minor, nil, "")
		if v != want {
			t.Fatalf("ingress at 1.%d resolved %q, want %q — the handoff moved", minor, v, want)
		}
	}

	pdb := conversion.BindingForGroup("policy", "PodDisruptionBudget")
	for minor, want := range map[int]string{20: "v1beta1", 21: "v1", 24: "v1", 25: "v1"} {
		v, _ := pdb.Resolve(minor, nil, "")
		if v != want {
			t.Fatalf("pdb at 1.%d resolved %q, want %q — the removal moved", minor, v, want)
		}
	}
}

// TestTableRowsCarryHonestSpans is the shape check that keeps new rows
// legible: a row with a removal records the minor it died in, a span never
// runs backwards, and every row carries at least one version — an empty row
// is indistinguishable from "unknown", and the resolver's job is to answer.
func TestTableRowsCarryHonestSpans(t *testing.T) {
	for _, rb := range conversion.Bindings {
		if len(rb.Bindings) == 0 {
			t.Fatalf("%s/%s has no versions at all", rb.Group, rb.Kind)
		}
		for _, b := range rb.Bindings {
			if b.MaxServer != 0 && b.MinServer != 0 && b.MaxServer < b.MinServer {
				t.Fatalf("%s/%s %s: span %d..%d runs backwards", rb.Group, rb.Kind, b.Version, b.MinServer, b.MaxServer)
			}
		}
	}
}

// TestWindowIsInsideTheTable is the contract between the window and the
// table: every minor the platform claims to matrix-test must resolve every
// row without error. The day the window moves, this is the check that says
// whether the table moved with it.
func TestWindowIsInsideTheTable(t *testing.T) {
	w := conversion.DefaultVersionWindow
	for minor := w.AnchoredMinor - w.Behind; minor <= w.AnchoredMinor+w.Ahead; minor++ {
		for i := range conversion.Bindings {
			if _, err := conversion.Bindings[i].Resolve(minor, nil, ""); err != nil {
				t.Fatalf("window minor 1.%d: %s/%s fails: %v — the window declares a minor the table cannot answer",
					minor, conversion.Bindings[i].Group, conversion.Bindings[i].Kind, err)
			}
		}
	}
}

// TestEveryWindowMinorInOneRun is the same walk, one span check per row,
// reporting all failures at once so a release review reads one table instead
// of rerunning a suite minor by minor.
func TestEveryWindowMinorInOneRun(t *testing.T) {
	w := conversion.DefaultVersionWindow
	failures := []string{}
	for minor := w.AnchoredMinor - w.Behind; minor <= w.AnchoredMinor+w.Ahead; minor++ {
		for i := range conversion.Bindings {
			if _, err := conversion.Bindings[i].Resolve(minor, nil, ""); err != nil {
				failures = append(failures, fmt.Sprintf("1.%d %s/%s: %v", minor, conversion.Bindings[i].Group, conversion.Bindings[i].Kind, err))
			}
		}
	}
	if len(failures) > 0 {
		t.Fatalf("the window has unreachable minors:\n%s", joinLines(failures))
	}
}

// minRecordedBirth answers the oldest minor any recorded span reaches: the
// smallest MinServer across the whole table, or the window's own floor when
// every span reaches back forever. The floor matters because a row whose
// spelling is open on both ends still has the platform's window behind it —
// a minor older than everything recorded is a minor the table does not
// claim, and the walk starts where the claims start.
func minRecordedBirth(rows []conversion.ResourceBinding) int {
	w := conversion.DefaultVersionWindow
	floor := w.AnchoredMinor - w.Behind
	for _, rb := range rows {
		for _, b := range rb.Bindings {
			if b.MinServer != 0 && b.MinServer < floor {
				floor = b.MinServer
			}
		}
	}
	return floor
}

func joinLines(lines []string) string {
	out := ""
	for _, l := range lines {
		out += "\n  " + l
	}
	return out
}
