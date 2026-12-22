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

import "testing"

func TestTableCoversEveryHandledResource(t *testing.T) {
	// The kinds the resourcemanage handlers proxy. A handler whose resource
	// has no row resolves nothing, which is how the table decays; this is the
	// check that refuses the decay.
	want := []string{
		"Pod", "Service", "Node", "Namespace", "ConfigMap", "Secret",
		"PersistentVolumeClaim", "Event", "Deployment", "ReplicaSet",
		"StatefulSet", "DaemonSet", "CronJob", "Job", "Ingress",
		"PodDisruptionBudget",
	}
	seen := map[string]bool{}
	for _, rb := range Bindings {
		seen[rb.Kind] = true
		if len(rb.Bindings) == 0 {
			t.Fatalf("%s has an empty binding list; record what is known instead", rb.Kind)
		}
		for _, b := range rb.Bindings {
			if b.MinServer < 0 || b.MaxServer < 0 {
				t.Fatalf("%s/%s has a negative span; spans are minors", rb.Group, rb.Kind)
			}
			if b.MaxServer != 0 && b.MinServer != 0 && b.MaxServer < b.MinServer {
				t.Fatalf("%s/%s span %d..%d is inverted", rb.Group, rb.Kind, b.MinServer, b.MaxServer)
			}
			if b.MaxServer != 0 && b.MinServer == 0 {
				t.Fatalf("%s/%s %s has a max but reaches back forever; served APIs have births — record the MinServer",
					rb.Group, rb.Kind, b.Version)
			}
		}
	}
	for _, kind := range want {
		if !seen[kind] {
			t.Fatalf("the table must cover %s: a handler proxies it", kind)
		}
	}
}

func TestTableAnswerEveryWindowMinor(t *testing.T) {
	// Every minor inside the declared window resolves every row without
	// error. This is the promise the window makes, checked at the table.
	for minor := DefaultVersionWindow.AnchoredMinor - DefaultVersionWindow.Behind; minor <= DefaultVersionWindow.AnchoredMinor+DefaultVersionWindow.Ahead; minor++ {
		for i := range Bindings {
			if _, err := Bindings[i].Resolve(minor, nil, ""); err != nil {
				t.Fatalf("window minor 1.%d: %s/%s fails to resolve: %v", minor, Bindings[i].Group, Bindings[i].Kind, err)
			}
		}
	}
}

func TestTableAnswerTheSpanEndsTheCommentClaims(t *testing.T) {
	// 1.17 and 1.34 are the cross-section this platform is being asked to
	// survive; both resolve every row, which is the table's own claim about
	// tolerating them, kept separate from the window's tested promise.
	for _, minor := range []int{17, 34} {
		for i := range Bindings {
			if _, err := Bindings[i].Resolve(minor, nil, ""); err != nil {
				t.Fatalf("1.%d: %s/%s fails to resolve: %v", minor, Bindings[i].Group, Bindings[i].Kind, err)
			}
		}
	}
}

func TestCronJobNeverOverlaps(t *testing.T) {
	// The fact the maxServer column exists for: at every minor, exactly one
	// spelling answers.
	for minor := 8; minor <= 34; minor++ {
		row := BindingForGroup("batch", "CronJob")
		v, err := row.Resolve(minor, nil, "")
		if err != nil {
			t.Fatalf("1.%d: cronjob must resolve (spans are 8..20 and 21..): %v", minor, err)
		}
		want := "v1beta1"
		if minor >= 21 {
			want = "v1"
		}
		if v != want {
			t.Fatalf("1.%d resolved %q, want %q", minor, v, want)
		}
	}
}

func TestIngressStableWinsWhereBothServe(t *testing.T) {
	row := BindingForGroup("networking.k8s.io", "Ingress")
	for _, minor := range []int{19, 20, 21} {
		v, _ := row.Resolve(minor, nil, "")
		if v != "v1" {
			t.Fatalf("1.%d serves both spellings; the stable wins; got %q", minor, v)
		}
	}
	v, _ := row.Resolve(18, nil, "")
	if v != "v1beta1" {
		t.Fatalf("1.18 only serves the beta; got %q", v)
	}
	v, _ = row.Resolve(22, nil, "")
	if v != "v1" {
		t.Fatalf("1.22 only serves the stable; got %q", v)
	}
}

func TestPDBBetaSurvivesPastStableBirth(t *testing.T) {
	row := BindingForGroup("policy", "PodDisruptionBudget")
	v, _ := row.Resolve(24, nil, "")
	if v != "v1" {
		t.Fatalf("1.24 serves both; stable wins; got %q", v)
	}
	v, _ = row.Resolve(25, nil, "")
	if v != "v1" {
		t.Fatalf("1.25 removed the beta; got %q", v)
	}
}
