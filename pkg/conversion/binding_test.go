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

package conversion

import (
	"testing"
)

// CronJob is the resource whose beta story is the reason the table carries
// maxServer at all: batch/v1beta1 from 1.8 through 1.20, batch/v1 from 1.21,
// and the two never overlap. The beta's start is a recorded fact, not an
// omission: an omitted MinServer means "since forever", and no served API
// reaches back that far.
var cronjobBinding = ResourceBinding{
	Group: "batch", Kind: "CronJob", Plural: "cronjobs", Namespaced: true,
	Bindings: []Binding{
		{Version: "v1", MinServer: 21},
		{Version: "v1beta1", MinServer: 8, MaxServer: 20},
	},
}

func TestResolveStableOnNewCluster(t *testing.T) {
	v, err := cronjobBinding.Resolve(28, nil, "")
	if err != nil || v != "v1" {
		t.Fatalf("1.28 must resolve to batch/v1; got %q, %v", v, err)
	}
}

func TestResolveBetaOnOldCluster(t *testing.T) {
	v, err := cronjobBinding.Resolve(19, nil, "")
	if err != nil || v != "v1beta1" {
		t.Fatalf("1.19 must resolve to batch/v1beta1; got %q, %v", v, err)
	}
}

func TestResolveBoundaryIsTheRemovalMinor(t *testing.T) {
	v, _ := cronjobBinding.Resolve(20, nil, "")
	if v != "v1beta1" {
		t.Fatalf("1.20 still serves the beta; got %q", v)
	}
	v, _ = cronjobBinding.Resolve(21, nil, "")
	if v != "v1" {
		t.Fatalf("1.21 only serves the stable; got %q", v)
	}
}

func TestResolveServedListWinsOverTableWhenItNarrows(t *testing.T) {
	// 1.21 by the table could serve v1; the cluster denies it. That is a
	// disagreement, and the answer is an error, not a fallback to the beta
	// the table says is gone.
	_, err := cronjobBinding.Resolve(21, map[string]bool{"v1beta1": true}, "")
	if err == nil {
		t.Fatalf("cluster and table disagreeing must be an error")
	}
}

func TestResolveServedListFiltersWithoutDisagreement(t *testing.T) {
	// 1.28: table says v1, cluster serves v1 — agrees; the answer is v1.
	v, err := cronjobBinding.Resolve(28, map[string]bool{"v1": true}, "")
	if err != nil || v != "v1" {
		t.Fatalf("agreement resolves; got %q, %v", v, err)
	}
}

func TestResolveStableWinsOverBetaWhenBothSpan(t *testing.T) {
	// Ingress: networking.k8s.io/v1beta1 until 1.21, v1 from 1.19 — one
	// minor serves both, and the stable must win.
	ingress := ResourceBinding{
		Group: "networking.k8s.io", Kind: "Ingress", Plural: "ingresses", Namespaced: true,
		Bindings: []Binding{
			{Version: "v1", MinServer: 19},
			{Version: "v1beta1", MaxServer: 21},
		},
	}
	v, _ := ingress.Resolve(20, nil, "")
	if v != "v1" {
		t.Fatalf("1.20 serves both spellings; the stable wins; got %q", v)
	}
	v, _ = ingress.Resolve(21, nil, "")
	if v != "v1" {
		t.Fatalf("1.21 only serves the stable; got %q", v)
	}
}

func TestResolveResultIsIndependentOfCandidateOrder(t *testing.T) {
	// Same table, bindings listed in the other order: one answer either way.
	reversed := ResourceBinding{
		Group: "batch", Kind: "CronJob", Plural: "cronjobs", Namespaced: true,
		Bindings: []Binding{
			{Version: "v1beta1", MaxServer: 20},
			{Version: "v1", MinServer: 21},
		},
	}
	a, _ := cronjobBinding.Resolve(28, nil, "")
	b, _ := reversed.Resolve(28, nil, "")
	if a != b {
		t.Fatalf("table order must not choose the version: %q vs %q", a, b)
	}
}

func TestResolveGroupPreferredBeatsStable(t *testing.T) {
	// A group whose declared preferred spelling is not the stable one still
	// gets it, when the spans cover the cluster.
	pod := ResourceBinding{
		Group: "", Kind: "Pod", Plural: "pods", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}},
	}
	v, err := pod.Resolve(28, map[string]bool{"v1": true}, "v1")
	if err != nil || v != "v1" {
		t.Fatalf("preferred version resolves when served; got %q, %v", v, err)
	}
}

func TestResolveNoVersionForClusterIsExplicitlyNotSupported(t *testing.T) {
	// 1.7 predates the beta's own birth (1.8): no recorded version serves it.
	_, err := cronjobBinding.Resolve(7, nil, "")
	if err == nil {
		t.Fatalf("1.7 predates every recorded span; that must be an error")
	}
}
