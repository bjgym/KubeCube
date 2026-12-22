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

// Bindings is THE table: every version fact the platform knows about the
// resources it proxies, one entry per logical resource. The resolver reads
// this; handlers and the front end carry nothing.
//
// Facts and their sources, kept honest by being written down:
//
//   - CronJob: batch/v1beta1 from 1.8, removed in 1.21 when batch/v1 became
//     the only spelling. The two never overlap, which is why a table without
//     maxServer sends removed versions to new clusters.
//
//   - Ingress: networking.k8s.io/v1beta1 from 1.4, deprecated 1.14, removal
//     completed in 1.22; networking.k8s.io/v1 introduced in 1.19. One minor
//     (1.19..1.21) serves BOTH, which is why the resolver's stable-beats-beta
//     ordering exists.
//
//   - PodDisruptionBudget: policy/v1beta1 from 1.1; policy/v1 from 1.21; the
//     beta removed in 1.25.
//
//   - The rest of the core and apps surface has carried exactly one spelling
//     (v1, or apps/v1) across every minor this platform might meet, and the
//     table says so with a single entry whose span is open on both ends.
//     Recording the single spelling beats omitting the resource: an omitted
//     resource is indistinguishable from "unknown", and the resolver's job is
//     to answer rather than shrug.
//
// The table covers the resources the resourcemanage handlers proxy. Adding a
// handler without a row here is the regression the matrix suite (P4) fails.
var Bindings = []ResourceBinding{
	// ---- core, one spelling forever ----
	{Group: "", Kind: "Pod", Plural: "pods", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}}},
	{Group: "", Kind: "Service", Plural: "services", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}}},
	{Group: "", Kind: "Node", Plural: "nodes", Namespaced: false,
		Bindings: []Binding{{Version: "v1"}}},
	{Group: "", Kind: "Namespace", Plural: "namespaces", Namespaced: false,
		Bindings: []Binding{{Version: "v1"}}},
	{Group: "", Kind: "ConfigMap", Plural: "configmaps", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}}},
	{Group: "", Kind: "Secret", Plural: "secrets", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}}},
	{Group: "", Kind: "PersistentVolumeClaim", Plural: "persistentvolumeclaims", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}}},
	{Group: "", Kind: "Event", Plural: "events", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}}},

	// ---- apps: apps/v1 stable from 1.9, the beta forms gone by 1.16. The
	// platform does not carry an extensions-group alternate here: 1.8
	// predates every apps row, and inventing an older spelling the proxy
	// never asked for would put a guess in the record.
	{Group: "apps", Kind: "Deployment", Plural: "deployments", Namespaced: true,
		Bindings: []Binding{{Version: "v1", MinServer: 9}}},
	{Group: "apps", Kind: "ReplicaSet", Plural: "replicasets", Namespaced: true,
		Bindings: []Binding{{Version: "v1", MinServer: 9}}},
	{Group: "apps", Kind: "StatefulSet", Plural: "statefulsets", Namespaced: true,
		Bindings: []Binding{{Version: "v1", MinServer: 9}}},
	{Group: "apps", Kind: "DaemonSet", Plural: "daemonsets", Namespaced: true,
		Bindings: []Binding{{Version: "v1", MinServer: 9}}},

	// ---- batch: the one that never overlapped ----
	{Group: "batch", Kind: "CronJob", Plural: "cronjobs", Namespaced: true,
		Bindings: []Binding{
			{Version: "v1", MinServer: 21},
			{Version: "v1beta1", MinServer: 8, MaxServer: 20},
		}},
	{Group: "batch", Kind: "Job", Plural: "jobs", Namespaced: true,
		Bindings: []Binding{{Version: "v1"}}},

	// ---- networking: one minor where both spellings served. The
	// networking.k8s.io group landed in 1.7; that is the beta's birth within
	// this group, and the only one the platform's records vouch for.
	{Group: "networking.k8s.io", Kind: "Ingress", Plural: "ingresses", Namespaced: true,
		Bindings: []Binding{
			{Version: "v1", MinServer: 19},
			{Version: "v1beta1", MinServer: 7, MaxServer: 21},
		}},

	// ---- policy: the beta outlived the stable by four minors. The policy
	// group landed in 1.11 (the beta moved there from extensions); that is
	// the birth the platform's own records can vouch for, so it is the one
	// recorded — a birth before the group existed would be a guess.
	{Group: "policy", Kind: "PodDisruptionBudget", Plural: "poddisruptionbudgets", Namespaced: true,
		Bindings: []Binding{
			{Version: "v1", MinServer: 21},
			{Version: "v1beta1", MinServer: 11, MaxServer: 24},
		}},
}

// BindingByKind indexes the table the resolver's callers use: one lookup by
// Kind. Two groups may carry the same Kind (rare, and the resolver stays
// inside the requested group when that happens); the index keeps every row so
// the caller can pick its group first.
var BindingByKind = func() map[string][]ResourceBinding {
	m := make(map[string][]ResourceBinding, len(Bindings))
	for _, rb := range Bindings {
		m[rb.Kind] = append(m[rb.Kind], rb)
	}
	return m
}()

// BindingForGroup answers the row for one kind within one group, or nil when
// the table has no knowledge of that pair. Nil is an answer: the caller then
// decides whether to pass through on its own evidence or refuse.
func BindingForGroup(group, kind string) *ResourceBinding {
	for i := range Bindings {
		if Bindings[i].Group == group && Bindings[i].Kind == kind {
			return &Bindings[i]
		}
	}
	return nil
}
