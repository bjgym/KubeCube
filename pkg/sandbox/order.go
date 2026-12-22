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

package sandbox

import (
	"sort"

	"helm.sh/helm/v3/pkg/releaseutil"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Order sorts a manifest set the way Helm installs one: by kind, in Helm's own
// install order. The list is reused rather than restated so that a kind added
// to Helm's order is ordered here too, and so that a sandbox applies a member
// in the same sequence the cluster that owns it would.
//
// The sort is stable, so objects of one kind keep the order the member gave
// them, and a kind Helm does not know goes last rather than first: an unknown
// kind is more likely to depend on the ones it does know than the other way
// round.
func Order(objs []unstructured.Unstructured) []unstructured.Unstructured {
	rank := installRank()

	out := make([]unstructured.Unstructured, len(objs))
	copy(out, objs)

	sort.SliceStable(out, func(i, j int) bool {
		return rankOf(rank, out[i].GetKind()) < rankOf(rank, out[j].GetKind())
	})

	return out
}

func installRank() map[string]int {
	rank := make(map[string]int, len(releaseutil.InstallOrder))
	for i, kind := range releaseutil.InstallOrder {
		rank[kind] = i
	}
	return rank
}

func rankOf(rank map[string]int, kind string) int {
	if r, ok := rank[kind]; ok {
		return r
	}
	return len(rank)
}
