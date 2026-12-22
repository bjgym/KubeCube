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

package namespace

import (
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// retiredKeys are the protocol fields the platform used to write on a namespace
// and now records for itself: the HNC ownership pair, the depth of every
// ancestor including the namespace itself, the marker that made HNC include the
// namespace in its tree, and the annotations HNC and the old creation path left
// behind.
//
// Only the keys the platform wrote are listed, rather than everything under
// `hnc.x-k8s.io`, because a label the platform never wrote is someone else's and
// removing it would be a deletion the platform has no business making.
func retiredLabels(labels map[string]string) []string {
	var retired []string

	for key := range labels {
		switch {
		case key == constants.HncTenantLabel,
			key == constants.HncProjectLabel,
			key == constants.HncIncludedNsLabel,
			key == constants.HncInherited,
			strings.HasSuffix(key, constants.HncSuffix):
			retired = append(retired, key)
		}
	}

	sort.Strings(retired)
	return retired
}

// retiredAnnotations names the annotations to remove. The subnamespace
// annotation is only removed once the namespace has an owner label, which is
// what the caller guarantees by adopting first.
func retiredAnnotations(annotations map[string]string) []string {
	var retired []string

	for key := range annotations {
		switch key {
		case constants.HncAnnotation, hncNamespaceAnnotation:
			retired = append(retired, key)
		}
	}

	sort.Strings(retired)
	return retired
}

// hncNamespaceAnnotation is the annotation the old tenant-namespace creation
// path wrote to have HNC adopt the namespace. It has no constant of its own
// because nothing else ever named it.
const hncNamespaceAnnotation = "hnc.x-k8s.io/ns"

// stripRetired removes the retired protocol fields from the namespace in place
// and reports how many it removed, so that a reconcile with nothing to strip
// writes nothing.
func stripRetired(ns *corev1.Namespace) int {
	removed := 0

	for _, key := range retiredLabels(ns.Labels) {
		delete(ns.Labels, key)
		removed++
	}
	for _, key := range retiredAnnotations(ns.Annotations) {
		delete(ns.Annotations, key)
		removed++
	}

	return removed
}
