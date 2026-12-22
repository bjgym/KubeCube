/*
Copyright 2022 KubeCube Authors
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

package selector

import (
	"strings"

	"k8s.io/apimachinery/pkg/util/sets"
)

const k8sLabelPrefix = "metadata.labels"

// ParseSelector exact query：selector=key1=value1,key2=value2,key3=value3
// fuzzy query：selector=key1~value1,key2~value2,key3~value3
// multi query: selector=key=value1|value2|value3
// support mixed query：selector=key1~value1,key2=value2,key3=value3
func ParseSelector(selectorStr string) (exact map[string]sets.Set[string], fuzzy map[string][]string) {
	exact = make(map[string]sets.Set[string])
	fuzzy = make(map[string][]string)

	if selectorStr == "" {
		return
	}

	labels := strings.Split(selectorStr, ",")
	for _, label := range labels {
		if i := strings.IndexAny(label, "~="); i > 0 {
			if label[i] == '=' {
				values := strings.Split(label[i+1:], "|")
				set := sets.Set[string]{}
				for _, value := range values {
					set.Insert(value)
				}
				exact[label[:i]] = set
			} else {
				values := strings.Split(label[i+1:], "|")
				fuzzy[label[:i]] = values
			}
		}
	}

	return
}

// ParseLabelSelector exact query：selector=key1=value1,key2=value2,key3=value3
// fuzzy query：selector=key1~value1,key2~value2,key3~value3
// multi query: selector=key=value1|value2|value3
// support mixed query：selector=key1~value1,key2=value2,key3=value3
func ParseLabelSelector(selectorStr string) (labelSelector map[string][]string) {
	labelSelector = make(map[string][]string, 0)

	if selectorStr == "" {
		return
	}

	labels := strings.Split(selectorStr, ",")
	for _, label := range labels {
		if i := strings.IndexAny(label, "~="); i > 0 {
			if label[i] == '=' {
				values := strings.Split(label[i+1:], "|")
				var set []string
				for _, value := range values {
					set = append(set, value)
				}
				// can be convert labelSelector
				if strings.HasPrefix(label[:i], k8sLabelPrefix) {
					temp := label[:i]
					labelValue := strings.Split(temp, k8sLabelPrefix+".")
					labelSelector[labelValue[1]] = set
				}
			}
		}
	}

	return
}
