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

package alertconfig

import "sort"

// secretReferences returns the names of the Secrets an AlertmanagerConfig spec
// refers to.
//
// It walks the spec instead of reading typed fields because the credential
// field differs per receiver channel, and the type that describes them lives in
// prometheus-operator, which this repository does not depend on. A map holding
// both a string "name" and a string "key" is a SecretKeySelector: that pair is
// what every receiver's credential is made of, and nothing else in the spec has
// it — a route matcher carries "name" with "value", and a receiver's own "name"
// is a plain string.
func secretReferences(spec interface{}) []string {
	found := map[string]bool{}
	collectSecretReferences(spec, found)
	return sortedNames(found)
}

func collectSecretReferences(value interface{}, found map[string]bool) {
	switch typed := value.(type) {
	case map[string]interface{}:
		if name, ok := secretSelectorName(typed); ok {
			found[name] = true
			return
		}
		for _, nested := range typed {
			collectSecretReferences(nested, found)
		}
	case []interface{}:
		for _, nested := range typed {
			collectSecretReferences(nested, found)
		}
	}
}

// secretSelectorName reports whether a map is a SecretKeySelector, and which
// Secret it names.
func secretSelectorName(fields map[string]interface{}) (string, bool) {
	name, named := fields["name"].(string)
	_, keyed := fields["key"].(string)
	if !named || !keyed || name == "" {
		return "", false
	}
	return name, true
}

// sortedNames returns the members of a set in a stable order, so that a
// reconcile does the same work in the same sequence every time.
func sortedNames(set map[string]bool) []string {
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
