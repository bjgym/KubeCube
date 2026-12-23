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

package agenthelm

import (
	"encoding/json"
	"fmt"
)

// BindingAnnotation is the interim place a resource group carries its explicit
// Helm release bindings. The API type owner may promote this to a typed spec
// field; the JSON shape is the same either way, so a reader only changes where
// it reads the bytes from.
const BindingAnnotation = "kubecube.io/helm-releases"

// BindingsFromJSON decodes the explicit binding list. An empty value is an
// empty list, not an error: a group with no bound release simply has no Helm
// surface.
func BindingsFromJSON(raw string) ([]ReleaseBinding, error) {
	if raw == "" {
		return nil, nil
	}
	var bindings []ReleaseBinding
	if err := json.Unmarshal([]byte(raw), &bindings); err != nil {
		return nil, fmt.Errorf("the group's Helm release bindings cannot be read: %w", err)
	}
	seen := make(map[string]bool, len(bindings))
	for i := range bindings {
		if err := bindings[i].Validate(); err != nil {
			return nil, err
		}
		key := bindings[i].Cluster + "\x00" + bindings[i].Namespace + "\x00" + bindings[i].Name
		if seen[key] {
			return nil, fmt.Errorf("the group binds the Helm release %s more than once", bindings[i].Ref())
		}
		seen[key] = true
	}
	return bindings, nil
}

// BindingsToJSON encodes a binding list for storage. It is the counterpart of
// BindingsFromJSON and is used by the human API that associates a release.
func BindingsToJSON(bindings []ReleaseBinding) (string, error) {
	if len(bindings) == 0 {
		return "", nil
	}
	encoded, err := json.Marshal(bindings)
	if err != nil {
		return "", fmt.Errorf("the Helm release bindings cannot be encoded: %w", err)
	}
	return string(encoded), nil
}
