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

package warden

import "testing"

// TestNamespaceScopeDefaultsToCluster pins the compatibility contract: every
// pre-existing deployment and chart value leaves AccessScope empty, and that
// empty value must mean cluster scope — the full member — not a new mode.
func TestNamespaceScopeDefaultsToCluster(t *testing.T) {
	opts := &Config{}
	if opts.NamespaceScope() {
		t.Fatal("an empty access-scope must read as cluster scope; a chart value older than the field would otherwise flip the mode")
	}
	if opts.NamespaceScope() != (opts.AccessScope == NamespaceScopeValue) {
		t.Error("NamespaceScope() disagrees with its own definition")
	}
}

func TestNamespaceScopeExplicitValues(t *testing.T) {
	if (&Config{AccessScope: NamespaceScopeValue}).NamespaceScope() != true {
		t.Error("access-scope=namespace must select namespace mode")
	}
	if (&Config{AccessScope: ClusterScopeValue}).NamespaceScope() != false {
		t.Error("access-scope=cluster must select the full member")
	}
}

// TestValidateRejectsUnknownScope keeps a typo from launching a warden that
// half-guesses its own mode.
func TestValidateRejectsUnknownScope(t *testing.T) {
	if errs := (&Config{AccessScope: ClusterScopeValue}).Validate(); len(errs) != 0 {
		t.Errorf("Validate(cluster) = %v, want none", errs)
	}
	if errs := (&Config{AccessScope: NamespaceScopeValue}).Validate(); len(errs) != 0 {
		t.Errorf("Validate(namespace) = %v, want none", errs)
	}
	if errs := (&Config{AccessScope: ""}).Validate(); len(errs) != 0 {
		t.Errorf("Validate(empty) = %v, want none: empty is the historical default", errs)
	}
	if errs := (&Config{AccessScope: "namespaced"}).Validate(); len(errs) == 0 {
		t.Error("Validate(namespaced) = none, want the unknown-scope error")
	}
}
