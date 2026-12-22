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

package kinds

import (
	"testing"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestParse(t *testing.T) {
	tests := []struct {
		in   string
		want schema.GroupKind
	}{
		{in: "ConfigMap", want: schema.GroupKind{Kind: "ConfigMap"}},
		{in: "apps/Deployment", want: schema.GroupKind{Group: "apps", Kind: "Deployment"}},
		{in: "  apps/Deployment  ", want: schema.GroupKind{Group: "apps", Kind: "Deployment"}},
		{in: "", want: schema.GroupKind{}},
		{in: "v1/ConfigMap", want: schema.GroupKind{Group: "v1", Kind: "ConfigMap"}},
	}

	for _, tt := range tests {
		if got := Parse(tt.in); got != tt.want {
			t.Errorf("Parse(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestStringRoundTripsThroughParse(t *testing.T) {
	for _, gk := range []schema.GroupKind{
		{Kind: "ConfigMap"},
		{Group: "apps", Kind: "Deployment"},
	} {
		if got := Parse(String(gk)); got != gk {
			t.Errorf("Parse(String(%v)) = %v, want it to round-trip", gk, got)
		}
	}
}

func TestIsClusterScoped(t *testing.T) {
	scoped := []schema.GroupKind{
		{Kind: "Namespace"},
		{Kind: "PersistentVolume"},
		{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"},
		{Group: "apiextensions.k8s.io", Kind: "CustomResourceDefinition"},
		{Group: "admissionregistration.k8s.io", Kind: "ValidatingWebhookConfiguration"},
	}
	for _, gk := range scoped {
		if !IsClusterScoped(gk) {
			t.Errorf("IsClusterScoped(%v) = false, want true", gk)
		}
	}

	namespaced := []schema.GroupKind{
		{Kind: "ConfigMap"},
		{Kind: "PersistentVolumeClaim"},
		{Group: "apps", Kind: "Deployment"},
		{Group: "rbac.authorization.k8s.io", Kind: "Role"},
	}
	for _, gk := range namespaced {
		if IsClusterScoped(gk) {
			t.Errorf("IsClusterScoped(%v) = true, want false", gk)
		}
	}
}
