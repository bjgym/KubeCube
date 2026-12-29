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

package platformmcp

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestCheckDecisionRefusesInvalidTargets(t *testing.T) {
	h := &Handler{}
	for _, tc := range []struct {
		name      string
		kind      string
		namespace string
		object    string
	}{
		{name: "unknown kind", kind: "policy", namespace: "demo", object: "req-1"},
		{name: "missing namespace", kind: "permission", namespace: "", object: "req-1"},
		{name: "missing name", kind: "modification", namespace: "demo", object: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid, err := h.checkDecision(context.Background(), Identity{User: "alice"}, tc.kind, tc.namespace, tc.object)
			if err == nil {
				t.Fatalf("checkDecision = %q, nil; want a refusal", uid)
			}
			if uid != "" {
				t.Fatalf("checkDecision uid = %q on refusal; want empty", uid)
			}
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Status != http.StatusBadRequest {
				t.Fatalf("checkDecision error = %#v; want a 400 Refusal", err)
			}
		})
	}
}
