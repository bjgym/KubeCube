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

import (
	"strings"
	"testing"
)

func TestControllerSelectionByScope(t *testing.T) {
	c := Config{AccessScope: "namespace", IsWritable: true, EnableControllers: "*"}
	names, err := c.SelectedControllers()
	if err != nil || len(names) != 0 {
		t.Fatalf("namespace selects %v: %v", names, err)
	}
	c.AccessScope = "cluster"
	c.EnableControllers = "*;-tenant"
	names, err = c.SelectedControllers()
	if err != nil || len(names) == 0 || strings.Contains(strings.Join(names, ","), "tenant") {
		t.Fatalf("unexpected controllers: %v %v", names, err)
	}
	c.EnableControllers = "unknown"
	if len(c.Validate()) == 0 {
		t.Fatal("unknown controller accepted")
	}
}
