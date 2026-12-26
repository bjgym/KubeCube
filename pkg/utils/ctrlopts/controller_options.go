/*
Copyright 2023 KubeCube Authors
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

package ctrlopts

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

// ControllerInitFns represent controller init func.
type ControllerInitFns map[string]func(manager manager.Manager, opts *options.Options) error

// IsControllerEnabled check if a specified controller enabled or not.
func IsControllerEnabled(name string, controllers []string) bool {
	hasStar := false
	for _, ctrl := range controllers {
		if ctrl == name {
			return true
		}
		if ctrl == "-"+name {
			return false
		}
		if ctrl == "*" {
			hasStar = true
		}
	}
	if !hasStar {
		return false
	}
	return true
}

// ParseControllers parse str into controllers, format as:
// "a1;a2;a3"
// "*"
// "*;-a1"
func ParseControllers(str string) []string {
	if len(str) == 0 {
		return nil
	}
	return strings.Split(str, ";")
}

// Selected resolves the same include/exclude syntax used during setup.
func Selected(raw string, names []string) ([]string, error) {
	sort.Strings(names)
	parts := ParseControllers(raw)
	for _, part := range parts {
		if part == "*" {
			continue
		}
		name := strings.TrimPrefix(part, "-")
		i := sort.SearchStrings(names, name)
		if i == len(names) || names[i] != name {
			return nil, fmt.Errorf("--enable-controllers: unknown %q, use * or names separated by semicolons from %v", part, names)
		}
	}
	var selected []string
	for _, name := range names {
		if IsControllerEnabled(name, parts) {
			selected = append(selected, name)
		}
	}
	return selected, nil
}
