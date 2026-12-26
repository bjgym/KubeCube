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

package user

import (
	"strings"
	"testing"
)

func TestUserImportRows(t *testing.T) {
	const header = "\ufeffname,password,displayName,email,phone\r\n"
	rows, err := readUserImport(strings.NewReader(header + "one,\"Xy,;2345\",One,,\r\n\r\ntwo,short\nthree,,Three,,\n"))
	if err != nil || len(rows) != 3 {
		t.Fatal("wrong row count", err)
	}
	if rows[0].issue() != "" || rows[0].columns[1] != "Xy,;2345" || rows[1].line != 4 || rows[1].issue() == "" || rows[2].issue() == "" {
		t.Fatal("wrong fields or line numbers")
	}
	for _, input := range []string{"", "password,name,displayName,email,phone\n", header + "ok,12345,Ok,,\nbad,\"unclosed"} {
		if got, err := readUserImport(strings.NewReader(input)); err == nil || len(got) != 0 {
			t.Fatal("accepted malformed input")
		}
	}
}
