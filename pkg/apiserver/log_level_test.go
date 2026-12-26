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

package apiserver

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuntimeLogLevelRoundTrip(t *testing.T) {
	handler := withSimpleServer(&APIServer{Config: &Config{}}).SimpleServer.Handler
	request := func(method, level string) string {
		body, _ := json.Marshal(map[string]string{"level": level})
		r := httptest.NewRequest(method, "/log/level", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var value struct{ Level string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &value) != nil || value.Level == "" {
			t.Fatalf("%s %d %s", method, w.Code, w.Body.String())
		}
		return value.Level
	}
	original := request("GET", "")
	defer request("PUT", original)
	for _, want := range []string{"debug", "warn", original} {
		request("PUT", want)
		if got := request("GET", ""); got != want {
			t.Fatalf("level=%s want=%s", got, want)
		}
	}
}
