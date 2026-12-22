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

package request

import (
	"net/http"
	"net/url"
	"testing"
)

func TestAddFieldManagerPreservesExplicitManager(t *testing.T) {
	req := &http.Request{URL: &url.URL{Path: "/api", RawQuery: "fieldManager=kubecube-agentenv-anchor&force=true"}, RequestURI: "/api?fieldManager=kubecube-agentenv-anchor&force=true"}
	if err := AddFieldManager(req, "alice"); err != nil {
		t.Fatalf("AddFieldManager: %v", err)
	}
	query := req.URL.Query()
	if got := query.Get("fieldManager"); got != "kubecube-agentenv-anchor" {
		t.Errorf("fieldManager = %q, want the caller's manager preserved", got)
	}
	if got := query.Get("force"); got != "true" {
		t.Errorf("force = %q, want it left alone", got)
	}
	if req.RequestURI != "/api?fieldManager=kubecube-agentenv-anchor&force=true" {
		t.Errorf("RequestURI = %q", req.RequestURI)
	}
}

func TestAddFieldManagerDefaultsToUser(t *testing.T) {
	req := &http.Request{URL: &url.URL{Path: "/api"}, RequestURI: "/api"}
	if err := AddFieldManager(req, "alice"); err != nil {
		t.Fatalf("AddFieldManager: %v", err)
	}
	if got := req.URL.Query().Get("fieldManager"); got != "cube-alice" {
		t.Errorf("fieldManager = %q, want cube-alice", got)
	}
	empty := &http.Request{URL: &url.URL{Path: "/api", RawQuery: "fieldManager="}, RequestURI: "/api?fieldManager="}
	if err := AddFieldManager(empty, "alice"); err != nil {
		t.Fatalf("AddFieldManager with empty manager: %v", err)
	}
	if got := empty.URL.Query().Get("fieldManager"); got != "cube-alice" {
		t.Errorf("empty fieldManager = %q, want cube-alice default", got)
	}
}

func TestAddFieldManagerRejectsInvalidExplicitManager(t *testing.T) {
	long := make([]rune, 129)
	for i := range long {
		long[i] = 'a'
	}
	for _, raw := range []string{url.QueryEscape("bad\nmanager"), url.QueryEscape(string(long))} {
		req := &http.Request{URL: &url.URL{Path: "/api", RawQuery: "fieldManager=" + raw}, RequestURI: "/api?fieldManager=" + raw}
		if err := AddFieldManager(req, "alice"); err == nil {
			t.Errorf("AddFieldManager accepted invalid explicit manager %q", raw)
		}
	}
}
