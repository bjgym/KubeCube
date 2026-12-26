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
	"net/url"
	"testing"
)

func TestSessionAndAuditLinks(t *testing.T) {
	if dest := navAgentSessions(&Call{}, nil); dest.Path != "/control/agent/sessions" {
		t.Fatal(dest.Path)
	}
	call := &Call{Arguments: []byte(`{"namespace":"demo","name":"one"}`)}
	session := AgentSessionSummary{UID: "a-123", Cluster: "remote"}
	result := navAgentSession(call, session)
	u, err := url.Parse(result.Path)
	if err != nil || u.Path != "/control/agent/sessions" || u.Query().Get("session") != "one" || u.Query().Get("sessionUID") != "a-123" || u.Query().Get("cluster") != "remote" {
		t.Fatal(result)
	}
	session.Grain = true
	session.GroupName = "web"
	if path := navAgentSession(call, session).Path; path != "/control/agent/resource-groups/demo/web?cluster=remote&focus=sessions" {
		t.Fatal(path)
	}
	audit := navAudit(&Call{Arguments: []byte(`{"requestID":"req/a","startTime":1710000000000,"unrelated":"ignore"}`)}, nil)
	if audit.Path != "/platform/audit?requestId=req%2Fa&startTime=1710000000000" {
		t.Fatal(audit.Path)
	}
}
