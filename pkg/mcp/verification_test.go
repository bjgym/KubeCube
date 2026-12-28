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

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func TestVerificationRequiresExplicitGroupAndOnlyOneAnchor(t *testing.T) {
	s, g, targets := environmentTestSession(), environmentTestGroup(), environmentTestTargets()
	s.Spec.Mode = appv1.SessionModeReadOnly
	g.Status.Phase = appv1.GroupPhaseReady
	s.Spec.Tools = []appv1.ToolName{appv1.ToolVerificationStart, appv1.ToolVerificationStatus, appv1.ToolVerificationCancel}
	s.Spec.EnvironmentCapabilities = []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityVerifyReadonlySource}
	check := func(name, id string, want bool) {
		t.Helper()
		d, err := DecideEnvironmentCall(s, g, name, id, targets, time.Now())
		if err != nil || d.Allowed != want {
			t.Fatalf("decision for %s: %+v, %v", name, d, err)
		}
	}
	if len(EnvironmentToolsForSession(s, nil)) != 0 || len(EnvironmentToolsForSession(s, g)) != 0 {
		t.Fatal("QA implicitly available")
	}
	check("verification_start", "", false)
	g.Spec.EnvironmentPolicy.AllowedCapabilities = append(g.Spec.EnvironmentPolicy.AllowedCapabilities, appv1.EnvironmentCapabilityVerifyReadonlySource, appv1.EnvironmentCapabilityFileWrite)
	if len(EnvironmentToolsForSession(s, g)) != 3 || len(EffectiveEnvironmentCapabilities(s, g)) != 1 {
		t.Fatal("wrong QA catalogue")
	}
	for _, tool := range s.Spec.Tools {
		check(string(tool), "", true)
		check(string(tool), "env-2", false)
	}
	check("file_write", "", false)
	g.Status.Phase = ""
	check("verification_status", "", false)
	g.Status.Phase = appv1.GroupPhaseReady
	targets[0].AnchorUID = "replacement"
	check("verification_start", "", false)
	targets = environmentTestTargets()
	s.Spec.Selection.Mode = appv1.SessionSelectionModeAll
	if s.IsVerificationSession() {
		t.Fatal("selection widened")
	}
	s.Spec.Selection.Mode = appv1.SessionSelectionModeExplicit
	s.Spec.Tools = append(s.Spec.Tools, appv1.ToolAgentEnvironment)
	check("verification_start", "", false)
	check("file_write", "", false)
	s.Spec.Tools = []appv1.ToolName{appv1.ToolAgentEnvironment}
	s.Spec.EnvironmentCapabilities = nil
	check("verification_start", "", false)
	check("file_write", "", true)
}

type qaPlatform struct {
	Platform
	tools []Tool
	calls []string
}

func (p *qaPlatform) Do(_ context.Context, method, path string, body, out interface{}) error {
	b, _ := json.Marshal(body)
	p.calls = append(p.calls, method+" "+path+" "+string(b))
	if out != nil {
		b, _ = json.Marshal(map[string]any{"tools": p.tools})
		return json.Unmarshal(b, out)
	}
	return nil
}

func TestVerificationDiscoveryAndForbiddenAction(t *testing.T) {
	s := environmentTestSession()
	facts, err := scope.FactsOf(s)
	if err != nil {
		t.Fatal(err)
	}
	qa := Session{UID: "session", Owner: "alice", Scoped: true, Scope: facts.Scope, Mode: ModeReadOnly, ExpiresAt: time.Now().Add(time.Hour), Capabilities: facts.Capabilities,
		Tools: []string{"verification_start", "verification_status", "verification_cancel"}, EnvironmentCapabilities: []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityVerifyReadonlySource}}
	p := &qaPlatform{}
	srv := &Server{Session: qa, Handler: p}
	for _, name := range qa.Tools {
		tool, ok := Lookup(name)
		if !ok || qa.Authorize(tool) != nil {
			t.Fatalf("QA cannot access %s: %v", name, qa.Authorize(tool))
		}
		p.tools = append(p.tools, tool)
	}
	list := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	out := string(srv.Handle(context.Background(), list))
	if !strings.Contains(out, "verification_start") || strings.Contains(out, "file_write") || len(srv.advertised(qa)) != 3 {
		t.Fatalf("unexpected QA tools: %s", out)
	}
	out = string(srv.Handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"file_write","arguments":{"data":"do-not-forward"}}}`)))
	if !strings.Contains(out, "isError") || len(p.calls) != 2 || !strings.HasPrefix(p.calls[1], http.MethodPost+" ") || !strings.HasSuffix(p.calls[1], `/verification_cancel {"forbidden_action":true}`) {
		t.Fatalf("rejected write: %s, calls %v", out, p.calls)
	}
	p.tools = nil
	if out = string(srv.Handle(context.Background(), list)); !strings.Contains(out, "error") {
		t.Fatalf("stale catalogue: %s", out)
	}
}
