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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// establishedFrom signs a token for a recorded session and verifies it, which is
// how a request reaches Resolve.
func establishedFrom(t *testing.T, session *appv1.AgentSession) Session {
	t.Helper()

	claims, err := SessionClaimsOf(session, string(session.Status.TokenJTI), time.Now())
	if err != nil {
		t.Fatalf("SessionClaimsOf: %v", err)
	}
	token, err := SignSession(testSecret, claims)
	if err != nil {
		t.Fatalf("SignSession: %v", err)
	}
	established, err := (Verifier{Secret: testSecret}).Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return established
}

func TestResolve(t *testing.T) {
	session := readyAgentSession()
	established := establishedFrom(t, session)

	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if resolved.UID != established.UID || resolved.TokenJTI != established.TokenJTI {
		t.Errorf("resolved = %+v, want the session's identity", resolved)
	}
	if resolved.Mode != session.Spec.Mode || resolved.GroupUID != session.Spec.GroupRef.UID {
		t.Errorf("resolved = %+v, want the session's scope", resolved)
	}
	if resolved.ExpiresAt.IsZero() {
		t.Error("resolved has no expiry, want the session's")
	}
}

// A sandbox can expire while the session lives. Losing or replacing it clears
// only sandbox authority; non-sandbox capabilities and the session TTL stay.
func TestSandboxLossKeepsTheSessionAndRefusesOldSandboxWrites(t *testing.T) {
	session := readyAgentSession()
	established := establishedFrom(t, session)

	session.Status.SandboxNamespaceUID = ""
	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve after sandbox expiry: %v", err)
	}
	if err := resolved.Authorize(mustTool(t, "describe_group")); err != nil {
		t.Errorf("describe_group after sandbox expiry = %v, want the session capability to remain", err)
	}
	if err := resolved.Authorize(mustTool(t, "sandbox_apply")); err == nil {
		t.Error("sandbox_apply after sandbox expiry = nil, want a refusal")
	}

	session.Status.SandboxNamespaceUID = "new-sandbox-uid"
	resolved, err = Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve after sandbox replacement: %v", err)
	}
	if resolved.SandboxNamespaceUID != "" {
		t.Errorf("the old token resolved to sandbox %q, want no sandbox authority", resolved.SandboxNamespaceUID)
	}
	if err := resolved.Authorize(mustTool(t, "sandbox_apply")); err == nil {
		t.Error("sandbox_apply on a new sandbox = nil, want the old token refused")
	}
	if err := resolved.Authorize(mustTool(t, "describe_group")); err != nil {
		t.Errorf("describe_group after sandbox replacement = %v, want it allowed", err)
	}

	session = readyAgentSession()
	established = establishedFrom(t, session)
	past := metav1.NewTime(time.Now().Add(-time.Minute))
	session.Status.SandboxExpiresAt = &past
	resolved, err = Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve after sandbox deadline: %v", err)
	}
	if err := resolved.Authorize(mustTool(t, "describe_group")); err != nil {
		t.Errorf("describe_group after the sandbox deadline = %v, want the session to remain", err)
	}
	if err := resolved.Authorize(mustTool(t, "sandbox_apply")); err == nil {
		t.Error("sandbox_apply after the sandbox deadline = nil, want a refusal")
	}
}

func TestResolveRefuses(t *testing.T) {
	tests := []struct {
		name   string
		change func(*appv1.AgentSession)
	}{
		{
			name:   "a session that is no longer ready",
			change: func(s *appv1.AgentSession) { s.Status.Phase = appv1.SessionPhaseExpired },
		},
		{
			name:   "a token that is no longer the current one",
			change: func(s *appv1.AgentSession) { s.Status.TokenJTI = "jti-2" },
		},
		{
			name:   "a session whose token id was cleared",
			change: func(s *appv1.AgentSession) { s.Status.TokenJTI = "" },
		},
		{
			name:   "a session that lost its expiry",
			change: func(s *appv1.AgentSession) { s.Status.ExpiresAt = nil },
		},
		{
			name:   "a session whose mode changed",
			change: func(s *appv1.AgentSession) { s.Spec.Mode = appv1.SessionModeReadOnly },
		},
		{
			name:   "a session moved to another group",
			change: func(s *appv1.AgentSession) { s.Spec.GroupRef.UID = "another-group-uid" },
		},
		{
			name:   "a session whose uid changed",
			change: func(s *appv1.AgentSession) { s.UID = "another-session-uid" },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorded := readyAgentSession()
			established := establishedFrom(t, recorded)

			// The change happens after the token was issued, which is the case
			// this rule exists for.
			tt.change(recorded)

			if resolved, err := Resolve(recorded, established); err == nil {
				t.Fatalf("Resolve = %+v, want a refusal", resolved)
			}
		})
	}
}

func TestResolveRefusesNoSession(t *testing.T) {
	if _, err := Resolve(nil, Session{UID: "sess-uid"}); err == nil {
		t.Fatal("Resolve(nil) = nil, want a refusal")
	}
}

// The session is the authority for what a session may call: a tool taken away
// stops being reachable on the next request, not when the token expires.
func TestResolveTakesTheToolListFromTheSession(t *testing.T) {
	session := readyAgentSession()
	established := establishedFrom(t, session)

	session.Spec.Tools = []appv1.ToolName{appv1.ToolDescribeGroup}

	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if err := resolved.Authorize(mustTool(t, "sandbox_apply")); err == nil {
		t.Error("Authorize(sandbox_apply) = nil, want a refusal: the tool was taken away")
	}
	if err := resolved.Authorize(mustTool(t, "describe_group")); err != nil {
		t.Errorf("Authorize(describe_group) = %v, want it still granted", err)
	}
}
