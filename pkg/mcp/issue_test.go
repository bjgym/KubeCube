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
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func readyAgentSession() *appv1.AgentSession {
	enabled := true
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-7f3a", Namespace: "kubecube-project-demo-space1", UID: types.UID("sess-uid")},
		Spec: appv1.AgentSessionSpec{
			Owner:    appv1.SessionOwner{User: "alice", Client: "claude-desktop"},
			GroupRef: appv1.GroupRef{Name: "shop-web", UID: "8f2c-4d91", Cluster: "member-a", Namespace: "kubecube-project-demo-space1"},
			Sandbox:  appv1.SandboxSpec{Enabled: &enabled},
			Tools:    []appv1.ToolName{appv1.ToolDescribeGroup, appv1.ToolSandboxApply},
		},
		Status: appv1.AgentSessionStatus{
			Phase:               appv1.SessionPhaseReady,
			ExpiresAt:           &metav1.Time{Time: time.Now().Add(time.Hour)},
			SandboxNamespace:    "kubecube-agent-sess-7f3a",
			SandboxNamespaceUID: "3d91-77aa",
			TokenJTI:            "jti-1",
		},
	}
}

func TestScopedTokenUsesLivePolicyAndLegacySnapshotStillVerifies(t *testing.T) {
	session := environmentTestSession()
	session.Status.TokenJTI = "jti-1"
	session.Status.ExpiresAt = &metav1.Time{Time: time.Now().Add(time.Hour)}
	claims, err := SessionClaimsOf(session, "jti-1", time.Now())
	if err != nil {
		t.Fatalf("SessionClaimsOf: %v", err)
	}
	if claims.Scope == nil || claims.Permissions != nil || len(claims.Tools) != 0 || len(claims.Capabilities) != 0 || len(claims.EnvironmentCapabilities) != 0 {
		t.Fatalf("claims = %+v, want scope without a tool or permission snapshot", claims)
	}
	token, err := SignSession(testSecret, claims)
	if err != nil {
		t.Fatalf("SignSession: %v", err)
	}
	established, err := (Verifier{Secret: testSecret}).Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	legacy := claims
	legacy.Tools = []string{string(appv1.ToolAgentEnvironment)}
	legacy.Capabilities = []scope.Capability{scope.CapabilityEnvironment}
	legacy.EnvironmentCapabilities = []string{string(appv1.EnvironmentCapabilityFileRead)}
	legacy.Permissions = environmentOperationTable("file_read")
	legacyToken, err := SignSession(testSecret, legacy)
	if err != nil {
		t.Fatalf("SignSession legacy: %v", err)
	}
	legacyEstablished, err := (Verifier{Secret: testSecret}).Verify(legacyToken)
	if err != nil {
		t.Fatalf("Verify legacy: %v", err)
	}

	session.Spec.Capabilities = append(session.Spec.Capabilities, appv1.SessionCapabilityKubernetes)
	session.Spec.EnvironmentCapabilities = append(session.Spec.EnvironmentCapabilities, appv1.EnvironmentCapabilityFileWrite)
	session.Spec.Tools = append(session.Spec.Tools, appv1.ToolFileWrite)
	session.Spec.Permissions = environmentOperationTable("file_read", "file_write")
	for name, tokenSession := range map[string]Session{"new": established, "legacy": legacyEstablished} {
		resolved, err := Resolve(session, tokenSession)
		if err != nil {
			t.Fatalf("%s token Resolve: %v", name, err)
		}
		if !scope.HasCapability(resolved.Capabilities, scope.CapabilityKubernetes) {
			t.Errorf("%s resolved capabilities = %v, want the live capability", name, resolved.Capabilities)
		}
		if err := resolved.Authorize(mustTool(t, "file_write")); err != nil {
			t.Errorf("%s token file_write = %v, want the live permission", name, err)
		}
	}
}

func TestVerificationTokenKeepsSnapshotAndRefusesExpansion(t *testing.T) {
	session := environmentTestSession()
	session.Status.TokenJTI = "jti-1"
	session.Status.ExpiresAt = &metav1.Time{Time: time.Now().Add(time.Hour)}
	session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityEnvironment}
	session.Spec.EnvironmentCapabilities = []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityVerifyReadonlySource}
	session.Spec.Tools = []appv1.ToolName{appv1.ToolVerificationStart, appv1.ToolVerificationStatus, appv1.ToolVerificationCancel}
	if !session.IsVerificationSession() {
		t.Fatal("fixture is not a verification session")
	}
	claims, err := SessionClaimsOf(session, "jti-1", time.Now())
	if err != nil {
		t.Fatalf("SessionClaimsOf: %v", err)
	}
	if len(claims.Tools) != 3 || len(claims.Capabilities) != 1 || len(claims.EnvironmentCapabilities) != 1 {
		t.Fatalf("verification claims = %+v, want the snapshot", claims)
	}
	token, err := SignSession(testSecret, claims)
	if err != nil {
		t.Fatalf("SignSession: %v", err)
	}
	established, err := (Verifier{Secret: testSecret}).Verify(token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	session.Spec.Capabilities = append(session.Spec.Capabilities, appv1.SessionCapabilityKubernetes)
	if _, err := Resolve(session, established); err == nil {
		t.Fatal("Resolve = nil, want the verification token to refuse a capability expansion")
	}
}

func TestSessionClaimsOf(t *testing.T) {
	now := time.Now()
	claims, err := SessionClaimsOf(readyAgentSession(), "jti-1", now)
	if err != nil {
		t.Fatalf("SessionClaimsOf: %v", err)
	}

	if claims.SessionUID != "sess-uid" || claims.GroupUID != "8f2c-4d91" {
		t.Errorf("claims = %+v, want the session's identity", claims)
	}
	if claims.SandboxNamespaceUID != "3d91-77aa" || claims.Mode != ModeSandbox {
		t.Errorf("claims = %+v, want the session's sandbox and mode", claims)
	}
	if len(claims.Tools) != 2 || claims.Tools[1] != string(appv1.ToolSandboxApply) {
		t.Errorf("tools = %v, want the session's allowlist", claims.Tools)
	}
	if claims.Audience != Audience || claims.Subject != "alice" {
		t.Errorf("claims = %+v, want this surface's audience and the owner as the subject", claims)
	}
	if claims.ExpiresAt != readyAgentSession().Status.ExpiresAt.Unix() {
		t.Errorf("expiry = %d, want the session's own expiry", claims.ExpiresAt)
	}
}

// The token the platform issues has to establish exactly the session the
// platform recorded: this is the one place the two halves meet.
func TestIssuedTokenEstablishesTheRecordedSession(t *testing.T) {
	session := readyAgentSession()

	claims, err := SessionClaimsOf(session, "jti-1", time.Now())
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

	if established.UID != string(session.UID) ||
		established.GroupUID != session.Spec.GroupRef.UID ||
		established.SandboxNamespaceUID != session.Status.SandboxNamespaceUID ||
		established.Mode != ModeSandbox ||
		len(established.Tools) != len(session.Spec.Tools) {
		t.Errorf("established = %+v, want the session the platform recorded", established)
	}

	// And the scope gate agrees: the sandbox tool is reachable, an ungranted one
	// is not.
	if err := established.Authorize(mustTool(t, "sandbox_apply")); err != nil {
		t.Errorf("Authorize(sandbox_apply) = %v, want it granted", err)
	}
	if err := established.Authorize(mustTool(t, "get_logs")); err == nil {
		t.Error("Authorize(get_logs) = nil, want a refusal: the session was not granted it")
	}
}

func TestSessionClaimsOfRefuses(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*appv1.AgentSession)
		jti     string
		wantErr bool
	}{
		{name: "a ready sandbox session", change: func(*appv1.AgentSession) {}},
		{
			name: "a read-only session without a sandbox",
			change: func(s *appv1.AgentSession) {
				s.Spec.Sandbox.Enabled = nil
				s.Status.SandboxNamespaceUID = ""
			},
			wantErr: false,
		},
		{
			name:    "a sandbox session with no sandbox recorded",
			change:  func(s *appv1.AgentSession) { s.Status.SandboxNamespaceUID = "" },
			wantErr: true,
		},
		{
			name:    "a session with no expiry",
			change:  func(s *appv1.AgentSession) { s.Status.ExpiresAt = nil },
			wantErr: true,
		},
		{
			name:    "a session with no UID",
			change:  func(s *appv1.AgentSession) { s.UID = "" },
			wantErr: true,
		},
		{
			name:    "no token id to revoke it by",
			change:  func(*appv1.AgentSession) {},
			jti:     "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := readyAgentSession()
			tt.change(session)

			jti := tt.jti
			if jti == "" && !tt.wantErr {
				jti = "jti-1"
			}

			_, err := SessionClaimsOf(session, jti, time.Now())
			if tt.wantErr && err == nil {
				t.Fatal("SessionClaimsOf = nil, want a refusal")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("SessionClaimsOf: %v", err)
			}
		})
	}
}

func TestSessionClaimsOfRefusesNoSession(t *testing.T) {
	if _, err := SessionClaimsOf(nil, "jti-1", time.Now()); err == nil {
		t.Fatal("SessionClaimsOf(nil) = nil, want a refusal")
	}
}

func TestNewJTIDiffers(t *testing.T) {
	first, err := NewJTI()
	if err != nil {
		t.Fatalf("NewJTI: %v", err)
	}
	second, err := NewJTI()
	if err != nil {
		t.Fatalf("NewJTI: %v", err)
	}

	if first == "" || first == second {
		t.Errorf("ids = %q and %q, want two different non-empty ids", first, second)
	}
}

func mustTool(t *testing.T, name string) Tool {
	t.Helper()

	tool, ok := Lookup(name)
	if !ok {
		t.Fatalf("no such tool: %s", name)
	}
	return tool
}
