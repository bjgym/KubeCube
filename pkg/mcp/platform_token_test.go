/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package mcp

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt"
)

func platformClaims(clientKind string, tools ...string) PlatformClaims {
	now := time.Now()
	return PlatformClaims{
		Kind:       PlatformTokenKind,
		ClientKind: clientKind,
		Tools:      tools,
		StandardClaims: jwt.StandardClaims{
			Audience:  Audience,
			Subject:   "alice",
			Id:        "platform-jti-1",
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		},
	}
}

func TestVerifyPlatformAssistantToken(t *testing.T) {
	claims := platformClaims(ClientKindAssistant, "get_current_user", "open_page")
	claims.ConversationID, claims.TurnID = "conv-1", "turn-1"
	token, err := SignPlatform(testSecret, claims)
	if err != nil {
		t.Fatalf("SignPlatform: %v", err)
	}
	session, err := (Verifier{Secret: testSecret}).VerifyPlatform(token)
	if err != nil {
		t.Fatalf("VerifyPlatform: %v", err)
	}
	if !session.Platform || session.Owner != "alice" || session.ClientKind != ClientKindAssistant {
		t.Fatalf("session = %+v, want a platform assistant session", session)
	}
	if session.ConversationID != "conv-1" || session.TurnID != "turn-1" {
		t.Fatalf("session conversation/turn = %q/%q", session.ConversationID, session.TurnID)
	}
	if _, ok := LookupPlatformTool(session, "open_page"); !ok {
		t.Fatal("assistant session does not see open_page")
	}
	// The resource verifier must not accept a platform token.
	if _, err := (Verifier{Secret: testSecret}).Verify(token); err == nil {
		t.Fatal("resource session verifier accepted a platform token")
	}
}

func TestPlatformExternalTokenOmitsUIActions(t *testing.T) {
	token, err := SignPlatform(testSecret, platformClaims(ClientKindExternal, "get_current_user"))
	if err != nil {
		t.Fatalf("SignPlatform: %v", err)
	}
	session, err := (Verifier{Secret: testSecret}).VerifyPlatform(token)
	if err != nil {
		t.Fatalf("VerifyPlatform: %v", err)
	}
	if _, ok := LookupPlatformTool(session, "open_page"); ok {
		t.Fatal("external session was offered open_page")
	}
	for _, tool := range PlatformToolsFor(session) {
		if tool.Name == "open_page" || tool.Name == "open_resource_group" {
			t.Fatalf("external catalogue contains UI tool %q", tool.Name)
		}
	}
	for _, tool := range PlatformToolsFor(session) {
		if tool.Tier != TierRead {
			t.Fatalf("platform tool %q has tier %q, want read", tool.Name, tool.Tier)
		}
	}
}

func TestPlatformTokenRequiresAssistantConversationAndKnownTools(t *testing.T) {
	claims := platformClaims(ClientKindAssistant, "get_current_user")
	if _, err := (Verifier{Secret: testSecret}).VerifyPlatform(mustSignPlatform(t, claims)); err == nil {
		t.Fatal("assistant token without conversation/turn was accepted")
	}
	claims.Tools = append(claims.Tools, "open_page")
	bad := platformClaims(ClientKindExternal, "open_page")
	if _, err := (Verifier{Secret: testSecret}).VerifyPlatform(mustSignPlatform(t, bad)); err == nil {
		t.Fatal("external token with a UI tool was accepted")
	}
	unknown := platformClaims(ClientKindAssistant, "not_a_tool")
	unknown.ConversationID, unknown.TurnID = "conv", "turn"
	if _, err := (Verifier{Secret: testSecret}).VerifyPlatform(mustSignPlatform(t, unknown)); err == nil {
		t.Fatal("token with an unknown tool was accepted")
	}
}

func mustSignPlatform(t *testing.T, claims PlatformClaims) string {
	t.Helper()
	token, err := SignPlatform(testSecret, claims)
	if err != nil {
		t.Fatalf("SignPlatform: %v", err)
	}
	return token
}
