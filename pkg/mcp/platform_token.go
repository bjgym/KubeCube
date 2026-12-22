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
	"fmt"
	"time"

	"github.com/golang-jwt/jwt"
)

// PlatformTokenKind marks a token issued for the platform MCP rather than a
// resource-group AgentSession. Both kinds share the MCP signing secret and the
// mcp audience, but each verifier refuses the other kind.
const PlatformTokenKind = "platform-assistant"

// The two platform MCP client modes. They are written into the signed token by
// the issuing endpoint and cannot be selected by the model or call arguments.
const (
	ClientKindAssistant = "assistant"
	ClientKindExternal  = "external"
)

// PlatformClaims is the token carried by an assistant or external platform MCP
// client. It deliberately has no group reference: platform operations are
// authorized against the user's live platform RBAC.
type PlatformClaims struct {
	Kind           string   `json:"kind"`
	ClientKind     string   `json:"clientKind"`
	ConversationID string   `json:"conversationId,omitempty"`
	TurnID         string   `json:"turnId,omitempty"`
	Tools          []string `json:"tools"`
	jwt.StandardClaims
}

// SignPlatform issues one platform MCP token. The audience is filled in here
// for the same reason SignSession fills it in: this package owns the claim
// vocabulary and only ever signs tokens for this surface.
func SignPlatform(secret string, claims PlatformClaims) (string, error) {
	if claims.Audience == "" {
		claims.Audience = Audience
	}
	if claims.Kind == "" {
		claims.Kind = PlatformTokenKind
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		return "", fmt.Errorf("signing the platform MCP token: %w", err)
	}
	return signed, nil
}

// VerifyPlatform verifies a platform MCP token and returns the scope of the
// request. It refuses every claim that is absent or inconsistent rather than
// defaulting: a platform token is the whole identity of a console assistant or
// external client on this endpoint.
func (v Verifier) VerifyPlatform(token string) (Session, error) {
	if token == "" {
		return Session{}, fmt.Errorf("no token was presented")
	}
	if v.Secret == "" {
		return Session{}, fmt.Errorf("this server has no signing secret, so it cannot verify anything")
	}

	claims := &PlatformClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (interface{}, error) {
		return []byte(v.Secret), nil
	})
	if err != nil || !parsed.Valid {
		return Session{}, fmt.Errorf("the platform MCP token could not be verified")
	}

	switch {
	case claims.Audience != Audience:
		return Session{}, fmt.Errorf("the token was issued for %q, not for this surface", claims.Audience)
	case claims.Kind != PlatformTokenKind:
		return Session{}, fmt.Errorf("the token is not a platform MCP token")
	case claims.Subject == "":
		return Session{}, fmt.Errorf("the token names no user")
	case claims.Id == "":
		return Session{}, fmt.Errorf("the token has no id, so it could never be revoked")
	case claims.ExpiresAt == 0:
		return Session{}, fmt.Errorf("the token has no expiry")
	case claims.ClientKind != ClientKindAssistant && claims.ClientKind != ClientKindExternal:
		return Session{}, fmt.Errorf("the token carries the unknown client kind %q", claims.ClientKind)
	case claims.ClientKind == ClientKindAssistant && (claims.ConversationID == "" || claims.TurnID == ""):
		return Session{}, fmt.Errorf("an assistant token must bind a conversation and turn")
	case len(claims.Tools) == 0:
		return Session{}, fmt.Errorf("the token grants no tools")
	}

	for _, name := range claims.Tools {
		tool, ok := lookupPlatform(claims.ClientKind, name)
		if !ok {
			return Session{}, fmt.Errorf("the token names the unknown tool %q", name)
		}
		if tool.Tier != TierRead {
			return Session{}, fmt.Errorf("the platform token may only carry read tools, not %q", name)
		}
	}

	return Session{
		UID:            "platform:" + claims.Id,
		Owner:          claims.Subject,
		TokenJTI:       claims.Id,
		Mode:           ModeReadOnly,
		Tools:          append([]string(nil), claims.Tools...),
		ExpiresAt:      time.Unix(claims.ExpiresAt, 0),
		ClientKind:     claims.ClientKind,
		ConversationID: claims.ConversationID,
		TurnID:         claims.TurnID,
		Platform:       true,
	}, nil
}

// PlatformToolsFor returns the platform catalogue visible to one client kind.
// UI-only tools are advertised to the console assistant and never to an
// external client.
func PlatformToolsFor(session Session) []Tool {
	out := make([]Tool, 0, len(PlatformCatalogue()))
	for _, tool := range PlatformCatalogue() {
		if platformToolAllowed(session.ClientKind, tool.Name) {
			out = append(out, tool)
		}
	}
	return out
}

func lookupPlatform(clientKind, name string) (Tool, bool) {
	for _, tool := range PlatformCatalogue() {
		if tool.Name == name && platformToolAllowed(clientKind, name) {
			return tool, true
		}
	}
	return Tool{}, false
}

func platformToolAllowed(clientKind, name string) bool {
	if clientKind == ClientKindAssistant {
		return true
	}
	if clientKind != ClientKindExternal {
		return false
	}
	return name != "open_page" && name != "open_resource_group"
}

// LookupPlatformTool resolves one tool for a platform session.
func LookupPlatformTool(session Session, name string) (Tool, bool) {
	if !session.Platform {
		return Tool{}, false
	}
	return lookupPlatform(session.ClientKind, name)
}
