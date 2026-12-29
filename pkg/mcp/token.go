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
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// Audience is what a session token's aud must carry. It is a separate value
// from the console's tokens so that a token issued for a person cannot be spent
// here, and a token issued here cannot be spent there.
const Audience = "mcp"

// SessionClaims is what a session token carries. The platform signs it; this
// package verifies it, and both sides share the type so the vocabulary cannot
// drift between them.
type SessionClaims struct {
	// SessionUID is the AgentSession the token was issued for.
	SessionUID string `json:"sessionUID"`

	// SessionNamespace and SessionName are how the platform finds the session
	// object. They are carried rather than derived from the UID because a
	// lookup by name is what the cache offers, and the UID is then compared with
	// what the object holds.
	SessionNamespace string `json:"sessionNamespace"`
	SessionName      string `json:"sessionName"`

	// GroupUID is the group the session is scoped to. It is kept for old
	// tokens and old readers; a scoped token carries the full scope in Scope.
	GroupUID string `json:"groupUID"`

	// Scope is the three-level scope the token was issued for. It is absent
	// from an old token, and its absence is what keeps that token's old
	// ResourceGroup meaning rather than upgrading it to a wider scope.
	Scope *scope.Session `json:"scope,omitempty"`

	// Capabilities are the capability families a dedicated token was issued
	// with. New ordinary scoped tokens carry none and take the live
	// session's capabilities at resolution.
	Capabilities []scope.Capability `json:"capabilities,omitempty"`

	// EnvironmentCapabilities narrows what a dedicated token may do inside its
	// selected environments. New ordinary scoped tokens carry none and take
	// the live session's list at resolution.
	EnvironmentCapabilities []string `json:"environmentCapabilities,omitempty"`

	// Permissions is a dedicated token's operation policy at issue time.
	// New ordinary scoped tokens carry none; the platform re-reads the live
	// session, so the token does not become a stale ceiling for them.
	Permissions *appv1.SessionPermissions `json:"permissions,omitempty"`

	AgentEnvGateway *appv1.AgentEnvGateway `json:"agentEnvGateway,omitempty"`

	// SandboxNamespaceUID binds the token to one namespace object, so deleting
	// the namespace and recreating the same name does not hand the session a
	// fresh sandbox.
	SandboxNamespaceUID string `json:"sandboxNamespaceUID"`

	// Ordinary scoped sessions resolve their tool list on every request.
	Mode  Mode     `json:"mode"`
	Tools []string `json:"tools,omitempty"`

	// SandboxExpiresAt binds a sandbox token to the sandbox lifetime it was
	// issued for. A session may outlive its sandbox; only sandbox writes end.
	SandboxExpiresAt int64 `json:"sandboxExpiresAt,omitempty"`

	// StandardClaims carries aud, exp and iss, which the JWT library already
	// models. Declaring an audience field here as well would shadow the
	// embedded one, and a caller that set it would be silently ignored.
	jwt.StandardClaims
}

// Verifier turns a token into the scope of a request.
type Verifier struct {
	// Secret is the platform's signing secret. It is the same secret the
	// console tokens use, so a deployment has one place to rotate.
	Secret string
}

// SignSession issues a token for a session. The platform calls it; keeping it
// here is what stops the claim names from existing in two places.
//
// It fills in the audience when the caller leaves it out, because this function
// only ever issues tokens for this surface, and a token that surface would
// refuse is not a token worth signing.
func SignSession(secret string, claims SessionClaims) (string, error) {
	if err := ValidateAgentEnvGateway(scopeValue(claims.Scope).Kind, claims.Capabilities, claims.AgentEnvGateway); err != nil {
		return "", err
	}
	if claims.Audience == "" {
		claims.Audience = Audience
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		return "", fmt.Errorf("signing the session token: %w", err)
	}
	return signed, nil
}

// Verify checks a token and returns the session it establishes.
//
// Every check refuses rather than defaults: a token without an audience, an
// expiry, a session id or a known mode establishes nothing, because a session
// this server cannot describe is one it cannot bound.
func (v Verifier) Verify(token string) (Session, error) {
	if token == "" {
		return Session{}, fmt.Errorf("no token was presented")
	}
	if v.Secret == "" {
		return Session{}, fmt.Errorf("this server has no signing secret, so it cannot verify anything")
	}

	claims := &SessionClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (interface{}, error) {
		return []byte(v.Secret), nil
	})
	if err != nil {
		return Session{}, fmt.Errorf("the token could not be verified")
	}
	if !parsed.Valid {
		return Session{}, fmt.Errorf("the token is not valid")
	}

	switch {
	case claims.Audience != Audience:
		return Session{}, fmt.Errorf("the token was issued for %q, not for this surface", claims.Audience)
	case claims.SessionUID == "":
		return Session{}, fmt.Errorf("the token names no session")
	case claims.ExpiresAt == 0:
		return Session{}, fmt.Errorf("the token has no expiry")
	case claims.Id == "":
		return Session{}, fmt.Errorf("the token has no id, so it could never be revoked")
	case claims.Mode != ModeReadOnly && claims.Mode != ModeSandbox:
		return Session{}, fmt.Errorf("the token carries the unknown mode %q", claims.Mode)
	case claims.SessionNamespace == "" || claims.SessionName == "":
		return Session{}, fmt.Errorf("the token does not say which session object it was issued for")
	}

	if err := ValidateAgentEnvGateway(scopeValue(claims.Scope).Kind, claims.Capabilities, claims.AgentEnvGateway); err != nil {
		return Session{}, err
	}
	scoped := claims.Scope != nil
	if scoped {
		if !claims.Scope.Valid() {
			return Session{}, fmt.Errorf("the token names an incomplete or unknown scope")
		}
		for _, capability := range claims.Capabilities {
			if !scope.KnownCapability(capability) {
				return Session{}, fmt.Errorf("the token names the unknown capability %q", capability)
			}
		}
	}

	session := Session{
		UID:                     claims.SessionUID,
		Owner:                   claims.Subject,
		SessionNamespace:        claims.SessionNamespace,
		SessionName:             claims.SessionName,
		TokenJTI:                claims.Id,
		GroupUID:                claims.GroupUID,
		SandboxNamespaceUID:     claims.SandboxNamespaceUID,
		SandboxExpiresAt:        sandboxExpiryFromUnix(claims.SandboxExpiresAt),
		Mode:                    claims.Mode,
		Tools:                   claims.Tools,
		ExpiresAt:               time.Unix(claims.ExpiresAt, 0),
		Scoped:                  scoped,
		Scope:                   scopeValue(claims.Scope),
		Capabilities:            append([]scope.Capability(nil), claims.Capabilities...),
		EnvironmentCapabilities: environmentCapabilitiesOf(claims.EnvironmentCapabilities),
		Permissions:             claims.Permissions,
		AgentEnvGateway:         claims.AgentEnvGateway,
	}
	return session, nil
}

// environmentCapabilitiesOf copies the token's environment narrowings into the
// API's own type.
func environmentCapabilitiesOf(values []string) []appv1.EnvironmentCapability {
	if len(values) == 0 {
		return nil
	}
	out := make([]appv1.EnvironmentCapability, 0, len(values))
	for _, value := range values {
		out = append(out, appv1.EnvironmentCapability(value))
	}
	return out
}

func environmentCapabilityContains(values []appv1.EnvironmentCapability, want appv1.EnvironmentCapability) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func sandboxExpiryFromUnix(value int64) time.Time {
	if value == 0 {
		return time.Time{}
	}
	return time.Unix(value, 0)
}

// scopeValue reads an optional scope without dereferencing a nil one.
func scopeValue(value *scope.Session) scope.Session {
	if value == nil {
		return scope.Session{}
	}
	return *value
}

// sessionKeepsTokenPolicy reports whether a session's token still carries the
// issue-time tool and permission policy. Dedicated verification, delivery
// observation and AgentEnv gateway sessions keep that immutable snapshot;
// ordinary scoped sessions resolve the policy from the live session each time.
func sessionKeepsTokenPolicy(session *appv1.AgentSession) bool {
	if session == nil {
		return false
	}
	return session.IsVerificationSession() || session.IsDeliveryObserver() || session.Spec.AgentEnvGateway != nil
}

// BearerToken reads the bearer token a request presents. It is the transport's
// half of establishing a session: the server takes the token out of the header,
// and the verifier decides whether it is the platform's.
func BearerToken(r *http.Request) (string, error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", fmt.Errorf("no Authorization header was sent")
	}

	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", fmt.Errorf("the Authorization header is not a bearer token")
	}

	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", fmt.Errorf("the Authorization header carries an empty token")
	}

	return token, nil
}

// Session verifies one token and returns the session it establishes. It is what
// a deployment wires into Server.SessionFrom.
func (v Verifier) Session(token string) (Session, error) {
	return v.Verify(token)
}
