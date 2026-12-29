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
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// NewJTI mints the identifier of one issued token. The platform records it on
// the session, which is what makes a token revocable: a token whose jti is no
// longer the session's is refused, whether or not it has expired.
func NewJTI() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("minting a token id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// SessionClaimsOf builds the claims for one session.
//
// It reads the session the platform recorded rather than anything the caller
// says, so what a token carries and what the platform believes cannot drift:
// the scope a session has is the scope its object has.
//
// Everything it cannot state is an error rather than a default. A session
// without an expiry, without a UID, or in a mode this surface does not know
// would otherwise become a token that establishes something nobody described.
func SessionClaimsOf(session *appv1.AgentSession, jti string, now time.Time) (SessionClaims, error) {
	if session == nil {
		return SessionClaims{}, fmt.Errorf("no session was given")
	}
	facts, err := scope.FactsOf(session)
	if err != nil {
		return SessionClaims{}, err
	}
	return SessionClaimsOfWith(session, jti, now, facts)
}

// SessionClaimsOfWith builds the claims for one session with the three-level
// facts a handler reads from the API. SessionClaimsOf is the legacy form; this
// is the one a scoped session uses, and it is what lets a token carry an
// immutable scope identity. Ordinary scoped tokens leave the tool and
// permission policy to the live session; dedicated verification, delivery
// observation and gateway tokens keep the issue-time snapshot.
func SessionClaimsOfWith(session *appv1.AgentSession, jti string, now time.Time, facts scope.Facts) (SessionClaims, error) {
	if session == nil {
		return SessionClaims{}, fmt.Errorf("no session was given")
	}
	if session.UID == "" {
		return SessionClaims{}, fmt.Errorf("the session has no UID, so a token for it could not be tied to it")
	}
	if jti == "" {
		return SessionClaims{}, fmt.Errorf("no token id was given, so the token could not be revoked")
	}
	mode := effectiveMode(session, facts)
	if mode != appv1.SessionModeReadOnly && mode != appv1.SessionModeSandbox {
		return SessionClaims{}, fmt.Errorf("the session carries the unknown mode %q", mode)
	}
	if session.Status.ExpiresAt == nil || session.Status.ExpiresAt.IsZero() {
		return SessionClaims{}, fmt.Errorf("the session has no expiry, and a session without one is not trusted")
	}
	if session.Namespace == "" || session.Name == "" {
		return SessionClaims{}, fmt.Errorf("the session has no namespace or name, so the token could not point back at it")
	}
	if session.Spec.Owner.User == "" {
		return SessionClaims{}, fmt.Errorf("the session records no owner, so nothing it did could be attributed")
	}
	if err := facts.Valid(); err != nil {
		return SessionClaims{}, err
	}
	if err := ValidateGatewaySpec(&session.Spec); err != nil {
		return SessionClaims{}, err
	}

	// A sandbox session writes somewhere, so it has to say where. A read-only
	// session has no sandbox and is not asked for one.
	if mode == appv1.SessionModeSandbox && session.Status.SandboxNamespaceUID == "" {
		return SessionClaims{}, fmt.Errorf("the session may write in a sandbox but records no sandbox namespace")
	}

	claims := SessionClaims{
		SessionUID:          string(session.UID),
		SessionNamespace:    session.Namespace,
		SessionName:         session.Name,
		GroupUID:            session.Spec.GroupRef.UID,
		SandboxNamespaceUID: session.Status.SandboxNamespaceUID,
		Mode:                Mode(mode),
		StandardClaims: jwt.StandardClaims{
			Audience:  Audience,
			Id:        jti,
			IssuedAt:  now.Unix(),
			ExpiresAt: session.Status.ExpiresAt.Unix(),
			Subject:   session.Spec.Owner.User,
		},
	}
	keepPolicy := !facts.Scoped || sessionKeepsTokenPolicy(session)
	if keepPolicy {
		for _, tool := range session.Spec.Tools {
			claims.Tools = append(claims.Tools, string(tool))
		}
	}
	if facts.Scoped {
		claims.Scope = &facts.Scope
		claims.AgentEnvGateway = session.Spec.AgentEnvGateway.DeepCopy()
		if keepPolicy {
			claims.Capabilities = append([]scope.Capability(nil), facts.Capabilities...)
			claims.Permissions = session.Spec.Permissions.DeepCopy()
			for _, capability := range session.Spec.EnvironmentCapabilities {
				claims.EnvironmentCapabilities = append(claims.EnvironmentCapabilities, string(capability))
			}
		}
		if facts.Scope.Kind == scope.KindResourceGroup {
			claims.GroupUID = facts.Scope.Ref.UID
		}
	}
	if session.Status.SandboxNamespaceUID != "" {
		if expiry := sandboxExpiryOf(session); !expiry.IsZero() {
			claims.SandboxExpiresAt = expiry.Unix()
		}
	}
	return claims, nil
}

// sandboxExpiryOf is the sandbox's own deadline when it has one and the
// session's deadline otherwise, because an unset sandbox expiry means the
// sandbox is bounded by the session.
func sandboxExpiryOf(session *appv1.AgentSession) time.Time {
	if session == nil {
		return time.Time{}
	}
	if session.Status.SandboxExpiresAt != nil && !session.Status.SandboxExpiresAt.IsZero() {
		return session.Status.SandboxExpiresAt.Time
	}
	if session.Status.ExpiresAt != nil && !session.Status.ExpiresAt.IsZero() {
		return session.Status.ExpiresAt.Time
	}
	return time.Time{}
}

// effectiveMode gives a scoped session the mode its token gate needs. The
// three-level model decides writes by capabilities and operation rules rather
// than by mode; the token still carries readonly or sandbox so existing
// readers, the sandbox gate and old tokens keep one vocabulary. Unscoped tokens derive the same flag from the sandbox request.
func effectiveMode(session *appv1.AgentSession, facts scope.Facts) appv1.SessionMode {
	if !facts.Scoped {
		if session.WantsSandbox() {
			return appv1.SessionModeSandbox
		}
		return appv1.SessionModeReadOnly
	}
	// A scoped session's sandbox lifetime is independent of the session's.
	// When the controller clears the sandbox UID the session stays usable for
	// its non-sandbox capabilities; the token can only describe the sandbox
	// that is actually present.
	if session.Status.SandboxNamespaceUID == "" {
		return appv1.SessionModeReadOnly
	}
	return appv1.SessionModeSandbox
}
