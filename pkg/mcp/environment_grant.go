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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	// EnvironmentGrantPrefix identifies the compact internal authorization
	// agentenv accepts. It is deliberately not the resource-session token
	// format: the two are different credentials with different audiences, and
	// forwarding the former is exactly what the design forbids.
	EnvironmentGrantPrefix = "kcenvg1"
	// EnvironmentGrantAudience is the audience an internal environment grant
	// must name.
	EnvironmentGrantAudience = "kubecube-agentenv-internal"
	// EnvironmentGrantIssuer is the platform that mints the grant.
	EnvironmentGrantIssuer = "kubecube"
	// EnvironmentGrantMaxTTL bounds one internal authorization. It is minted
	// per tool call after the session was re-read, so it only has to cover the
	// hand-off to the execution service.
	EnvironmentGrantMaxTTL = 60 * time.Second
)

// EnvironmentGrantClaims is one bounded internal execution authorization. It
// carries the session identity and the one target, tool and capability it was
// minted for; it never carries the resource-session token.
type EnvironmentGrantClaims struct {
	Issuer           string   `json:"iss"`
	Audience         string   `json:"aud"`
	TokenID          string   `json:"jti"`
	IssuedAt         int64    `json:"iat"`
	ExpiresAt        int64    `json:"exp"`
	SessionUID       string   `json:"sid"`
	SessionNamespace string   `json:"sns,omitempty"`
	SessionName      string   `json:"snm,omitempty"`
	SessionTokenJTI  string   `json:"sjti,omitempty"`
	SessionExpiresAt int64    `json:"sexp,omitempty"`
	SessionPhase     string   `json:"sph,omitempty"`
	Owner            string   `json:"owner"`
	GroupUID         string   `json:"gid"`
	EnvironmentID    string   `json:"eid"`
	AnchorUID        string   `json:"auid"`
	Tool             string   `json:"tool"`
	Capability       string   `json:"cap"`
	Capabilities     []string `json:"caps,omitempty"`
}

// SignEnvironmentGrant signs one internal environment authorization with the
// independent environment-authorization secret. The resource-session signing
// key is never shared with agentenv; this key only authenticates the bounded
// per-call grant. agentenv verifies the same compact format with a copy of this
// contract.
func SignEnvironmentGrant(secret string, claims EnvironmentGrantClaims) (string, error) {
	if strings.TrimSpace(secret) == "" {
		return "", fmt.Errorf("no internal environment signing secret is configured")
	}
	if claims.Issuer == "" {
		claims.Issuer = EnvironmentGrantIssuer
	}
	if claims.Audience == "" {
		claims.Audience = EnvironmentGrantAudience
	}
	now := time.Now().UTC()
	if claims.IssuedAt == 0 {
		claims.IssuedAt = now.Unix()
	}
	if claims.ExpiresAt == 0 {
		claims.ExpiresAt = now.Add(EnvironmentGrantMaxTTL).Unix()
	}
	if claims.ExpiresAt <= claims.IssuedAt {
		return "", fmt.Errorf("the internal environment authorization does not live in the future")
	}
	if claims.TokenID == "" {
		id, err := NewJTI()
		if err != nil {
			return "", err
		}
		claims.TokenID = id
	}
	if claims.SessionUID == "" || claims.Owner == "" || claims.GroupUID == "" ||
		claims.EnvironmentID == "" || claims.Tool == "" || claims.Capability == "" {
		return "", fmt.Errorf("the internal environment authorization is missing its session, target or operation")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encoding the internal environment authorization: %w", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	signature := mac.Sum(nil)
	return EnvironmentGrantPrefix + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(signature), nil
}

// VerifyEnvironmentGrant checks one internal environment authorization. The
// platform keeps this beside the signer so a test can round-trip the contract;
// agentenv implements the matching verifier because it is a separate module.
func VerifyEnvironmentGrant(secret, token string, now time.Time) (EnvironmentGrantClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != EnvironmentGrantPrefix {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization has an unknown format")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization payload is not base64url: %w", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization signature is not base64url: %w", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization signature is invalid")
	}
	var claims EnvironmentGrantClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return EnvironmentGrantClaims{}, fmt.Errorf("decoding the internal environment authorization: %w", err)
	}
	if claims.Audience != EnvironmentGrantAudience {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization names the wrong audience")
	}
	if claims.Issuer != EnvironmentGrantIssuer {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization names the wrong issuer")
	}
	if claims.TokenID == "" || claims.SessionUID == "" || claims.Owner == "" || claims.GroupUID == "" ||
		claims.EnvironmentID == "" || claims.Tool == "" || claims.Capability == "" {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization is missing its session, target or operation")
	}
	if claims.ExpiresAt <= now.Unix() {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization has expired")
	}
	if claims.SessionExpiresAt > 0 && claims.SessionExpiresAt <= now.Unix() {
		return EnvironmentGrantClaims{}, fmt.Errorf("the session has expired")
	}
	if claims.SessionPhase != "" && claims.SessionPhase != "Ready" {
		return EnvironmentGrantClaims{}, fmt.Errorf("the session is not Ready")
	}
	// Never accept a grant that lives longer than the documented maximum, even
	// if it was signed with the right key: an unbounded internal authorization
	// would outlive the revocation it is meant to be bounded by.
	if claims.IssuedAt > 0 && claims.ExpiresAt-claims.IssuedAt > int64(EnvironmentGrantMaxTTL/time.Second) {
		return EnvironmentGrantClaims{}, fmt.Errorf("the internal environment authorization outlives its maximum lifetime")
	}
	return claims, nil
}
