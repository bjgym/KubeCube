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

// Package install serves the files one command needs to join a cluster to a
// pivot, and the one-time credential that command carries.
//
// The problem this solves is not that self-registration is missing — it has
// worked since the member side existed. It is that joining a cluster took five
// steps a person had to assemble: fetch the installer from a distribution host,
// edit the configuration so the install renders a member rather than a pivot,
// carry a kubeconfig for the pivot across, then discover on the target host that
// its API server is on a loopback address, or that a single-node cluster keeps
// its control-plane taint, or that its firewall refuses the pivot. Every one of
// those fails after a cluster has been half-built.
//
// What replaces it is one command the console prints:
//
//	curl -fsSL https://<pivot>/api/v1/cube/install/member-bootstrap.sh?token=<once> | bash -s -- --pivot <pivot>:30443
//
// The script, the manifests and the chart come from the pivot that is asking for
// the cluster, not from a shared download host: an enterprise install has no
// route to that host, and a busy pivot serving its own files is one fewer thing
// to keep reachable. The token is what makes that safe — it is minted for one
// cluster name, it is good for one use, it expires, and it is the only thing a
// command line has to carry.
package install

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// tokenBytes is how much entropy one token carries. 32 bytes is what the
	// rest of the platform mints session material from, and a token that guards
	// a cluster's onboarding should not be weaker than a session token.
	tokenBytes = 32

	// DefaultTTL is how long a minted token is good for. It bounds the window in
	// which a leaked command line is useful, and it is short because a person is
	// meant to paste and run it immediately. A cluster whose network takes longer
	// than this to reach is a network problem, not a token problem.
	DefaultTTL = 30 * time.Minute
)

// Errors a redemption can answer. They are distinct because the console renders
// them differently: an expired token is "generate a new command", an unknown one
// is "this command is not from here", and a used one is "that command already
// built this cluster".
var (
	ErrTokenUnknown = errors.New("this onboarding token is not one this platform issued")
	ErrTokenExpired = errors.New("this onboarding token has expired; generate a new command")
	ErrTokenUsed    = errors.New("this onboarding token has already been used; generate a new command")
	ErrTokenForClus = errors.New("this onboarding token was issued for a different cluster name")
)

// Token is what one issuance produced. The secret is returned to the caller once
// and never stored: the record keeps a digest, so a leaked record cannot be
// replayed and an operator reading it learns nothing.
type Token struct {
	// Secret is the value that goes into the command line. It is only ever in
	// this process's memory and in the response that carries it.
	Secret string

	// ClusterName is the ONLY cluster this token may onboard. Binding it is what
	// stops a command minted for a test cluster from building a production one.
	ClusterName string

	// IssuedBy is the account that asked for it, kept so an operator reading the
	// record can ask that person what the command was for.
	IssuedBy string

	// ExpiresAt bounds how long it is good for.
	ExpiresAt time.Time
}

// Record is the non-secret half, and the shape a Cluster annotation carries.
//
// It is stored as an annotation rather than a Secret: a Secret in the install
// namespace would be readable by more identities than the token itself should
// be, and the platform already has a place for "something about this cluster"
// that every reader of the cluster list goes through.
type Record struct {
	// Digest is SHA-256 of the secret. A digest is enough to compare against
	// because the secret is high-entropy; a salted hash is for low-entropy
	// passwords and buys nothing here.
	Digest string `json:"digest"`

	// ClusterName is the cluster this token may onboard.
	ClusterName string `json:"clusterName"`

	// IssuedBy, IssuedAt and ExpiresAt make the record legible to a person.
	IssuedBy  string    `json:"issuedBy"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`

	// UsedAt is set the first time the token is redeemed. A zero value is an
	// unused token; once this is set the token is dead whatever its expiry says.
	UsedAt *time.Time `json:"usedAt,omitempty"`

	// PivotAPI is the address the member registers against, decided ONCE when a
	// person asked for the command and written down with the record.
	//
	// It is here because the address cannot be re-derived later: the console
	// knows the host the operator reached it at, while the credential endpoint is
	// called by a shell on another cluster and has no such request. Resolving it
	// twice produced two answers — a command naming the real pivot and a
	// credential naming the chart's placeholder — and the member's warden dialled
	// an address that answered nothing. Recording it means the command and the
	// credential it downloads cannot disagree.
	PivotAPI string `json:"pivotApi,omitempty"`

	// PivotAPIServer is the address the member registers against: the pivot's
	// Kubernetes API server, not cube's HTTPS port. It is recorded alongside
	// PivotAPI because they are different servers with different credentials —
	// one takes a ServiceAccount token, the other takes the console's JWT — and
	// deriving them separately is what produced a credential for the wrong one.
	PivotAPIServer string `json:"pivotApiServer,omitempty"`
}

// Mint returns a new token and its record. The secret is generated here and the
// digest computed here, so a caller cannot mint a token whose record does not
// match it.
func Mint(clusterName, issuedBy string, ttl time.Duration, now time.Time) (Token, Record, error) {
	if clusterName == "" {
		return Token{}, Record{}, fmt.Errorf("a token must name the cluster it onboards")
	}
	if issuedBy == "" {
		return Token{}, Record{}, fmt.Errorf("a token must name who asked for it")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}

	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, Record{}, fmt.Errorf("cannot generate a token: %v", err)
	}

	// URL-safe so the value survives being pasted into a shell, a chat window and
	// a query string without escaping.
	secret := base64.RawURLEncoding.EncodeToString(raw)

	return Token{
			Secret:      secret,
			ClusterName: clusterName,
			IssuedBy:    issuedBy,
			ExpiresAt:   now.Add(ttl),
		}, Record{
			Digest:      digestOf(secret),
			ClusterName: clusterName,
			IssuedBy:    issuedBy,
			IssuedAt:    now,
			ExpiresAt:   now.Add(ttl),
		}, nil
}

// Redeem answers whether a presented secret may onboard the named cluster, and
// why not when it may not.
//
// It takes the secret and the record rather than reading storage, so the rules
// can be tested without a cluster. Marking the record used is the caller's job:
// this function only decides, because a decision and a write are different
// failures and a caller that mashed them together would mark a token used by
// failing to serve a file.
func Redeem(secret, clusterName string, record Record, now time.Time) error {
	if secret == "" {
		return ErrTokenUnknown
	}
	if record.Digest == "" {
		return ErrTokenUnknown
	}
	if !constantTimeEqual(digestOf(secret), record.Digest) {
		return ErrTokenUnknown
	}
	if record.UsedAt != nil {
		return ErrTokenUsed
	}
	if now.After(record.ExpiresAt) {
		return ErrTokenExpired
	}
	// The cluster name is compared last, so a wrong name on an expired token is
	// answered with "expired", which tells the person what to do. An empty name
	// is refused rather than treated as "any": a caller that names no cluster
	// has not said which cluster it is onboarding, and the answer to that is
	// not yes.
	if clusterName != record.ClusterName {
		return ErrTokenForClus
	}
	return nil
}

// digestOf is the only place the digest is computed, so minting and redeeming
// cannot drift.
func digestOf(secret string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(secret)))
	return hex.EncodeToString(sum[:])
}

// constantTimeEqual compares two hex digests without leaking where they differ.
//
// crypto/subtle would be the shorter way to say this, but it panics on
// differently-sized inputs, and a record whose digest was truncated (by a
// hand-edit, by an older version) must answer "not this token" rather than take
// the process down.
func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
