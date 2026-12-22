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

package install

import (
	"testing"
	"time"
)

// A token is the only thing a command line carries, so what it may and may not
// do is the whole security story of this feature. Each case below is one way a
// command could be misused, and the answer has to be a refusal.
func TestRedeem(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	token, record, err := Mint("prod-shanghai", "admin", time.Hour, now)
	if err != nil {
		t.Fatalf("cannot mint: %v", err)
	}

	expired := record
	expired.ExpiresAt = now.Add(-time.Minute)

	usedAt := now
	used := record
	used.UsedAt = &usedAt

	tests := []struct {
		name        string
		secret      string
		clusterName string
		record      Record
		want        error
	}{
		{
			name:        "a fresh token onboards the cluster it names",
			secret:      token.Secret,
			clusterName: "prod-shanghai",
			record:      record,
		},
		{
			name:        "an empty secret is not a token",
			secret:      "",
			clusterName: "prod-shanghai",
			record:      record,
			want:        ErrTokenUnknown,
		},
		{
			name:        "a record nobody wrote is not a token",
			secret:      token.Secret,
			clusterName: "prod-shanghai",
			record:      Record{},
			want:        ErrTokenUnknown,
		},
		{
			name:        "another token is not this token",
			secret:      "not-this-secret",
			clusterName: "prod-shanghai",
			record:      record,
			want:        ErrTokenUnknown,
		},
		{
			name:        "an expired token is refused",
			secret:      token.Secret,
			clusterName: "prod-shanghai",
			record:      expired,
			want:        ErrTokenExpired,
		},
		{
			name:        "a spent token is refused",
			secret:      token.Secret,
			clusterName: "prod-shanghai",
			record:      used,
			want:        ErrTokenUsed,
		},
		{
			// Defence in depth: the handler loads a record by the cluster name in
			// the request, so a token for another cluster is already absent under
			// that name. This check is what holds if a record is ever mislabelled
			// or carried across.
			name:        "a record naming another cluster does not onboard this one",
			secret:      token.Secret,
			clusterName: "prod-beijing",
			record:      record,
			want:        ErrTokenForClus,
		},
		{
			// A caller that names no cluster has not said which cluster it is
			// onboarding, and an empty name must not mean "any".
			name:        "a token bound to a cluster is not redeemed cluster-free",
			secret:      token.Secret,
			clusterName: "",
			record:      record,
			want:        ErrTokenForClus,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Redeem(tt.secret, tt.clusterName, tt.record, now); got != tt.want {
				t.Errorf("Redeem = %v, want %v", got, tt.want)
			}
		})
	}
}

// The record keeps a digest, not the secret. A record that could be replayed
// would make the whole one-use design pointless.
func TestRecordKeepsNoSecret(t *testing.T) {
	now := time.Now()
	token, record, err := Mint("c1", "admin", time.Hour, now)
	if err != nil {
		t.Fatalf("cannot mint: %v", err)
	}

	if record.Digest == token.Secret {
		t.Fatal("the record carries the secret itself")
	}
	if len(record.Digest) != 64 {
		t.Errorf("the digest is %d characters, want 64 hex characters of a SHA-256", len(record.Digest))
	}
	if record.ClusterName != "c1" {
		t.Errorf("ClusterName = %q", record.ClusterName)
	}
	if record.IssuedBy != "admin" {
		t.Errorf("IssuedBy = %q", record.IssuedBy)
	}
	if record.UsedAt != nil {
		t.Error("a freshly minted record is already marked used")
	}
}

// Two mintings must not produce the same secret, or one command would redeem
// another's record.
func TestMintProducesDistinctSecrets(t *testing.T) {
	now := time.Now()
	first, _, err := Mint("c1", "admin", time.Hour, now)
	if err != nil {
		t.Fatalf("cannot mint: %v", err)
	}
	second, _, err := Mint("c1", "admin", time.Hour, now)
	if err != nil {
		t.Fatalf("cannot mint: %v", err)
	}
	if first.Secret == second.Secret {
		t.Fatal("two mintings produced the same secret")
	}
}

func TestMintRequiresClusterAndIssuer(t *testing.T) {
	now := time.Now()
	if _, _, err := Mint("", "admin", time.Hour, now); err == nil {
		t.Error("a token with no cluster name was minted")
	}
	if _, _, err := Mint("c1", "", time.Hour, now); err == nil {
		t.Error("a token with no issuer was minted")
	}
}

// The digest comparison must not leak where two values differ, and it must not
// take the process down on a truncated record either.
func TestConstantTimeEqual(t *testing.T) {
	if !constantTimeEqual("abcd", "abcd") {
		t.Error("identical values compared unequal")
	}
	if constantTimeEqual("abcd", "abce") {
		t.Error("different values compared equal")
	}
	if constantTimeEqual("abcd", "abc") {
		t.Error("values of different length compared equal")
	}
}
