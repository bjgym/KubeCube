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

package agentapi

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// A retry has to land on the record the first attempt left behind, so the name
// it is given has to be the same name for the same submission.
func TestRequestNameIsDeterministic(t *testing.T) {
	first, err := RequestName(constants.RequestIDPrefixPermission, "uid-1", "key-1")
	if err != nil {
		t.Fatalf("RequestName: %v", err)
	}
	second, err := RequestName(constants.RequestIDPrefixPermission, "uid-1", "key-1")
	if err != nil {
		t.Fatalf("RequestName: %v", err)
	}
	if first != second {
		t.Errorf("the same submission got two names: %q and %q", first, second)
	}

	if !strings.HasPrefix(first, constants.RequestIDPrefixPermission+"-") {
		t.Errorf("the name %q does not begin with its prefix", first)
	}
	// prefix, dash, and 16 hexadecimal characters of the digest.
	if tail := strings.TrimPrefix(first, constants.RequestIDPrefixPermission+"-"); len(tail) != 16 {
		t.Errorf("the name %q carries %d characters of digest, want 16", first, len(tail))
	}
	if len(first) > 63 {
		t.Errorf("the name %q is longer than an object name may be", first)
	}
}

// A key is the caller's, so two sessions that pick the same key must not collide,
// and a recreated session must not inherit its predecessor's records.
func TestRequestNameSeparatesSessions(t *testing.T) {
	first, err := RequestName(constants.RequestIDPrefixPermission, "uid-1", "key")
	if err != nil {
		t.Fatalf("RequestName: %v", err)
	}
	second, err := RequestName(constants.RequestIDPrefixPermission, "uid-2", "key")
	if err != nil {
		t.Fatalf("RequestName: %v", err)
	}
	if first == second {
		t.Errorf("two sessions using the same key share the name %q", first)
	}

	third, err := RequestName(constants.RequestIDPrefixPermission, "uid-1", "another-key")
	if err != nil {
		t.Fatalf("RequestName: %v", err)
	}
	if first == third {
		t.Errorf("two keys share the name %q", first)
	}
}

func TestRequestNameRefusesIncompleteInput(t *testing.T) {
	cases := []struct{ prefix, session, key string }{
		{"", "uid-1", "key"},
		{constants.RequestIDPrefixPermission, "", "key"},
		{constants.RequestIDPrefixPermission, "uid-1", ""},
	}
	for i, c := range cases {
		if name, err := RequestName(c.prefix, c.session, c.key); err == nil {
			t.Errorf("case %d: RequestName = %q, want a refusal", i, name)
		}
	}
}

// Two encodings of the same arguments are the same submission, so the digest may
// not depend on key order or whitespace.
func TestArgsDigestIsCanonical(t *testing.T) {
	first, err := ArgsDigest(json.RawMessage(`{"a":1,"b":{"c":2,"d":"x"}}`))
	if err != nil {
		t.Fatalf("ArgsDigest: %v", err)
	}
	second, err := ArgsDigest(json.RawMessage(`{ "b": {"d": "x", "c": 2}, "a": 1 }`))
	if err != nil {
		t.Fatalf("ArgsDigest: %v", err)
	}
	if first != second {
		t.Errorf("the same arguments produced two digests: %q and %q", first, second)
	}

	different, err := ArgsDigest(json.RawMessage(`{"a":2,"b":{"c":2,"d":"x"}}`))
	if err != nil {
		t.Fatalf("ArgsDigest: %v", err)
	}
	if first == different {
		t.Errorf("different arguments produced the same digest %q", first)
	}

	// A value that was decoded already is the same submission as the wire form.
	decoded := map[string]interface{}{"a": float64(1), "b": map[string]interface{}{"c": float64(2), "d": "x"}}
	third, err := ArgsDigest(decoded)
	if err != nil {
		t.Fatalf("ArgsDigest: %v", err)
	}
	if first != third {
		t.Errorf("the decoded arguments produced a different digest: %q and %q", first, third)
	}
}

func TestArgsDigestOfNothingIsStable(t *testing.T) {
	first, err := ArgsDigest(nil)
	if err != nil {
		t.Fatalf("ArgsDigest: %v", err)
	}
	second, err := ArgsDigest(json.RawMessage(``))
	if err != nil {
		t.Fatalf("ArgsDigest: %v", err)
	}
	if first != second {
		t.Errorf("empty arguments produced two digests: %q and %q", first, second)
	}
}

// An existing record whose digest matches is the replay the key reserved; one
// whose digest differs is a conflict, not a replay.
func TestSameSubmission(t *testing.T) {
	if !SameSubmission("abc", "abc") {
		t.Error("the recorded digest does not recognise itself")
	}
	if SameSubmission("abc", "def") {
		t.Error("two different digests were reported as the same submission")
	}
	if !SameSubmission("", "def") {
		t.Error("a record that recorded no digest was not treated as the replay it is")
	}
}

// The prefix is what tells the platform where an unknown id lives, so each prefix
// has to resolve to the one kind it names.
func TestKindOfID(t *testing.T) {
	cases := []struct {
		id   string
		kind RequestKind
	}{
		{"pr-3d91c4a0b7f18e22", RequestKindPermission},
		{"cr-3d91c4a0b7f18e22", RequestKindChange},
		{"mr-3d91c4a0b7f18e22", RequestKindModification},
		{"st-3d91c4a0b7f18e22", RequestKindSmoke},
	}
	for _, c := range cases {
		kind, ok := KindOfID(c.id)
		if !ok {
			t.Errorf("KindOfID(%q) = not a request id", c.id)
			continue
		}
		if kind != c.kind {
			t.Errorf("KindOfID(%q) = %q, want %q", c.id, kind, c.kind)
		}
	}

	for _, id := range []string{"", "garbage", "pr", "mr", "xx-1"} {
		if kind, ok := KindOfID(id); ok {
			t.Errorf("KindOfID(%q) = %q, want no kind", id, kind)
		}
	}
}
