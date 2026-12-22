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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrDigestMismatch reports that a submission reused an idempotency key with
// other arguments.
//
// It is a refusal rather than a replay: the caller asked for one thing under a
// key that already stands for another, and answering with the recorded record
// would answer a question nobody asked while the thing they did ask for went
// unrecorded.
var ErrDigestMismatch = errors.New("the idempotency key was already used for a submission with different arguments")

// RequestName builds the deterministic object name one submission reserves.
//
// A name is the platform's only uniqueness primitive: two creates with the same
// name cannot both succeed, whoever they come from, so deriving the name from
// the session and the caller's key is what makes a retry land on the record the
// first attempt left behind rather than on a second one. The session UID is part
// of the hash because a key is the caller's, not the platform's: two sessions
// that happen to pick the same key must not collide, and a session that is
// recreated must not inherit its predecessor's records.
//
// The name is <prefix>-<hex of the first 8 bytes of the SHA-256>, which is 16
// hexadecimal characters: long enough that two submissions colliding is not a
// thing that happens, and short enough to stay well inside the 63 characters an
// object name may have.
func RequestName(prefix, sessionUID, key string) (string, error) {
	if prefix == "" {
		return "", fmt.Errorf("a request name needs a prefix, and none was given")
	}
	if sessionUID == "" {
		return "", fmt.Errorf("a request name needs the session it belongs to, and none was given")
	}
	if key == "" {
		return "", fmt.Errorf("a request name needs an idempotency key, and none was given")
	}

	sum := sha256.Sum256([]byte(prefix + "\x00" + sessionUID + "\x00" + key))
	return prefix + "-" + hex.EncodeToString(sum[:8]), nil
}

// ArgsDigest hashes the arguments of one submission, so a retry can be compared
// with what was submitted the first time.
//
// The hash is over normalized JSON rather than over the bytes the caller sent:
// two encodings of the same arguments — key order, whitespace — are the same
// submission, and a digest taken over the wire bytes would call a retry a
// conflict. Marshalling a decoded value is what normalizes them, because the
// encoder writes object keys in a fixed order.
func ArgsDigest(args interface{}) (string, error) {
	normalized, err := normalizeArgs(args)
	if err != nil {
		return "", fmt.Errorf("the arguments could not be normalized: %w", err)
	}

	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", fmt.Errorf("the normalized arguments could not be encoded: %w", err)
	}

	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// SameSubmission reports whether an existing record is the submission the given
// arguments describe.
//
// A record whose digest is empty predates the digest rule or was written by a
// path that did not record one, and it is reported as the same submission: the
// name it was found under is the deterministic one for this key, so the caller
// is being handed the record its own key reserved, and refusing it would refuse
// a replay the platform just recognised.
func SameSubmission(existingDigest, digest string) bool {
	return existingDigest == "" || existingDigest == digest
}

// normalizeArgs decodes JSON arguments into the generic value the encoder can
// write in a canonical order.
func normalizeArgs(args interface{}) (interface{}, error) {
	switch value := args.(type) {
	case nil:
		return nil, nil
	case json.RawMessage:
		return decodeArgs(value)
	case []byte:
		return decodeArgs(value)
	default:
		// The caller may have decoded the arguments already, in which case the
		// value is mapped back through JSON so the same rule applies: an
		// in-memory map has no order, and a struct carries field order the wire
		// form does not.
		encoded, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		return decodeArgs(encoded)
	}
}

func decodeArgs(raw []byte) (interface{}, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var value interface{}
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	return value, nil
}
