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
	"fmt"
	"strings"
	"time"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// RequestKind is what kind of thing a receipt describes. The four exist
// because an agent can leave four different records behind, and a caller that
// polls one has to know which it is holding.
type RequestKind string

const (
	// RequestKindPermission is a permission request: a session asking for scope
	// it does not hold, decided by a person.
	RequestKindPermission RequestKind = "PermissionRequest"

	// RequestKindChange is a change request: a validated change handed to a
	// person to land.
	RequestKindChange RequestKind = "ChangeRequest"

	// RequestKindModification is a modification request: a typed change to one
	// observed object, decided by the session's owner and then by the authority
	// the approval policy names.
	RequestKindModification RequestKind = "ModificationRequest"

	// RequestKindSmoke is a smoke test: a Job inside the sandbox whose result
	// arrives later.
	RequestKindSmoke RequestKind = "SmokeTest"
)

// NextAction tells a caller what to do with a receipt.
type NextAction string

const (
	// ActionAwait means the request has not finished and the caller should wait
	// on it. It is the answer for a request a person still has to decide, and for
	// an accepted change nobody has landed yet.
	ActionAwait NextAction = "await"

	// ActionDone means the request has reached a state nothing will move it out
	// of, and reading it again is not useful.
	ActionDone NextAction = "done"
)

// Receipt is the single answer an asynchronous tool gives.
//
// It is what stands in for a server push: the work outlives one HTTP call, so
// the call answers with a handle and the caller asks again. The handle names the
// record rather than describing it, because the authority on the outcome is the
// object's status and a copy of it here would be a second truth.
type Receipt struct {
	// RequestID is the record's name, and what a caller polls with.
	RequestID string `json:"requestId"`

	// Kind is which record the id names.
	Kind RequestKind `json:"kind"`

	// Phase is the record's current phase, read from it rather than inferred.
	Phase string `json:"phase"`

	// WaitingOn names who or what the request is waiting for, so a caller can
	// say "a reviewer has to decide this" rather than "it is pending".
	WaitingOn []string `json:"waitingOn,omitempty"`

	// NextAction is await or done.
	NextAction NextAction `json:"nextAction"`

	// ExpiresAt is when the request stops being answerable.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`

	// RetryAfterSeconds is how long to wait before asking again. It is set only
	// when there is a reason to expect the answer to change soon.
	RetryAfterSeconds *int `json:"retryAfterSeconds,omitempty"`

	// Message is what a person would say about the state, when the platform has
	// something to say.
	Message string `json:"message,omitempty"`

	// Links are the console pages a person can open for the same record, so an
	// agent can tell a human where to look without composing a URL itself.
	Links map[string]string `json:"links,omitempty"`

	// These fields summarize one modification request. Only the target
	// locator and the actual recorded executor are safe to include here.
	Target       *ReceiptTarget `json:"target,omitempty"`
	Executor     string         `json:"executor,omitempty"`
	ApprovalMode string         `json:"approvalMode,omitempty"`

	// GrantRef names the authorization an approved permission request produced.
	// It is beside the receipt rather than inside it because it is about a
	// different record: the request is finished, and what it produced is a grant
	// the caller reads with.
	GrantRef *RequestGrant `json:"grantRef,omitempty"`
}

// ReceiptTarget intentionally excludes change arguments and live object data.
type ReceiptTarget struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// RequestGrant names one authorization a request produced.
type RequestGrant struct {
	// Namespace is where the authorization lives.
	Namespace string `json:"namespace"`

	// Name of the authorization.
	Name string `json:"name"`

	// UID of the authorization, so a reader that cached it can tell whether the
	// name still means the same object.
	UID string `json:"uid,omitempty"`
}

// Terminal reports whether the phase is one the record does not leave.
//
// A change request that has been accepted is deliberately not terminal: a person
// still has to land it, and a receipt that said "done" there would tell the
// caller a change had been applied when nothing had been.
func Terminal(kind RequestKind, phase string) bool {
	switch kind {
	case RequestKindPermission:
		switch phase {
		case "Approved", "Rejected", "Cancelled", "Expired":
			return true
		}
		return false
	case RequestKindChange:
		switch phase {
		case "Applied", "Rejected", "Cancelled":
			return true
		}
		return false
	case RequestKindModification:
		switch phase {
		case "Applied", "Rejected", "TimedOut", "Cancelled", "Failed", "Unknown":
			return true
		}
		return false
	case RequestKindSmoke:
		switch phase {
		case "Succeeded", "Failed", "Cancelled":
			return true
		}
		return false
	default:
		return false
	}
}

// NextActionFor answers what a caller should do with a phase.
func NextActionFor(kind RequestKind, phase string) NextAction {
	if Terminal(kind, phase) {
		return ActionDone
	}
	return ActionAwait
}

// WaitingOnFor names who a phase is waiting for. It is derived from the kind
// because the platform knows who decides those records; a caller should not have
// to model that.
func WaitingOnFor(kind RequestKind, phase string) []string {
	if Terminal(kind, phase) {
		return nil
	}

	switch kind {
	case RequestKindPermission:
		return []string{"reviewer"}
	case RequestKindChange:
		if phase == "Accepted" {
			return []string{"lander"}
		}
		return []string{"reviewer"}
	case RequestKindModification:
		switch phase {
		case "PendingAuthority":
			return []string{"authority"}
		case "Executing":
			return []string{"execution"}
		default:
			// PendingUser, and the Pending a receipt reports before the controller
			// writes a phase, both wait on the session's owner.
			return []string{"owner"}
		}
	case RequestKindSmoke:
		return []string{"platform"}
	default:
		return nil
	}
}

// KindOfID answers which kind of record one request id names, by the prefix the
// platform names requests with.
//
// The id is the only thing a route receives, and the four kinds live in four
// different objects, so the prefix is what says where to look. An id with no
// known prefix names nothing this platform issued, which is answered as "not
// found" rather than guessed at.
func KindOfID(id string) (RequestKind, bool) {
	switch {
	case hasPrefix(id, constants.RequestIDPrefixPermission):
		return RequestKindPermission, true
	case hasPrefix(id, constants.RequestIDPrefixChange):
		return RequestKindChange, true
	case hasPrefix(id, constants.RequestIDPrefixModification):
		return RequestKindModification, true
	case hasPrefix(id, constants.RequestIDPrefixSmoke):
		return RequestKindSmoke, true
	default:
		return "", false
	}
}

// hasPrefix reports whether an id begins with one request prefix as a segment:
// the platform issues names of the form "<prefix>-<digest>", so a bare prefix
// names no record.
func hasPrefix(id, prefix string) bool {
	return strings.HasPrefix(id, prefix+"-")
}

// Validate checks that a receipt describes something a caller can act on. It
// refuses a record with no id or an unknown kind, because a handle that names
// nothing is worse than an error: a caller would poll it forever.
func (r Receipt) Validate() error {
	if r.RequestID == "" {
		return fmt.Errorf("a receipt with no id names no record to poll")
	}
	switch r.Kind {
	case RequestKindPermission, RequestKindChange, RequestKindModification, RequestKindSmoke:
	default:
		return fmt.Errorf("the receipt names the unknown kind %q", r.Kind)
	}
	if r.Phase == "" {
		return fmt.Errorf("the receipt has no phase, so a caller cannot tell whether to wait")
	}
	if r.NextAction != ActionAwait && r.NextAction != ActionDone {
		return fmt.Errorf("the receipt's next action %q is neither await nor done", r.NextAction)
	}
	return nil
}
