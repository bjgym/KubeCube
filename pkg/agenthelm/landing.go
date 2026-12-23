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

package agenthelm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// The trusted-content record a Helm change is approved against.
//
// A plan digest is an integrity check over rendered content, and a digest
// cannot be executed: to land a change the platform has to re-render the same
// content and prove it is the same. The values are therefore stored when the
// change is proposed, in the record the change request's evidence names, and
// re-rendered at landing. Storing the values rather than the rendered
// manifests keeps the stored object small and keeps the chart out of it: the
// chart is the one the live release already carries.
const (
	// ContentDataKey holds the encoded LandingContent.
	ContentDataKey = "content"

	// ContentDigestKey holds the digest the content was stored under.
	ContentDigestKey = "digest"

	// ContentChangeUIDAnnotation binds one content record to one change
	// request UID, so a recreated request of the same name does not inherit it.
	ContentChangeUIDAnnotation = "kubecube.io/change-request-uid"

	// ContentLabel marks a ConfigMap as a change's trusted content.
	ContentLabel = "kubecube.io/helm-change-content"
)

// ErrNotBound is answered when a change names a Helm release that the platform
// cannot resolve to one of the group's explicit bindings.
var ErrNotBound = errors.New("the Helm release named by the change is not bound to its group")

// ErrNoRunner is answered when no executor has been configured. A platform
// that cannot perform the write says so rather than recording a landing it did
// not perform.
var ErrNoRunner = errors.New("no Helm runner is configured, so this deployment cannot perform the write")

// ErrNoContent is answered when a Helm change carries no trusted content, which
// is what an older record or a proposal made outside the Helm surface looks
// like.
var ErrNoContent = errors.New("the Helm change carries no trusted content, so the platform cannot reproduce what was approved")

// LandingContent is the executed half of an approved Helm change: the
// operation, the values an upgrade renders with, and the revision a rollback
// returns to.
//
// Digest is the reviewed plan digest the change request carries. Landing
// recomputes the plan from this content against the live release and requires
// the same digest, so a record whose content was edited after approval is
// refused rather than executed.
type LandingContent struct {
	Operation Operation              `json:"operation"`
	Revision  int                    `json:"revision,omitempty"`
	Values    map[string]interface{} `json:"values,omitempty"`
	Digest    string                 `json:"digest,omitempty"`
}

// Validate answers whether this content is one the platform may execute.
//
// Install is refused: an install needs a chart source, and this platform has no
// controlled one. Refusing is deliberate; inventing a chart or accepting a URL
// from the caller would execute content nobody reviewed.
func (c LandingContent) Validate() error {
	if !c.Operation.Valid() {
		return fmt.Errorf("the Helm operation %q is not one this platform supports", c.Operation)
	}
	if c.Digest == "" {
		return fmt.Errorf("the Helm content names no reviewed plan digest")
	}
	switch c.Operation {
	case OperationInstall:
		return fmt.Errorf("this platform has no controlled chart source, so it does not install new releases")
	case OperationUpgrade:
		if len(c.Values) == 0 {
			// An upgrade with no values is legal (it may only flip chart
			// metadata), so an empty map is not refused here; the plan digest
			// comparison is what proves the content.
			return nil
		}
	case OperationRollback:
		if c.Revision <= 0 {
			return fmt.Errorf("a rollback content record names no revision to return to")
		}
	}
	return nil
}

// EncodeLandingContent encodes the content a change's trusted record holds.
func EncodeLandingContent(content LandingContent) ([]byte, error) {
	if err := content.Validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(content)
	if err != nil {
		return nil, fmt.Errorf("encoding the Helm landing content: %w", err)
	}
	return encoded, nil
}

// DecodeLandingContent reads and validates one stored content record.
func DecodeLandingContent(raw []byte) (LandingContent, error) {
	var content LandingContent
	if err := json.Unmarshal(raw, &content); err != nil {
		return LandingContent{}, fmt.Errorf("the Helm landing content cannot be read: %w", err)
	}
	if err := content.Validate(); err != nil {
		return LandingContent{}, err
	}
	return content, nil
}

// ContentFingerprint is the digest of the stored bytes, recorded beside them so
// a truncated or replaced record is caught before it is parsed into a plan.
func ContentFingerprint(encoded []byte) string {
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}
