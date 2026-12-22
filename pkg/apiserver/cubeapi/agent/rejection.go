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

package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

// maxRejectionReasonLength is the number of Unicode characters a rejection
// reason may carry.
const maxRejectionReasonLength = 500

// rejectionBody is the optional body a rejection accepts.
type rejectionBody struct {
	Message string `json:"message"`
}

// readRejectionReason reads the optional reason on a rejection.
//
// An absent body is the legacy rejection and carries no reason. Invalid JSON is
// refused, and a present reason is trimmed and limited to
// maxRejectionReasonLength Unicode characters. Nothing here writes the record:
// the caller validates before it starts the status mutation.
func readRejectionReason(c *gin.Context) (string, error) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return "", fmt.Errorf("reading the rejection body: %w", err)
	}
	if len(body) == 0 {
		return "", nil
	}

	var rejection rejectionBody
	if err := json.Unmarshal(body, &rejection); err != nil {
		return "", fmt.Errorf("the rejection body could not be read: %w", err)
	}
	reason := strings.TrimSpace(rejection.Message)
	if count := utf8.RuneCountInString(reason); count > maxRejectionReasonLength {
		return "", fmt.Errorf("the rejection reason is %d characters long, and may carry at most %d",
			count, maxRejectionReasonLength)
	}
	return reason, nil
}

// decisionMessage is the status message a decision writes. A reason is appended
// only when the caller supplied one; an absent reason keeps the legacy shape.
func decisionMessage(verb, user, reason string) string {
	if reason == "" {
		return fmt.Sprintf("%s by %s", verb, user)
	}
	return fmt.Sprintf("%s by %s: %s", verb, user, reason)
}
