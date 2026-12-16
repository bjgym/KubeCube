/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
