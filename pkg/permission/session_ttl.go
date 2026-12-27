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

package permission

import (
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// MaxSessionTTL bounds finite sessions and all sandbox lifetimes.
	MaxSessionTTL = 24 * time.Hour
	// PermanentSessionTTL gives permanent sessions and their signed tokens a
	// concrete expiry, as required by the MCP verifier and the AI access API.
	PermanentSessionTTL = 100 * 365 * 24 * time.Hour
)

// AllowsPermanentSession respects an administrator's explicit lifetime limit.
func AllowsPermanentSession(groupMax *metav1.Duration) bool {
	return groupMax == nil || groupMax.Duration <= 0
}

// ValidateSessionTTL distinguishes an omitted TTL (platform default) from an
// explicit zero (permanent). Only the session itself supports this choice.
func ValidateSessionTTL(ttl, groupMax *metav1.Duration) error {
	if ttl != nil && ttl.Duration == 0 {
		if !AllowsPermanentSession(groupMax) {
			return fmt.Errorf("the group limits sessions to %s and does not allow permanent sessions", groupMax.Duration)
		}
		return nil
	}
	return validateFiniteTTL("session", ttl, groupMax)
}

// ValidateSandboxTTL checks the sandbox's independent, finite lifetime.
func ValidateSandboxTTL(ttl, groupMax *metav1.Duration) error {
	return validateFiniteTTL("sandbox", ttl, groupMax)
}

func validateFiniteTTL(kind string, ttl, groupMax *metav1.Duration) error {
	if ttl == nil {
		return nil
	}
	if ttl.Duration <= 0 {
		return fmt.Errorf("the %s TTL must be positive", kind)
	}
	if groupMax != nil && groupMax.Duration > 0 && ttl.Duration > groupMax.Duration {
		return fmt.Errorf("the %s TTL %s is longer than the group allows (%s)", kind, ttl.Duration, groupMax.Duration)
	}
	if ttl.Duration > MaxSessionTTL {
		return fmt.Errorf("the %s TTL %s is longer than the platform allows (%s)", kind, ttl.Duration, MaxSessionTTL)
	}
	return nil
}
