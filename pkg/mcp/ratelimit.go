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
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// RateLimitError is one call the limiter refused: the session is going faster
// than it may, or it already has its wait in flight. §4.4 answers it with
// isError code 429 rather than with a transport error.
type RateLimitError struct {
	Reason string

	// RetryAfterSeconds tells the caller when the same call could succeed.
	RetryAfterSeconds int
}

func (e *RateLimitError) Error() string {
	if e.RetryAfterSeconds > 0 {
		return fmt.Sprintf("%s; try again in about %d second(s)", e.Reason, e.RetryAfterSeconds)
	}
	return e.Reason
}

// bucket is one session's token bucket. Tokens are added continuously and
// spent one per call, so a short burst is allowed and a sustained rate above
// the configured one is not. The count is a float: rounding it to whole tokens
// per call would turn 5 rps into either 1 or 5 depending on how the calls line
// up, which is a limit nobody can reason about.
type bucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter bounds how hard one session may drive the platform.
//
// The state is in-process rather than shared, which is why v1 runs a single
// replica: two replicas would each allow the full rate, and a limit that
// silently doubles is worse than no limit because it looks like one.
//
// A bounded wait is not a submission: it spends no token from the bucket, but
// only one may be in flight per session at a time. Waiting is what a caller
// does when it has nothing else to do, and several waits in flight would pin a
// connection each while the client learns nothing new from the extras.
type RateLimiter struct {
	rps   float64
	burst int
	now   func() time.Time

	mu       sync.Mutex
	buckets  map[string]*bucket
	awaiting map[string]int
}

// NewRateLimiter builds a limiter with a per-session rate and burst.
func NewRateLimiter(rps float64, burst int) *RateLimiter {
	if rps <= 0 {
		rps = 5
	}
	if burst < 1 {
		burst = 10
	}
	return &RateLimiter{
		rps:      rps,
		burst:    burst,
		now:      time.Now,
		buckets:  make(map[string]*bucket),
		awaiting: make(map[string]int),
	}
}

// NewRateLimiterFromEnv builds the limiter a deployment configured.
func NewRateLimiterFromEnv() *RateLimiter {
	return NewRateLimiter(env.MCPRateLimit())
}

// staleAfter is how long a session's bucket may sit untouched before it is
// dropped. A revoked session's bucket is worth exactly nothing, and a server
// that kept one per session forever would grow with the sessions it served.
const staleAfter = 10 * time.Minute

// maxTrackedSessions bounds the map before stale entries are pruned, so a busy
// deployment cannot make the limiter itself the memory problem.
const maxTrackedSessions = 1024

// Allow takes one token from a session's bucket, or says how long to wait.
func (l *RateLimiter) Allow(sessionUID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	if len(l.buckets) > maxTrackedSessions {
		l.prune(now)
	}

	b, ok := l.buckets[sessionUID]
	if !ok {
		b = &bucket{tokens: float64(l.burst), last: now}
		l.buckets[sessionUID] = b
	}

	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(float64(l.burst), b.tokens+elapsed*l.rps)
		b.last = now
	}
	if b.tokens < 1 {
		wait := math.Ceil((1 - b.tokens) / l.rps)
		return &RateLimitError{
			Reason:            "this session is calling tools faster than it may",
			RetryAfterSeconds: int(math.Max(1, wait)),
		}
	}

	b.tokens--
	return nil
}

// AcquireWait takes the session's single wait slot.
func (l *RateLimiter) AcquireWait(sessionUID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.awaiting[sessionUID] >= 1 {
		return &RateLimitError{
			Reason:            "this session already has a bounded wait in flight, and one wait at a time is the limit",
			RetryAfterSeconds: 1,
		}
	}
	l.awaiting[sessionUID]++
	return nil
}

// ReleaseWait returns the session's wait slot. It is called on every path,
// including a failed one, or the session could never wait again.
func (l *RateLimiter) ReleaseWait(sessionUID string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.awaiting[sessionUID] <= 1 {
		delete(l.awaiting, sessionUID)
		return
	}
	l.awaiting[sessionUID]--
}

// prune drops buckets nobody has touched recently. It runs under the limiter's
// lock, and only when the map has grown past its bound.
func (l *RateLimiter) prune(now time.Time) {
	for sessionUID, b := range l.buckets {
		if now.Sub(b.last) > staleAfter {
			delete(l.buckets, sessionUID)
		}
	}
}
