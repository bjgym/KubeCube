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
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeClock is the limiter's clock, so a refill test does not have to sleep for
// the rate it is testing.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func limiterWithClock(rps float64, burst int) (*RateLimiter, *fakeClock) {
	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	limiter := NewRateLimiter(rps, burst)
	limiter.now = clock.Now
	return limiter, clock
}

func TestRateLimiterAllowsABurstThenRefuses(t *testing.T) {
	limiter, _ := limiterWithClock(1, 2)

	for i := 0; i < 2; i++ {
		if err := limiter.Allow("sess-1"); err != nil {
			t.Fatalf("call %d = %v, want the burst allowed", i+1, err)
		}
	}

	err := limiter.Allow("sess-1")
	if err == nil {
		t.Fatal("the third call = nil, want a refusal")
	}
	var limited *RateLimitError
	if !errors.As(err, &limited) {
		t.Fatalf("error = %T, want a RateLimitError so the transport answers 429", err)
	}
	if limited.RetryAfterSeconds < 1 {
		t.Errorf("retry after = %d, want at least one second", limited.RetryAfterSeconds)
	}
}

func TestRateLimiterRefillsWithTime(t *testing.T) {
	limiter, clock := limiterWithClock(1, 10)

	for i := 0; i < 10; i++ {
		if err := limiter.Allow("sess-1"); err != nil {
			t.Fatalf("call %d = %v, want the burst allowed", i+1, err)
		}
	}
	if err := limiter.Allow("sess-1"); err == nil {
		t.Fatal("the call after the burst = nil, want a refusal")
	}

	// Five seconds at one per second is five tokens, and no more than the burst.
	clock.Advance(5 * time.Second)
	for i := 0; i < 5; i++ {
		if err := limiter.Allow("sess-1"); err != nil {
			t.Fatalf("refilled call %d = %v, want the refilled tokens allowed", i+1, err)
		}
	}
	if err := limiter.Allow("sess-1"); err == nil {
		t.Fatal("the call after the refill = nil, want a refusal")
	}
}

func TestRateLimiterCapsTheBurst(t *testing.T) {
	limiter, clock := limiterWithClock(10, 2)

	clock.Advance(time.Minute)
	for i := 0; i < 2; i++ {
		if err := limiter.Allow("sess-1"); err != nil {
			t.Fatalf("call %d = %v, want the burst allowed", i+1, err)
		}
	}
	if err := limiter.Allow("sess-1"); err == nil {
		t.Fatal("a long idle period granted more than the burst")
	}
}

func TestRateLimiterTracksSessionsSeparately(t *testing.T) {
	limiter, _ := limiterWithClock(1, 1)

	if err := limiter.Allow("sess-1"); err != nil {
		t.Fatalf("sess-1's first call: %v", err)
	}
	if err := limiter.Allow("sess-1"); err == nil {
		t.Fatal("sess-1's second call = nil, want a refusal")
	}
	if err := limiter.Allow("sess-2"); err != nil {
		t.Fatalf("sess-2's first call = %v, want its own bucket", err)
	}
}

func TestAwaitSlotIsOnePerSession(t *testing.T) {
	limiter := NewRateLimiter(100, 100)

	if err := limiter.AcquireWait("sess-1"); err != nil {
		t.Fatalf("AcquireWait: %v", err)
	}

	err := limiter.AcquireWait("sess-1")
	if err == nil {
		t.Fatal("the second wait = nil, want a refusal")
	}
	var limited *RateLimitError
	if !errors.As(err, &limited) {
		t.Fatalf("error = %T, want a RateLimitError", err)
	}

	// Another session's wait is its own.
	if err := limiter.AcquireWait("sess-2"); err != nil {
		t.Errorf("sess-2's wait = %v, want its own slot", err)
	}

	limiter.ReleaseWait("sess-1")
	if err := limiter.AcquireWait("sess-1"); err != nil {
		t.Errorf("the released slot = %v, want it acquirable again", err)
	}
}

func TestReleaseAwaitWithoutAnAcquireIsHarmless(t *testing.T) {
	limiter := NewRateLimiter(100, 100)

	limiter.ReleaseWait("sess-1")
	if err := limiter.AcquireWait("sess-1"); err != nil {
		t.Errorf("AcquireWait after a stray release: %v", err)
	}
}

func TestNewRateLimiterFromEnv(t *testing.T) {
	t.Setenv("MCP_RATE_LIMIT_RPS", "2.5")
	t.Setenv("MCP_RATE_LIMIT_BURST", "3")

	limiter := NewRateLimiterFromEnv()
	if limiter.rps != 2.5 || limiter.burst != 3 {
		t.Errorf("limiter = %v/%d, want the environment's 2.5/3", limiter.rps, limiter.burst)
	}
}

func TestNewRateLimiterDefaults(t *testing.T) {
	t.Setenv("MCP_RATE_LIMIT_RPS", "")
	t.Setenv("MCP_RATE_LIMIT_BURST", "")

	limiter := NewRateLimiterFromEnv()
	if limiter.rps != 5 || limiter.burst != 10 {
		t.Errorf("limiter = %v/%d, want the 5/10 default", limiter.rps, limiter.burst)
	}

	limiter = NewRateLimiter(-1, 0)
	if limiter.rps != 5 || limiter.burst != 10 {
		t.Errorf("limiter = %v/%d, want the 5/10 default for an invalid configuration", limiter.rps, limiter.burst)
	}
}
