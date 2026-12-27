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

package agentsession

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// A readonly session's lifetime comes from its own TTL, bounded by the group's
// maximum; the sandbox TTL is a different field and does not shorten it.
func TestSessionTTLUsesSpecAndIgnoresSandboxTTL(t *testing.T) {
	group := newGroup()
	group.Spec.Agent.MaxSessionTTL = &metav1.Duration{Duration: 4 * time.Hour}
	session := newSession(appv1.SessionModeReadOnly)
	session.Spec.TTL = &metav1.Duration{Duration: 3 * time.Hour}
	session.Spec.Sandbox.TTL = &metav1.Duration{Duration: time.Hour}

	if got := sessionTTL(session, group); got != 3*time.Hour {
		t.Fatalf("sessionTTL = %s, want the session's 3h, not the platform default or the sandbox's 1h", got)
	}
	group.Spec.Agent.MaxSessionTTL = &metav1.Duration{Duration: 150 * time.Minute}
	if got := sessionTTL(session, group); got != 150*time.Minute {
		t.Fatalf("sessionTTL = %s, want the group's 150m cap", got)
	}
	if got := sessionTTL(session, nil); got != 3*time.Hour {
		t.Fatalf("sessionTTL without a group = %s, want the session's 3h", got)
	}
}

func TestPermanentSessionLifetimeTransitions(t *testing.T) {
	session := newSession(appv1.SessionModeReadOnly)
	session.Spec.TTL = &metav1.Duration{}
	r, cli := newReconciler(t, newGroup(), session)
	mustReconcile(t, r, testSessionName)
	got := readSession(t, cli)
	if got.Status.Phase != appv1.SessionPhaseReady || got.Status.ExpiresAt == nil || time.Until(got.Status.ExpiresAt.Time) < 99*365*24*time.Hour {
		t.Fatalf("the permanent session needs a far-future signing deadline: %+v", got.Status)
	}
	deadline := got.Status.ExpiresAt
	mustReconcile(t, r, testSessionName)
	got = readSession(t, cli)
	if !deadline.Equal(got.Status.ExpiresAt) {
		t.Fatal("reconciliation moved the permanent deadline")
	}
	got.Spec.TTL = &metav1.Duration{Duration: time.Hour}
	if err := cli.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	mustReconcile(t, r, testSessionName)
	got = readSession(t, cli)
	if remaining := time.Until(got.Status.ExpiresAt.Time); remaining > time.Hour || remaining < 59*time.Minute {
		t.Fatalf("switching back to 1h left %s", remaining)
	}
	got.Spec.TTL = &metav1.Duration{}
	if err := cli.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	mustReconcile(t, r, testSessionName)
	got = readSession(t, cli)
	if time.Until(got.Status.ExpiresAt.Time) < 99*365*24*time.Hour {
		t.Fatalf("editing a finite session to permanent left the old deadline %v", got.Status.ExpiresAt)
	}
}

func TestPermanentSessionRechecksGroupCap(t *testing.T) {
	ctx := context.Background()
	group := newGroup()
	session := newSession(appv1.SessionModeReadOnly)
	session.Spec.TTL = &metav1.Duration{}
	r, cli := newReconciler(t, group, session)
	mustReconcile(t, r, testSessionName)
	group.Spec.Agent.MaxSessionTTL = &metav1.Duration{Duration: time.Hour}
	if err := cli.Update(ctx, group); err != nil {
		t.Fatal(err)
	}
	requests := r.permanentSessionsForGroup(ctx, group)
	if len(requests) != 1 || requests[0].Name != testSessionName {
		t.Fatalf("group update enqueued %v", requests)
	}
	if _, err := r.Reconcile(ctx, requests[0]); err != nil {
		t.Fatal(err)
	}
	got := readSession(t, cli)
	applied := conditionOf(got, PermanentCondition)
	if time.Until(got.Status.ExpiresAt.Time) > time.Hour || applied == nil || applied.Status != metav1.ConditionFalse {
		t.Fatalf("new group limit did not bound the session: %+v", got.Status)
	}
}

func TestPermanentSessionKeepsGroupAndSandboxBounds(t *testing.T) {
	session := newSession(appv1.SessionModeSandbox)
	session.Spec.TTL = &metav1.Duration{}
	group := newGroup()
	group.Spec.Agent.MaxSessionTTL = &metav1.Duration{Duration: time.Hour}
	if ttl := sessionTTL(session, group); ttl > time.Hour || ttl <= 0 {
		t.Fatalf("directly stored session escaped the group cap: %s", ttl)
	}
	now := time.Now()
	expires := now.Add(100 * 365 * 24 * time.Hour)
	if got := sandboxExpiresAtOf(session, expires, now); got == nil || !got.After(now) || got.After(now.Add(24*time.Hour)) {
		t.Fatalf("the sandbox inherited a permanent session's deadline: %v", got)
	}
	session.Spec.Sandbox.TTL = &metav1.Duration{Duration: 3 * time.Hour}
	if got := sandboxExpiresAtOf(session, expires, now); got == nil || got.Time.Sub(now) != 3*time.Hour {
		t.Fatalf("explicit sandbox TTL ignored: %v", got)
	}
	session.Spec.Sandbox.TTL = &metav1.Duration{Duration: 48 * time.Hour}
	if got := sandboxExpiresAtOf(session, expires, now); got == nil || got.Time.Sub(now) != 24*time.Hour {
		t.Fatalf("directly stored sandbox escaped its platform limit: %v", got)
	}
}

func TestSandboxExpiryIsIndependentOfSessionExpiry(t *testing.T) {
	now := time.Now()
	session := newSession(appv1.SessionModeSandbox)
	session.Spec.Sandbox.TTL = &metav1.Duration{Duration: time.Hour}
	sessionExpiry := now.Add(2 * time.Hour)

	got := sandboxExpiresAtOf(session, sessionExpiry, now)
	if got == nil || got.Time.Sub(now) != time.Hour {
		t.Fatalf("sandbox expiry = %v, want one hour from now beside a two-hour session", got)
	}

	session.Spec.Sandbox.TTL = nil
	got = sandboxExpiresAtOf(session, sessionExpiry, now)
	if got == nil || !got.Time.Equal(sessionExpiry) {
		t.Fatalf("sandbox expiry without a sandbox TTL = %v, want the session expiry %v", got, sessionExpiry)
	}
}

func TestTenantReadonlySessionBecomesReadyWithoutAGroup(t *testing.T) {
	session := newSession(appv1.SessionModeReadOnly)
	session.Spec.GroupRef = appv1.GroupRef{}
	session.Spec.Scope = &appv1.SessionScope{
		Kind: appv1.SessionScopeKindTenant,
		Ref:  appv1.ScopeRef{Name: "tenant-a", UID: "tenant-uid"},
	}
	session.Spec.TTL = &metav1.Duration{Duration: time.Hour}

	r, fakeClient := newReconciler(t, session)
	before := time.Now()
	mustReconcile(t, r, testSessionName)
	after := time.Now()

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseReady {
		t.Fatalf("phase = %q, want Ready: %v", got.Status.Phase, got.Status.Conditions)
	}
	if condition := conditionOf(got, GroupUnavailableCondition); condition != nil && condition.Status == metav1.ConditionTrue {
		t.Errorf("a tenant session reports its group unavailable: %+v", condition)
	}
	if got.Status.ExpiresAt == nil {
		t.Fatal("a Ready tenant session has no expiry")
	}
	// metav1.Time is stored and returned at whole-second precision, so the
	// value can be up to one second earlier than the instant computed from a
	// monotonic clock. Allow exactly that truncation and keep the semantic
	// assertion: the session gets its requested one-hour lifetime, not the
	// platform default.
	expires := got.Status.ExpiresAt.Time
	if expires.Before(before.Add(time.Hour-time.Second)) || expires.After(after.Add(time.Hour)) {
		t.Errorf("expiresAt = %v, want the requested one-hour lifetime (within metav1.Time second truncation)", expires)
	}
	if expires.Sub(before) >= 2*time.Hour {
		t.Errorf("expiresAt = %v, want the session's TTL rather than the platform default", expires)
	}
}

func TestTenantSessionCannotAskForASandbox(t *testing.T) {
	session := newSession(appv1.SessionModeReadOnly)
	session.Spec.GroupRef = appv1.GroupRef{}
	session.Spec.Scope = &appv1.SessionScope{
		Kind: appv1.SessionScopeKindProject,
		Ref:  appv1.ScopeRef{Name: "project-a", UID: "project-uid"},
	}
	enabled := true
	session.Spec.Sandbox.Enabled = &enabled

	r, fakeClient := newReconciler(t, session)
	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Fatalf("phase = %q, want Pending for a sandbox outside a resource group", got.Status.Phase)
	}
	if condition := conditionOf(got, ScopeUnsupportedCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the scope condition = %+v, want ScopeUnsupported true", condition)
	}
}
