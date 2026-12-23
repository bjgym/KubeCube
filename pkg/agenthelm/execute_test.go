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
	"context"
	"errors"
	"testing"
	"time"
)

func reviewInputForTest(now time.Time) (ReviewInput, *Release, *Release, ReleaseBinding) {
	frontend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"}
	binding := testBinding("frontend", frontend)
	current := testRelease("frontend", "ns-a", 1, frontend)
	target := testRelease("frontend", "ns-a", 2, frontend)
	return ReviewInput{
		Operation: OperationUpgrade,
		Binding:   binding,
		Policy:    Policy{Cluster: "cluster-a", Namespace: "ns-a"},
		Bindings:  []ReleaseBinding{binding},
		Current:   current,
		Target:    target,
		Session:   testSession(now),
		Now:       now,
		Approved:  true,
	}, current, target, binding
}

func TestExecutorRunsOnlyAfterTheLiveRecheck(t *testing.T) {
	now := time.Now()
	input, _, _, _ := reviewInputForTest(now)
	approved := ReviewChange(input).PlanDigest
	ran := 0
	executor := Executor{
		Runner: RunnerFunc(func(context.Context, Execution) error {
			ran++
			return nil
		}),
		Recheck: func(_ context.Context, live ReviewInput) (ReviewInput, error) {
			return live, nil
		},
		ApprovedDigest: approved,
		Executor:       "reviewer-b",
	}
	if err := executor.Execute(context.Background(), input); err != nil {
		t.Fatalf("the reviewed change did not run: %v", err)
	}
	if ran != 1 {
		t.Fatalf("runner calls = %d, want 1", ran)
	}
}

func TestExecutorRefusesAnOutOfScopeChangeWithoutRunning(t *testing.T) {
	now := time.Now()
	input, _, _, _ := reviewInputForTest(now)
	approved := ReviewChange(input).PlanDigest
	other := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-b", Name: "outside"}
	input.Target = testRelease("frontend", "ns-a", 2,
		ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"},
		other,
	)
	ran := 0
	executor := Executor{
		Runner: RunnerFunc(func(context.Context, Execution) error {
			ran++
			return nil
		}),
		Recheck: func(_ context.Context, live ReviewInput) (ReviewInput, error) {
			return live, nil
		},
		ApprovedDigest: approved,
		Executor:       "reviewer-b",
	}
	err := executor.Execute(context.Background(), input)
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("Execute error = %v, want a refusal", err)
	}
	if ran != 0 {
		t.Fatalf("the runner ran %d times for an out-of-scope change", ran)
	}
}

func TestExecutorRefusesWhenTheReleaseChangesBetweenReviewAndRun(t *testing.T) {
	now := time.Now()
	input, current, _, _ := reviewInputForTest(now)
	approved := ReviewChange(input).PlanDigest
	ran := 0
	executor := Executor{
		Runner: RunnerFunc(func(context.Context, Execution) error {
			ran++
			return nil
		}),
		Recheck: func(_ context.Context, live ReviewInput) (ReviewInput, error) {
			// A different live revision produces a different plan digest.
			live.Current = current.DeepCopy()
			live.Current.Version = 3
			return live, nil
		},
		ApprovedDigest: approved,
		Executor:       "reviewer-b",
	}
	err := executor.Execute(context.Background(), input)
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("Execute error = %v, want a refusal", err)
	}
	if ran != 0 {
		t.Fatalf("the runner ran %d times after the plan changed", ran)
	}
}

func TestExecutorRefusesARevokedSessionAtRecheck(t *testing.T) {
	now := time.Now()
	input, _, _, _ := reviewInputForTest(now)
	approved := ReviewChange(input).PlanDigest
	ran := 0
	executor := Executor{
		Runner: RunnerFunc(func(context.Context, Execution) error {
			ran++
			return nil
		}),
		Recheck: func(_ context.Context, live ReviewInput) (ReviewInput, error) {
			live.Session = &SessionState{
				UID:       live.Session.UID,
				Owner:     live.Session.Owner,
				Phase:     "Revoked",
				Revoked:   true,
				ExpiresAt: live.Session.ExpiresAt,
			}
			return live, nil
		},
		ApprovedDigest: approved,
		Executor:       "reviewer-b",
	}
	err := executor.Execute(context.Background(), input)
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("Execute error = %v, want a refusal", err)
	}
	if ran != 0 {
		t.Fatalf("the runner ran for a revoked session")
	}
}

func TestExecutorRefusesWithoutApproval(t *testing.T) {
	now := time.Now()
	input, _, _, _ := reviewInputForTest(now)
	input.Approved = false
	approved := ReviewChange(input).PlanDigest
	ran := 0
	executor := Executor{
		Runner: RunnerFunc(func(context.Context, Execution) error {
			ran++
			return nil
		}),
		Recheck: func(_ context.Context, live ReviewInput) (ReviewInput, error) {
			return live, nil
		},
		ApprovedDigest: approved,
		Executor:       "reviewer-b",
	}
	if err := executor.Execute(context.Background(), input); err == nil {
		t.Fatalf("an unapproved change ran")
	}
	if ran != 0 {
		t.Fatalf("the runner ran for an unapproved change")
	}
}

// A change whose approved digest is not the plan the executor computed never
// runs: approving a plan and executing another is the failure this refuses.
func TestExecutorRefusesWhenTheApprovedDigestIsAnotherPlan(t *testing.T) {
	now := time.Now()
	input, _, _, _ := reviewInputForTest(now)
	approved := "sha256:something-else"
	ran := 0
	executor := Executor{
		Runner: RunnerFunc(func(context.Context, Execution) error {
			ran++
			return nil
		}),
		Recheck: func(_ context.Context, live ReviewInput) (ReviewInput, error) {
			return live, nil
		},
		ApprovedDigest: approved,
		Executor:       "reviewer-b",
	}
	err := executor.Execute(context.Background(), input)
	var refused *RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("Execute error = %v, want a refusal", err)
	}
	if ran != 0 {
		t.Fatalf("the runner ran for a plan nobody approved")
	}
}

// A deployment with no runner refuses rather than recording a landing it did
// not perform.
func TestExecutorRefusesWithoutARunner(t *testing.T) {
	now := time.Now()
	input, _, _, _ := reviewInputForTest(now)
	approval := ReviewChange(input).PlanDigest
	executor := Executor{
		Recheck:        func(_ context.Context, live ReviewInput) (ReviewInput, error) { return live, nil },
		ApprovedDigest: approval,
		Executor:       "reviewer-b",
	}
	if err := executor.Execute(context.Background(), input); err == nil {
		t.Fatal("a deployment with no runner executed the write")
	}
}

// A write with no executor identity never runs: the member cluster has to
// decide it with somebody's RBAC.
func TestExecutorRefusesWithoutAnExecutorIdentity(t *testing.T) {
	now := time.Now()
	input, _, _, _ := reviewInputForTest(now)
	approval := ReviewChange(input).PlanDigest
	ran := 0
	executor := Executor{
		Runner: RunnerFunc(func(context.Context, Execution) error {
			ran++
			return nil
		}),
		Recheck:        func(_ context.Context, live ReviewInput) (ReviewInput, error) { return live, nil },
		ApprovedDigest: approval,
	}
	if err := executor.Execute(context.Background(), input); err == nil {
		t.Fatal("a write with no executor identity ran")
	}
	if ran != 0 {
		t.Fatalf("the runner ran %d times", ran)
	}
}
