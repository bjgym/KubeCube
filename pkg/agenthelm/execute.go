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
	"fmt"
	"strings"
)

// Execution is one reviewed Helm write and the content it runs.
//
// Target is the revision the write reaches: the rendered upgrade for an
// upgrade, the historical revision for a rollback, and nil for an uninstall.
// Executor is the person the write runs as, so a Runner can build the
// credential that carries their identity rather than the platform's.
type Execution struct {
	Operation Operation
	Binding   ReleaseBinding
	Plan      *Plan
	Target    *Release
	Executor  string
}

// Runner performs the Helm write after the executor has reviewed it. It is an
// interface so the execution gate can be tested without a cluster and so the
// platform can choose the credential the write runs under.
//
// A Runner must not re-decide authorization; that decision is the executor's.
// It must refuse an operation it does not implement rather than silently doing
// a narrower one.
type Runner interface {
	Run(ctx context.Context, exec Execution) error
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, exec Execution) error

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, exec Execution) error {
	if f == nil {
		return fmt.Errorf("no Helm runner was configured")
	}
	return f(ctx, exec)
}

// RefusedError says the execution gate refused to run a Helm write. Findings
// are the same findings a review returned, so a caller can show the reasons
// rather than parse one sentence.
type RefusedError struct {
	Reason   string
	Findings []Finding
}

func (e *RefusedError) Error() string {
	var reasons []string
	for _, finding := range e.Findings {
		if finding.Fatal {
			reasons = append(reasons, finding.Message)
		}
	}
	if e.Reason != "" {
		reasons = append(reasons, e.Reason)
	}
	if len(reasons) == 0 {
		return "the Helm change was refused"
	}
	return "the Helm change was refused: " + strings.Join(reasons, "; ")
}

// Executor is the only place a Helm write may run.
//
// Before calling Runner it reviews the supplied change, then re-reads the
// session, binding, live releases and policy through Recheck and reviews the
// refreshed inputs again. The plan digest must be identical to ApprovedDigest,
// so a release that changed while the change waited for approval, or content
// that differs from what a person approved, is refused rather than executed
// against a plan nobody approved.
type Executor struct {
	// Runner performs the Helm action. A nil Runner refuses.
	Runner Runner

	// Recheck returns the live review inputs immediately before execution. A
	// nil Recheck refuses: a review of inputs that were not refreshed is not a
	// pre-execution review.
	Recheck func(ctx context.Context, input ReviewInput) (ReviewInput, error)

	// ApprovedDigest is the plan digest an accepted change request carries. An
	// empty value refuses: a write with no approved plan has nothing to run
	// that a person reviewed.
	ApprovedDigest string

	// Executor is the person the write runs as. An empty value refuses: the
	// write has to run as somebody whose RBAC the platform checked.
	Executor string

	// SkipApproval disables the change-request approval requirement. It exists
	// only for tests of the live re-check path; production code leaves it
	// false and supplies Approved with the accepted change request.
	SkipApproval bool
}

// Execute reviews and runs one Helm write, or refuses the whole change.
func (e Executor) Execute(ctx context.Context, input ReviewInput) error {
	if !e.SkipApproval && !input.Approved {
		return &RefusedError{Reason: "the Helm change has no accepted change request"}
	}
	if !e.SkipApproval {
		if e.ApprovedDigest == "" {
			return &RefusedError{Reason: "the accepted change request carries no approved plan digest"}
		}
		if e.Executor == "" {
			return &RefusedError{Reason: "the Helm write names no executor"}
		}
	}

	first := ReviewChange(input)
	if !first.Allowed {
		return &RefusedError{Findings: first.Findings}
	}
	if !e.SkipApproval && first.PlanDigest != e.ApprovedDigest {
		return &RefusedError{Reason: "the reviewed plan differs from the plan the change request was approved against"}
	}

	if e.Recheck == nil {
		return &RefusedError{Reason: "the Helm executor has no live re-check"}
	}
	live, err := e.Recheck(ctx, input)
	if err != nil {
		return fmt.Errorf("re-checking the Helm change immediately before execution: %w", err)
	}
	if live.Operation != input.Operation || !live.Binding.Ref().SameRelease(input.Binding.Ref()) {
		return &RefusedError{Reason: "the Helm change or its release binding changed before execution"}
	}
	if input.Session != nil {
		if live.Session == nil || live.Session.UID != input.Session.UID {
			return &RefusedError{Reason: "the session changed before execution"}
		}
	}
	if !e.SkipApproval && !live.Approved {
		return &RefusedError{Reason: "the Helm change is no longer accepted"}
	}
	if input.ApprovalRef != "" && live.ApprovalRef != input.ApprovalRef {
		return &RefusedError{Reason: "the accepted change request changed before execution"}
	}

	second := ReviewChange(live)
	if !second.Allowed {
		return &RefusedError{Findings: second.Findings}
	}
	if second.PlanDigest == "" || second.PlanDigest != first.PlanDigest {
		return &RefusedError{Reason: "the Helm release's reviewed plan changed before execution"}
	}
	if !e.SkipApproval && second.PlanDigest != e.ApprovedDigest {
		return &RefusedError{Reason: "the live plan differs from the plan the change request was approved against"}
	}

	if e.Runner == nil {
		return fmt.Errorf("the Helm executor has no runner")
	}
	if second.Plan == nil {
		return &RefusedError{Reason: "the Helm change has no reviewed plan"}
	}
	return e.Runner.Run(ctx, Execution{
		Operation: input.Operation,
		Binding:   second.Plan.Binding,
		Plan:      second.Plan,
		Target:    live.Target,
		Executor:  e.Executor,
	})
}
