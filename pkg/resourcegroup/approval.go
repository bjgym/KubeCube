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

package resourcegroup

import (
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// Result is the outcome of one check the platform ran while a change was being
// prepared. It is the API's own type rather than a copy of its values: the
// platform records these on the ChangeRequest and these rules read them back,
// and two spellings of the same three values would eventually disagree about
// whether a check nobody ran counts as a pass.
type Result = appv1.EvidenceResult

const (
	// ResultPassed is a check that ran and passed.
	ResultPassed = appv1.EvidencePassed

	// ResultFailed is a check that ran and failed.
	ResultFailed = appv1.EvidenceFailed

	// ResultNotRun is a check that was never run.
	ResultNotRun = appv1.EvidenceNotRun
)

// Evidence is what the platform observed while a change was being prepared.
//
// It is not decoration. A change request without it asks a person to approve
// something nobody checked, and the reviewer's whole job is to approve what was
// validated rather than what was described.
type Evidence struct {
	// Source is where the evidence was gathered. Empty means the legacy sandbox
	// evidence.
	Source appv1.ChangeSource

	// DryRun is the server's answer to applying the change.
	DryRun Result

	// Policy is the sandbox policy check.
	Policy Result

	// SmokeTest is the job that ran inside the sandbox.
	SmokeTest Result

	// QuotaEstimated records that the change's quota delta and the room left in
	// the group were worked out. A change that would exhaust a quota is one a
	// reviewer has to see before landing it, not after.
	//
	// It is the one field that does not mirror appv1.Evidence: that type records
	// the numbers themselves, and this is the question a reviewer's rule asks of
	// them, which is whether they were worked out at all.
	QuotaEstimated bool

	// Checks are the named validation checks a non-sandbox source recorded.
	Checks []appv1.EvidenceCheck

	// Helm is the rendered revision evidence for a Helm change.
	Helm *appv1.HelmEvidence

	// ChangeRef names the trusted content for a session or manual change.
	ChangeRef *appv1.ObjectRef

	// Targets are the complete object set the change touches.
	Targets []appv1.ChangeTarget

	// Digest binds the evidence to the content it was taken against.
	Digest string
}

// Approval is what a change needs before a person may land it.
type Approval struct {
	// Approvers is how many distinct people must approve it.
	Approvers int

	// Separated says the requester's own approval does not count.
	Separated bool
}

// ApprovalFor is the environment fallback for formal change requests.
func ApprovalFor(environment appv1.Environment) Approval {
	switch environment {
	case appv1.EnvironmentDev:
		return Approval{Approvers: 0, Separated: false}
	case appv1.EnvironmentStaging:
		return Approval{Approvers: 1, Separated: true}
	default:
		return Approval{Approvers: 2, Separated: true}
	}
}

// PermissionApprovalFor requires one explicit read decision, by the owner
// or by an authorized reviewer after the owner asks for help.
func PermissionApprovalFor(_ appv1.Environment) Approval {
	return Approval{Approvers: 1}
}

// ModificationApprovalFor applies to a single bounded operation. Formal
// changes continue to use ChangeApprovalFor and their own frozen quorum.
func ModificationApprovalFor(_ appv1.Environment) Approval {
	return Approval{Approvers: 1}
}

// ValidateChangeApprovalPolicy refuses a platform policy outside the documented
// range or naming an environment the platform does not know. The policy type
// itself is appv1.ChangeApprovalPolicy; this check is the rule the API and
// admission share.
func ValidateChangeApprovalPolicy(policy *appv1.ChangeApprovalPolicy) error {
	if policy == nil {
		return fmt.Errorf("a change approval policy is required")
	}
	if policy.Name != appv1.ChangeApprovalPolicyName {
		return fmt.Errorf("the change approval policy is a singleton named %q", appv1.ChangeApprovalPolicyName)
	}
	for env, users := range policy.Spec.FinalApprovers {
		if env != appv1.EnvironmentDev && env != appv1.EnvironmentStaging && env != appv1.EnvironmentProd {
			return fmt.Errorf("unknown environment %s", env)
		}
		seen := map[string]bool{}
		for _, u := range users {
			if u == "" || seen[u] {
				return fmt.Errorf("invalid or duplicate approver in %s", env)
			}
			seen[u] = true
		}
	}
	for environment, count := range policy.Spec.RequiredApprovers {
		switch environment {
		case appv1.EnvironmentDev, appv1.EnvironmentStaging, appv1.EnvironmentProd:
		default:
			return fmt.Errorf("the change approval policy names the unknown environment %q", environment)
		}
		if count < 0 || count > appv1.MaxChangeApprovers {
			return fmt.Errorf("the %s change approver count must be between 0 and %d", environment, appv1.MaxChangeApprovers)
		}
	}
	return nil
}

// ChangeApprovalFor resolves one change request against the platform policy
// snapshot. The requester is always excluded from the count, including
// environments where the threshold is zero.
func ChangeApprovalFor(environment appv1.Environment, policy *appv1.ChangeApprovalPolicy) Approval {
	count := appv1.DefaultChangeApprovers(environment)
	if policy != nil {
		count = policy.Spec.ApproversFor(environment)
	}
	return Approval{Approvers: count, Separated: true}
}

// ChangeApprovalSnapshot freezes the policy identity, generation and resolved
// count onto one change request. Editing the singleton later changes only
// future requests.
func ChangeApprovalSnapshot(policy *appv1.ChangeApprovalPolicy, environment appv1.Environment, digest string, capturedAt time.Time) *appv1.ApprovalSnapshot {
	snapshot := &appv1.ApprovalSnapshot{
		Kind:              appv1.ApprovalSnapshotKindChangeRequest,
		Environment:       environment,
		RequiredApprovers: appv1.DefaultChangeApprovers(environment),
		DefaultAction:     appv1.ApprovalActionManual,
		CapturedAt:        metav1.NewTime(capturedAt),
		Digest:            digest,
	}
	if policy != nil {
		snapshot.RequiredApprovers = policy.Spec.ApproversFor(environment)
		snapshot.PolicyRef = &appv1.ObjectRef{Namespace: policy.Namespace, Name: policy.Name, UID: string(policy.UID)}
		snapshot.PolicyGeneration = policy.Generation
	}
	return snapshot
}

// Change is what a reviewer needs to know about one change request.
type Change struct {
	// Requester is who proposed it.
	Requester string

	// Environment is where the group sits.
	Environment appv1.Environment

	// Approvers are the people who have approved it so far.
	Approvers []string

	// Evidence is what was validated before it was proposed.
	Evidence Evidence

	// RequiredApprovers is the count fixed on the request when it was filed.
	// Nil means the caller is asking the environment default. A non-nil value
	// is a snapshot and must win over later platform policy changes.
	RequiredApprovers *int
}

// Verdict is whether a change may be landed, and why not when it may not.
type Verdict struct {
	MayLand bool
	Reason  string
}

// Review answers whether one change may be landed.
//
// The evidence is read first: a change nobody validated is not made acceptable
// by enough approvals, and saying so in that order keeps the reason a reviewer
// reads the one that matters.
func Review(change Change) Verdict {
	if verdict := reviewEvidence(change.Evidence); !verdict.MayLand {
		return verdict
	}

	approval := ApprovalFor(change.Environment)
	if change.RequiredApprovers != nil {
		// A change request's bar is fixed when it is filed. A later platform
		// policy change applies to new requests only.
		approval = Approval{Approvers: *change.RequiredApprovers, Separated: true}
	}
	approvers := distinctApprovers(change.Approvers, change.Requester, approval.Separated)

	if len(approvers) < approval.Approvers {
		return Verdict{Reason: shortOfApprovals(change, approval, len(approvers))}
	}

	if approval.Approvers == 0 {
		return Verdict{MayLand: true, Reason: "this environment needs no approval, and the change was validated"}
	}
	return Verdict{MayLand: true, Reason: fmt.Sprintf("%d approvals are recorded", len(approvers))}
}

func reviewEvidence(evidence Evidence) Verdict {
	source := evidence.Source
	if source == "" {
		source = appv1.ChangeSourceSandbox
	}
	switch source {
	case appv1.ChangeSourceSandbox:
		return reviewSandboxEvidence(evidence)
	case appv1.ChangeSourceHelm:
		return reviewHelmEvidence(evidence)
	case appv1.ChangeSourceSession, appv1.ChangeSourceManual:
		return reviewDeclaredEvidence(evidence)
	default:
		return Verdict{Reason: fmt.Sprintf("the change source %q is not one the platform knows", source)}
	}
}

func reviewSandboxEvidence(evidence Evidence) Verdict {
	checks := []struct {
		name   string
		result Result
	}{
		{"the server-side dry run", evidence.DryRun},
		{"the policy check", evidence.Policy},
		{"the smoke test", evidence.SmokeTest},
	}

	for _, check := range checks {
		switch check.result {
		case ResultPassed:
			continue
		case ResultFailed:
			return Verdict{Reason: fmt.Sprintf("%s failed, so what a reviewer would approve is not what was tested", check.name)}
		default:
			return Verdict{Reason: fmt.Sprintf("%s was never run, so nothing supports this change", check.name)}
		}
	}

	if !evidence.QuotaEstimated {
		return Verdict{Reason: "the change's quota effect was never worked out, so a reviewer cannot see what it costs"}
	}

	return Verdict{MayLand: true}
}

func reviewHelmEvidence(evidence Evidence) Verdict {
	if evidence.Helm == nil {
		return Verdict{Reason: "a Helm change carries no rendered revision evidence"}
	}
	if evidence.Helm.Digest == "" {
		return Verdict{Reason: "the Helm evidence names no rendered revision digest"}
	}
	if evidence.Digest != "" && evidence.Digest != evidence.Helm.Digest {
		return Verdict{Reason: "the Helm evidence digest does not match the rendered revision it names"}
	}
	if len(evidence.Targets) == 0 && len(evidence.Helm.Desired) == 0 && len(evidence.Helm.Current) == 0 {
		return Verdict{Reason: "the Helm change names no objects it would touch"}
	}
	return reviewNonSandboxChecks("Helm", evidence)
}

func reviewDeclaredEvidence(evidence Evidence) Verdict {
	if len(evidence.Targets) == 0 {
		return Verdict{Reason: "the change names no complete target set"}
	}
	if evidence.Digest == "" {
		return Verdict{Reason: "the change evidence carries no content digest"}
	}
	if evidence.Source == appv1.ChangeSourceSession && evidence.ChangeRef == nil {
		return Verdict{Reason: "a session change names no trusted content reference"}
	}
	return reviewNonSandboxChecks(string(evidence.Source), evidence)
}

func reviewNonSandboxChecks(source string, evidence Evidence) Verdict {
	if len(evidence.Checks) == 0 {
		return Verdict{Reason: fmt.Sprintf("the %s change recorded no validation check", source)}
	}
	for _, check := range evidence.Checks {
		switch check.Result {
		case ResultPassed:
			continue
		case ResultFailed:
			return Verdict{Reason: fmt.Sprintf("the %s check %q failed, so what a reviewer would approve is not what was tested", source, check.Name)}
		default:
			return Verdict{Reason: fmt.Sprintf("the %s check %q was never run, so nothing supports this change", source, check.Name)}
		}
	}
	if evidence.DryRun != "" && evidence.DryRun != ResultPassed {
		return Verdict{Reason: fmt.Sprintf("the %s dry run did not pass", source)}
	}
	if evidence.Policy != "" && evidence.Policy != ResultPassed {
		return Verdict{Reason: fmt.Sprintf("the %s policy check did not pass", source)}
	}
	if evidence.SmokeTest != "" && evidence.SmokeTest != ResultPassed {
		return Verdict{Reason: fmt.Sprintf("the %s smoke test did not pass", source)}
	}
	return Verdict{MayLand: true}
}

// distinctApprovers counts the people whose approval counts, which is not the
// same as counting approvals: one person approving twice is one approval, and
// in an environment that separates duties the requester is not an approver at
// all.
func distinctApprovers(approvers []string, requester string, separated bool) []string {
	seen := make(map[string]bool, len(approvers))
	out := make([]string, 0, len(approvers))

	for _, approver := range approvers {
		if approver == "" || seen[approver] {
			continue
		}
		if separated && approver == requester {
			continue
		}
		seen[approver] = true
		out = append(out, approver)
	}

	return out
}

// CountApprovals answers how many distinct people count. It is exported so the
// API, controllers and tests all use the same separation-of-duties rule rather
// than each reading the ledger themselves.
func CountApprovals(approvers []string, requester string, separated bool) int {
	return len(distinctApprovers(approvers, requester, separated))
}

func shortOfApprovals(change Change, approval Approval, have int) string {
	missing := approval.Approvers - have

	who := ""
	if approval.Separated {
		who = " from people other than the requester"
	}

	return fmt.Sprintf("%d more approval(s) needed%s: this environment asks for %d, and %d count",
		missing, who, approval.Approvers, have)
}

// EvidenceOfChange is the conversion the controller and the API share. It maps
// the API's evidence, including the non-sandbox checks and Helm revision
// evidence, into the shape the review rules read. Keeping one conversion means
// the quota question and the checks cannot be read two different ways.
func EvidenceOfChange(evidence appv1.Evidence, targets []appv1.ChangeTarget) Evidence {
	return Evidence{
		Source:         evidence.Source,
		DryRun:         evidence.DryRun,
		Policy:         evidence.Policy,
		SmokeTest:      evidence.SmokeTest,
		QuotaEstimated: len(evidence.Quota.Delta) > 0 || len(evidence.Quota.Remaining) > 0,
		Checks:         evidence.Checks,
		Helm:           evidence.Helm,
		ChangeRef:      evidence.ChangeRef,
		Targets:        targets,
		Digest:         evidence.Digest,
	}
}

// SandboxReviewer uses the immutable decision snapshot, not today's policy.
func SandboxReviewer(c *appv1.ChangeRequest, user string) bool {
	if user == "" || c.Status.Requester == "" || c.Status.ApprovalSnapshot == nil {
		return false
	}
	users := c.Status.ApprovalSnapshot.FinalApprovers
	if len(users) == 0 {
		return user == c.Status.Requester
	}
	for _, u := range users {
		if user == u {
			return true
		}
	}
	return false
}

// ReviewChangeRequest answers whether one ChangeRequest may be accepted. It
// uses the immutable snapshot when the request carries one, so editing the
// platform change policy after submission cannot move the bar for a request
// already under review.
func ReviewChangeRequest(change *appv1.ChangeRequest) Verdict {
	if change == nil {
		return Verdict{Reason: "no change request was given"}
	}
	if change.Spec.Source == appv1.ChangeSourceSandbox {
		if len(change.Status.Approvals) != 1 || !SandboxReviewer(change, change.Status.Approvals[0].User) {
			return Verdict{Reason: "waiting for the designated reviewer"}
		}
		return ValidateEvidence(EvidenceOfChange(change.Spec.Evidence, change.Spec.Targets))
	}
	environment := change.Spec.Environment
	if change.Status.ApprovalSnapshot != nil && change.Status.ApprovalSnapshot.Environment != "" {
		environment = change.Status.ApprovalSnapshot.Environment
	}
	approvers := make([]string, 0, len(change.Status.Approvals))
	for i := range change.Status.Approvals {
		approvers = append(approvers, change.Status.Approvals[i].User)
	}
	review := Change{
		Requester:   change.Status.Requester,
		Environment: environment,
		Approvers:   approvers,
		Evidence:    EvidenceOfChange(change.Spec.Evidence, change.Spec.Targets),
	}
	if change.Status.ApprovalSnapshot != nil {
		required := change.Status.ApprovalSnapshot.RequiredApprovers
		review.RequiredApprovers = &required
	}
	return Review(review)
}

// ValidateEvidence answers whether the evidence a non-sandbox or sandbox
// proposal carries is complete enough for a reviewer to approve. It is the
// same predicate Review uses, exposed so the proposal API can refuse an
// incomplete change before a record is written.
func ValidateEvidence(evidence Evidence) Verdict {
	return reviewEvidence(evidence)
}
