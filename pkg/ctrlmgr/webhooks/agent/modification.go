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
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

const maxModificationReasonCharacters = 500

// ValidateModificationRequest checks a freshly recorded request. The request
// is the decision basis itself, so the webhook re-binds every immutable input:
// the target and operation are typed, the digest matches what is stored, and
// the preview is the server-generated shape for that exact operation.
func ValidateModificationRequest(request *appv1.ModificationRequest) error {
	if request == nil {
		return fmt.Errorf("a modification request is required")
	}
	if err := validateModificationSpec(request); err != nil {
		return err
	}
	// A CRD with a status subresource drops status on create, so the API writes
	// the initial status in the next request. The empty state is the only
	// non-final state a freshly created object may be in; everything else is
	// the same validated initial state a direct create would carry.
	if request.Status.Phase == "" {
		if !reflect.DeepEqual(request.Status, appv1.ModificationRequestStatus{}) {
			return fmt.Errorf("a modification request has no status fields before its initial status is written")
		}
		return nil
	}
	return validateInitialModificationStatus(request)
}

func validateInitialModificationStatus(request *appv1.ModificationRequest) error {
	status := &request.Status
	// A session's embedded policy standing approval is decided at creation: the record
	// starts with the single execution claim already owned by the session
	// owner. Every other request starts PendingUser (or Rejected by a policy).
	if status.Phase == appv1.ModificationRequestPhaseExecuting && status.DefaultApproval != nil {
		if err := validateModificationFixedStatus(status, true); err != nil {
			return err
		}
		approval := status.DefaultApproval
		if approval.Digest != request.Spec.RequestDigest {
			return fmt.Errorf("the default approval records the request digest it applied to")
		}
		if approval.Tool != request.Spec.Operation.Tool {
			return fmt.Errorf("the default approval tool %q does not match the request tool %q", approval.Tool, request.Spec.Operation.Tool)
		}
		if approval.Policy.Namespace != request.Spec.SessionRef.Namespace ||
			approval.Policy.Name != request.Spec.SessionRef.Name ||
			approval.Policy.UID != request.Spec.SessionRef.UID {
			return fmt.Errorf("a default approval names the requesting session, whose embedded policy supplied it")
		}
		if status.Consent != nil || len(status.Approvals) != 0 || status.Escalation != nil || status.RejectedByPolicy != nil {
			return fmt.Errorf("a default-approved request has no consent, authority ledger, escalation or policy rejection")
		}
		if status.Message == "" {
			return fmt.Errorf("a default-approved request records a message explaining the automatic approval")
		}
		found := false
		for i := range status.Policies {
			if status.Policies[i].Namespace == approval.Policy.Namespace && status.Policies[i].Name == approval.Policy.Name &&
				status.Policies[i].UID == approval.Policy.UID {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("a default approval names the session carrying the policy, by reference UID, among the recorded policies")
		}
		if err := checkExecutingClaim(status); err != nil {
			return err
		}
		if status.Execution.Executor != approval.Owner {
			return fmt.Errorf("a default approval is executed by the session owner who granted it")
		}
		return nil
	}
	if phase := status.Phase; phase != appv1.ModificationRequestPhasePendingUser && phase != appv1.ModificationRequestPhaseRejected {
		return fmt.Errorf("a modification request starts PendingUser (or Rejected by a policy), not %q", phase)
	}
	if err := validateModificationFixedStatus(status, true); err != nil {
		return err
	}
	if status.Phase == appv1.ModificationRequestPhasePendingUser {
		if status.RejectedByPolicy != nil {
			return fmt.Errorf("a pending modification request has no rejecting policy")
		}
		if status.Message != "" {
			return fmt.Errorf("a fresh pending modification request carries no refusal message")
		}
	} else {
		if status.RejectedByPolicy == nil || status.RejectedByPolicy.Name == "" {
			return fmt.Errorf("a policy rejection records the policy that refused it")
		}
		if status.Message == "" {
			return fmt.Errorf("a policy rejection records a message explaining the refusal")
		}
	}
	if status.Consent != nil || len(status.Approvals) != 0 || status.Escalation != nil || status.Execution != nil || status.DefaultApproval != nil {
		return fmt.Errorf("a fresh modification request has no consent, approval, escalation or execution")
	}
	return nil
}

// checkExecutingClaim validates the immutable execution claim on an Executing
// request, whether the claim came from a human final approval or a session
// policy's default approval.
func checkExecutingClaim(status *appv1.ModificationRequestStatus) error {
	if status.Execution == nil || status.Execution.AttemptUID == "" || status.Execution.Executor == "" || status.Execution.StartedAt == nil {
		return fmt.Errorf("the execution claim records its attempt UID, executor and start time")
	}
	if status.Execution.FinishedAt != nil || status.Execution.Outcome != "" {
		return fmt.Errorf("a fresh execution claim has no outcome or finish time")
	}
	return nil
}

func validateModificationSpec(request *appv1.ModificationRequest) error {
	spec := &request.Spec
	if spec.SessionRef.Namespace == "" || spec.SessionRef.Name == "" || spec.SessionRef.UID == "" {
		return fmt.Errorf("a modification request names its session by namespace, name and UID")
	}
	if ref := spec.GroupRef; ref != (appv1.GroupRef{}) && (ref.Namespace == "" || ref.Name == "" || ref.Cluster == "" || ref.UID == "") {
		return fmt.Errorf("a modification request names its group by namespace, name, cluster and UID")
	}
	if err := modification.ValidateStored(spec.Target, spec.Operation, request.Name); err != nil {
		return err
	}
	if spec.Target.Namespace == "" || spec.Target.Name == "" {
		return fmt.Errorf("the target must name a namespace and an object")
	}
	if spec.Preview.Summary == "" {
		return fmt.Errorf("a modification request needs a server-generated summary")
	}
	if err := validateModificationPreview(request); err != nil {
		return err
	}
	if spec.Preview.SnapshotRef != nil && (spec.Preview.SnapshotRef.Namespace == "" || spec.Preview.SnapshotRef.Name == "") {
		return fmt.Errorf("a snapshot reference must name its namespace and object")
	}
	if utf8.RuneCountInString(spec.Reason) > maxModificationReasonCharacters {
		return fmt.Errorf("the reason is limited to %d characters", maxModificationReasonCharacters)
	}
	if spec.RequestedTimeout != nil {
		if spec.RequestedTimeout.Duration <= 0 {
			return fmt.Errorf("the requested timeout must be positive")
		}
		if spec.RequestedTimeout.Duration > modification.MaxDecisionTimeout {
			return fmt.Errorf("the requested timeout must not exceed %s", modification.MaxDecisionTimeout)
		}
	}
	if spec.RequestDigest == "" || spec.ArgsDigest == "" || spec.IdempotencyKey == "" {
		return fmt.Errorf("a modification request records its request digest, arguments digest and idempotency key")
	}
	digest, err := modification.RequestDigest(request.Name, spec.Target, spec.Operation, spec.Preview, spec.RequestedTimeout)
	if err != nil {
		return fmt.Errorf("recomputing the request digest: %w", err)
	}
	if digest != spec.RequestDigest {
		return fmt.Errorf("the request digest does not bind the stored target, operation and preview")
	}
	return nil
}

// validateModificationPreview checks the preview is the deterministic shape for
// the typed operation, not arbitrary model-authored prose. The human text is
// rejected if the field change disagrees with what the executor will do.
func validateModificationPreview(request *appv1.ModificationRequest) error {
	preview := request.Spec.Preview
	changes := preview.Changes
	op := request.Spec.Operation
	if modification.IsHelmWrite(op.Tool) {
		t := request.Spec.Target
		if request.Status.DefaultApproval != nil || len(changes) == 0 || preview.SnapshotRef != nil || preview.Impact != request.Spec.ArgsDigest || preview.Summary != fmt.Sprintf("%s %s %s/%s", op.Tool, t.Kind, t.Namespace, t.Name) {
			return fmt.Errorf("invalid Helm review")
		}
		for _, entry := range changes {
			if _, err := modification.HelmImpactTarget(t, entry); err != nil {
				return err
			}
		}
		return nil
	}
	if modification.IsDirectTool(op.Tool) {
		t := request.Spec.Target
		if request.Status.DefaultApproval != nil || len(changes) != 0 || preview.SnapshotRef != nil || preview.Impact != request.Spec.ArgsDigest || preview.Summary != fmt.Sprintf("%s %s %s/%s", op.Tool, t.Kind, t.Namespace, t.Name) {
			return fmt.Errorf("a direct call must bind the reviewed operation, target and arguments")
		}
		return nil
	}
	switch op.Tool {
	case appv1.ToolRequestCreateDeployment:
		if request.Status.DefaultApproval != nil {
			return fmt.Errorf("creating a Deployment requires human approval")
		}
		target := request.Spec.Target
		object, err := modification.DeploymentForCreate(op, target)
		if err != nil {
			return err
		}
		expected, err := modification.BuildPreview(op.Tool, op, target, object, request.Name)
		if err != nil {
			return err
		}
		expected.SnapshotRef = preview.SnapshotRef
		if !reflect.DeepEqual(expected, preview) {
			return fmt.Errorf("the creation preview must match the generated Deployment")
		}
	case appv1.ToolRequestScaleWorkload:
		if len(changes) != 1 || changes[0].Field != "spec.replicas" {
			return fmt.Errorf("a scale preview carries exactly the spec.replicas change")
		}
		if changes[0].From == "" || changes[0].To != strconv.FormatInt(int64(*op.Replicas), 10) || changes[0].From == changes[0].To {
			return fmt.Errorf("the scale preview's replica change does not match the operation")
		}
		if _, err := strconv.ParseInt(changes[0].From, 10, 64); err != nil {
			return fmt.Errorf("the scale preview's current replica count is not an integer")
		}
	case appv1.ToolRequestSetContainerImage:
		if len(changes) != 1 || !strings.HasPrefix(changes[0].Field, "spec.template.spec.containers[") ||
			!strings.HasSuffix(changes[0].Field, "].image") {
			return fmt.Errorf("a container-image preview carries exactly the container image field change")
		}
		if changes[0].From == "" || changes[0].From == changes[0].To || changes[0].To != op.Image {
			return fmt.Errorf("the image preview's new value does not match the operation")
		}
	case appv1.ToolRequestRestartWorkload:
		if len(changes) != 1 || changes[0].Field != fmt.Sprintf("spec.template.metadata.annotations[%s]", modification.RestartAnnotationKey) {
			return fmt.Errorf("a restart preview carries exactly the Pod-template annotation change")
		}
		if changes[0].To != request.Name || changes[0].From == request.Name {
			return fmt.Errorf("the restart preview's annotation value must be the request name")
		}
	case appv1.ToolRequestDeleteWorkload:
		if len(changes) != 0 {
			return fmt.Errorf("a delete preview carries no field change")
		}
	default:
		return fmt.Errorf("the tool %q has no preview rule", op.Tool)
	}
	return nil
}

func validateModificationFixedStatus(status *appv1.ModificationRequestStatus, initial bool) error {
	if err := validateApprovalSnapshot(status.ApprovalSnapshot, appv1.ApprovalSnapshotKindModificationRequest); err != nil {
		return err
	}
	if status.Owner == "" {
		return fmt.Errorf("a modification request records its session owner")
	}
	switch status.Environment {
	case appv1.EnvironmentProd, appv1.EnvironmentStaging, appv1.EnvironmentDev:
	default:
		return fmt.Errorf("the modification request environment %q is not prod, staging or dev", status.Environment)
	}
	expected := resourcegroup.ModificationApprovalFor(status.Environment).Approvers
	// Legacy production records retain their immutable quorum for withdrawal,
	// timeout and finishing an execution already claimed before the upgrade.
	legacy := !initial && status.Environment == appv1.EnvironmentProd && status.RequiredAuthorityApprovers == 2
	if !legacy && status.RequiredAuthorityApprovers != expected {
		return fmt.Errorf("the %s environment requires %d authority approver(s), and the request records %d",
			status.Environment, expected, status.RequiredAuthorityApprovers)
	}
	if status.DecisionDeadline == nil || status.DecisionDeadline.IsZero() {
		return fmt.Errorf("a modification request needs an absolute decision deadline")
	}
	for i := range status.Policies {
		if status.Policies[i].Namespace == "" || status.Policies[i].Name == "" {
			return fmt.Errorf("a recorded policy reference must name its namespace and object")
		}
	}
	if approval := status.DefaultApproval; approval != nil {
		if approval.Policy.Namespace == "" || approval.Policy.Name == "" || approval.Policy.UID == "" {
			return fmt.Errorf("a default approval names its policy by namespace, name and UID")
		}
		if !modification.IsRequestTool(approval.Tool) {
			return fmt.Errorf("the default approval tool %q is not a request-only modification tool", approval.Tool)
		}
		if approval.Owner == "" || approval.Owner != status.Owner {
			return fmt.Errorf("a default approval names the session owner as its grantor")
		}
		if approval.At.IsZero() {
			return fmt.Errorf("a default approval records when it applied")
		}
	}
	return nil
}

// ValidateModificationRequestUpdate is the state machine for status updates.
// The target, operation, preview, evidence and every fixed threshold are
// immutable; the approval ledger only appends distinct people; final approval
// and the single execution claim are one transition.
func ValidateModificationRequestUpdate(old, current *appv1.ModificationRequest) error {
	if old == nil || current == nil {
		return fmt.Errorf("a modification request update needs both objects")
	}
	if !reflect.DeepEqual(old.Spec, current.Spec) {
		return fmt.Errorf("what a modification request asks for cannot change; submit a fresh request instead")
	}
	if err := validateModificationSpec(current); err != nil {
		return err
	}
	oldStatus, newStatus := &old.Status, &current.Status
	if oldStatus.Phase == "" {
		if !reflect.DeepEqual(*oldStatus, appv1.ModificationRequestStatus{}) {
			return fmt.Errorf("a modification request without a phase has no other status")
		}
		return validateInitialModificationStatus(current)
	}
	if err := validateKnownModificationPhase(oldStatus.Phase); err != nil {
		return err
	}
	if err := validateKnownModificationPhase(newStatus.Phase); err != nil {
		return err
	}
	if oldStatus.Owner != newStatus.Owner {
		return fmt.Errorf("a modification request's owner cannot change")
	}
	if oldStatus.Environment != newStatus.Environment {
		return fmt.Errorf("a modification request's environment cannot change")
	}
	if oldStatus.RequiredAuthorityApprovers != newStatus.RequiredAuthorityApprovers {
		return fmt.Errorf("a modification request's required authority count cannot change")
	}
	if !sameDeadline(oldStatus.DecisionDeadline, newStatus.DecisionDeadline) {
		return fmt.Errorf("a modification request's decision deadline cannot change")
	}
	if !reflect.DeepEqual(oldStatus.Policies, newStatus.Policies) {
		return fmt.Errorf("the policies constraining a modification request cannot change")
	}
	if !reflect.DeepEqual(oldStatus.RejectedByPolicy, newStatus.RejectedByPolicy) {
		return fmt.Errorf("the policy that rejected a modification request cannot change")
	}
	if !reflect.DeepEqual(oldStatus.ApprovalSnapshot, newStatus.ApprovalSnapshot) {
		return fmt.Errorf("the modification approval snapshot cannot change")
	}
	if err := validateModificationFixedStatus(newStatus, false); err != nil {
		return err
	}
	if err := validateModificationLedger(oldStatus, newStatus, current.Spec.RequestDigest); err != nil {
		return err
	}
	if err := validateModificationTransition(oldStatus, newStatus, current.Name); err != nil {
		return err
	}
	return validateModificationState(oldStatus, newStatus)
}

func validateKnownModificationPhase(phase appv1.ModificationRequestPhase) error {
	switch phase {
	case appv1.ModificationRequestPhasePendingUser, appv1.ModificationRequestPhasePendingAuthority,
		appv1.ModificationRequestPhaseExecuting, appv1.ModificationRequestPhaseApplied,
		appv1.ModificationRequestPhaseRejected, appv1.ModificationRequestPhaseTimedOut,
		appv1.ModificationRequestPhaseCancelled, appv1.ModificationRequestPhaseFailed,
		appv1.ModificationRequestPhaseUnknown:
		return nil
	default:
		return fmt.Errorf("the modification request phase %q is not one this platform records", phase)
	}
}

func sameDeadline(a, b *metav1.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Time.Equal(b.Time)
}

func validateModificationLedger(old, current *appv1.ModificationRequestStatus, requestDigest string) error {
	if old.Consent != nil {
		if !reflect.DeepEqual(old.Consent, current.Consent) {
			return fmt.Errorf("the recorded owner consent cannot be rewritten")
		}
	}
	if current.Consent != nil && old.Consent == nil {
		if old.Phase != appv1.ModificationRequestPhasePendingUser {
			return fmt.Errorf("owner consent is only recorded while the request is PendingUser")
		}
		if current.Consent.User != current.Owner {
			return fmt.Errorf("only the session owner may consent")
		}
		if current.Consent.At.IsZero() {
			return fmt.Errorf("an owner consent has to record when it was given")
		}
		if current.Consent.Digest != requestDigest {
			return fmt.Errorf("an owner consent has to record the digest it approved")
		}
		switch current.Consent.Decision {
		case appv1.ConsentDecisionApprove, appv1.ConsentDecisionReject:
		default:
			return fmt.Errorf("the owner consent decision %q is neither approve nor reject", current.Consent.Decision)
		}
	}
	if old.DefaultApproval != nil {
		if !reflect.DeepEqual(old.DefaultApproval, current.DefaultApproval) {
			return fmt.Errorf("a recorded default approval cannot be rewritten or removed")
		}
	} else if current.DefaultApproval != nil {
		return fmt.Errorf("a default approval is recorded only when a request is created")
	}
	if current.DefaultApproval != nil {
		if current.Consent != nil || len(current.Approvals) != 0 {
			return fmt.Errorf("a default-approved request records no owner consent or authority approvals")
		}
		if current.DefaultApproval.Digest != requestDigest {
			return fmt.Errorf("a default approval records the request digest it applied to")
		}
	}

	if len(current.Approvals) < len(old.Approvals) {
		return fmt.Errorf("the authority approval ledger cannot lose an entry")
	}
	for i := range old.Approvals {
		if !reflect.DeepEqual(old.Approvals[i], current.Approvals[i]) {
			return fmt.Errorf("a recorded authority approval cannot be rewritten")
		}
	}
	added := current.Approvals[len(old.Approvals):]
	seen := make(map[string]bool, len(current.Approvals))
	for _, approval := range old.Approvals {
		seen[approval.User] = true
	}
	for _, approval := range added {
		if approval.User == "" {
			return fmt.Errorf("an approval has to name who gave it")
		}
		if seen[approval.User] {
			return fmt.Errorf("%s approved twice, and a second approval by the same person is not a second approval", approval.User)
		}
		if approval.At.IsZero() {
			return fmt.Errorf("an approval has to record when it was given")
		}
		if approval.Digest != requestDigest {
			return fmt.Errorf("an approval has to record the digest it approved")
		}
		seen[approval.User] = true
	}

	if old.Escalation != nil {
		if !reflect.DeepEqual(old.Escalation, current.Escalation) {
			return fmt.Errorf("a recorded escalation cannot be rewritten")
		}
	} else if current.Escalation != nil {
		if current.Escalation.Reason == "" || current.Escalation.At.IsZero() {
			return fmt.Errorf("an escalation records its reason and time")
		}
		if current.Phase != appv1.ModificationRequestPhasePendingAuthority {
			return fmt.Errorf("an escalation is recorded only when the request moves to PendingAuthority")
		}
	}

	if old.Execution != nil && old.Phase != appv1.ModificationRequestPhaseExecuting &&
		old.Phase != appv1.ModificationRequestPhaseUnknown && old.Phase != appv1.ModificationRequestPhaseFailed &&
		old.Phase != appv1.ModificationRequestPhaseApplied {
		return fmt.Errorf("an execution record belongs only to an executing or completed request")
	}
	if old.Execution == nil && current.Execution != nil {
		if old.Phase == appv1.ModificationRequestPhaseExecuting || old.Phase == appv1.ModificationRequestPhaseUnknown ||
			old.Phase == appv1.ModificationRequestPhaseFailed || old.Phase == appv1.ModificationRequestPhaseApplied {
			return fmt.Errorf("an execution record cannot be added after the execution claim")
		}
	}
	return nil
}

func validateModificationTransition(old, current *appv1.ModificationRequestStatus, name string) error {
	oldPhase, newPhase := old.Phase, current.Phase
	switch {
	case oldPhase == newPhase:
		return nil
	case oldPhase == appv1.ModificationRequestPhasePendingUser:
		switch newPhase {
		case appv1.ModificationRequestPhasePendingAuthority, appv1.ModificationRequestPhaseExecuting,
			appv1.ModificationRequestPhaseRejected, appv1.ModificationRequestPhaseCancelled,
			appv1.ModificationRequestPhaseTimedOut:
			return nil
		}
	case oldPhase == appv1.ModificationRequestPhasePendingAuthority:
		switch newPhase {
		case appv1.ModificationRequestPhaseExecuting, appv1.ModificationRequestPhaseRejected,
			appv1.ModificationRequestPhaseCancelled, appv1.ModificationRequestPhaseTimedOut:
			return nil
		}
	case oldPhase == appv1.ModificationRequestPhaseExecuting:
		switch newPhase {
		case appv1.ModificationRequestPhaseApplied, appv1.ModificationRequestPhaseFailed,
			appv1.ModificationRequestPhaseUnknown:
			return nil
		}
	case isTerminalModificationPhase(oldPhase):
		return fmt.Errorf("the modification request is already %s and cannot move to %s", oldPhase, newPhase)
	}
	return fmt.Errorf("the modification request cannot move from %s to %s", oldPhase, newPhase)
}

func isTerminalModificationPhase(phase appv1.ModificationRequestPhase) bool {
	switch phase {
	case appv1.ModificationRequestPhasePendingUser, appv1.ModificationRequestPhasePendingAuthority,
		appv1.ModificationRequestPhaseExecuting:
		return false
	default:
		return true
	}
}

// validateModificationState checks the invariants each phase promises.
func validateModificationState(old, current *appv1.ModificationRequestStatus) error {
	oldPhase, newPhase := old.Phase, current.Phase
	if oldPhase == newPhase && isTerminalModificationPhase(oldPhase) {
		if !reflect.DeepEqual(old, current) {
			return fmt.Errorf("a terminal modification request's status cannot change")
		}
		return nil
	}
	approvalsAdded := len(current.Approvals) - len(old.Approvals)
	consentChanged := !reflect.DeepEqual(old.Consent, current.Consent)
	auto := current.DefaultApproval != nil

	switch newPhase {
	case appv1.ModificationRequestPhasePendingUser:
		if current.Consent != nil || len(current.Approvals) != 0 || current.Escalation != nil || current.Execution != nil {
			return fmt.Errorf("a PendingUser request has no consent, approval, escalation or execution")
		}
		if auto {
			return fmt.Errorf("a PendingUser request has no default approval")
		}
		if current.RejectedByPolicy != nil {
			return fmt.Errorf("a pending request has no rejecting policy")
		}
	case appv1.ModificationRequestPhasePendingAuthority:
		if auto {
			return fmt.Errorf("a PendingAuthority request has no default approval")
		}
		if current.Consent == nil || current.Consent.Decision != appv1.ConsentDecisionApprove {
			return fmt.Errorf("a PendingAuthority request has an approving owner consent")
		}
		if current.Escalation == nil {
			return fmt.Errorf("a PendingAuthority request records why owner consent escalated")
		}
		if len(current.Approvals) >= current.RequiredAuthorityApprovers {
			return fmt.Errorf("enough authority approvals are recorded; the request must be Executing, not PendingAuthority")
		}
		if current.Execution != nil || current.RejectedByPolicy != nil {
			return fmt.Errorf("a PendingAuthority request has no execution or policy rejection")
		}
		if current.Escalation.Reason != modification.OwnerRequested || len(current.Approvals) != 0 ||
			current.RequiredAuthorityApprovers != 1 || current.Consent.User != current.Owner {
			return fmt.Errorf("only explicit owner consent may send a request to a target administrator")
		}
	case appv1.ModificationRequestPhaseExecuting:
		if auto {
			if current.Consent != nil || len(current.Approvals) != 0 || current.Escalation != nil {
				return fmt.Errorf("a default-approved Executing request has no consent, authority ledger or escalation")
			}
			if err := checkExecutingClaim(current); err != nil {
				return err
			}
			if current.Execution.Executor != current.DefaultApproval.Owner {
				return fmt.Errorf("a default approval is executed by the session owner who granted it")
			}
			if oldPhase != appv1.ModificationRequestPhaseExecuting {
				return fmt.Errorf("a default-approved request starts Executing; it cannot gain a default approval later")
			}
			if !reflect.DeepEqual(old.Execution, current.Execution) {
				return fmt.Errorf("an executing request's attempt record cannot change")
			}
		} else {
			if current.Consent == nil || current.Consent.Decision != appv1.ConsentDecisionApprove {
				return fmt.Errorf("an Executing request has an approving owner consent")
			}
			if len(current.Approvals) < current.RequiredAuthorityApprovers {
				return fmt.Errorf("an Executing request has reached the required authority quorum")
			}
			if oldPhase != appv1.ModificationRequestPhaseExecuting {
				if approvalsAdded != 1 {
					return fmt.Errorf("the final approval and the execution claim are one transition with exactly one new approval")
				}
				finalApprover := current.Approvals[len(current.Approvals)-1].User
				if oldPhase == appv1.ModificationRequestPhasePendingUser && finalApprover != current.Owner {
					return fmt.Errorf("only the owner may execute a private request")
				}
				if oldPhase == appv1.ModificationRequestPhasePendingAuthority &&
					(current.Escalation == nil || current.Escalation.Reason != modification.OwnerRequested ||
						finalApprover == current.Owner || current.RequiredAuthorityApprovers != 1) {
					return fmt.Errorf("an administrator may execute only after explicit owner escalation")
				}
				if err := checkExecutingClaim(current); err != nil {
					return err
				}
				if current.Execution.Executor != finalApprover {
					return fmt.Errorf("the final approver %q is the executor of the single write", finalApprover)
				}
			} else if !reflect.DeepEqual(old.Execution, current.Execution) {
				return fmt.Errorf("an executing request's attempt record cannot change")
			}
		}
		if current.RejectedByPolicy != nil {
			return fmt.Errorf("an executing request has no policy rejection")
		}
	case appv1.ModificationRequestPhaseApplied, appv1.ModificationRequestPhaseFailed, appv1.ModificationRequestPhaseUnknown:
		if oldPhase != appv1.ModificationRequestPhaseExecuting {
			return fmt.Errorf("only the execution attempt may produce %s", newPhase)
		}
		if approvalsAdded != 0 || consentChanged {
			return fmt.Errorf("the approval ledger cannot change when execution finishes")
		}
		if auto != (old.DefaultApproval != nil) || (auto && !reflect.DeepEqual(old.DefaultApproval, current.DefaultApproval)) {
			return fmt.Errorf("a finished request keeps its default approval record")
		}
		if err := checkFinishedExecution(old, current, newPhase); err != nil {
			return err
		}
	case appv1.ModificationRequestPhaseRejected:
		if auto {
			return fmt.Errorf("a rejected request has no default approval")
		}
		if approvalsAdded != 0 {
			return fmt.Errorf("a rejection does not add an approval")
		}
		if current.Execution != nil {
			return fmt.Errorf("a rejected request has no execution record")
		}
		if oldPhase == appv1.ModificationRequestPhasePendingUser {
			if current.Consent == nil || current.Consent.Decision != appv1.ConsentDecisionReject || current.Consent.User != current.Owner {
				return fmt.Errorf("an owner rejection records the owner's reject consent")
			}
		} else if oldPhase == appv1.ModificationRequestPhasePendingAuthority {
			if current.Consent == nil || current.Consent.Decision != appv1.ConsentDecisionApprove {
				return fmt.Errorf("an authority rejection leaves the approving owner consent intact")
			}
		} else if oldPhase != appv1.ModificationRequestPhaseRejected {
			return fmt.Errorf("a modification request can only be rejected while pending")
		}
		if oldPhase != appv1.ModificationRequestPhaseRejected && current.Message == "" {
			return fmt.Errorf("a rejection records its reason")
		}
	case appv1.ModificationRequestPhaseCancelled, appv1.ModificationRequestPhaseTimedOut:
		if auto {
			return fmt.Errorf("a %s request has no default approval", newPhase)
		}
		if approvalsAdded != 0 || consentChanged || current.Execution != nil {
			return fmt.Errorf("a %s request keeps its ledger and has no executor", newPhase)
		}
		if oldPhase != appv1.ModificationRequestPhaseCancelled && oldPhase != appv1.ModificationRequestPhaseTimedOut {
			if oldPhase != appv1.ModificationRequestPhasePendingUser && oldPhase != appv1.ModificationRequestPhasePendingAuthority {
				return fmt.Errorf("only a pending request can become %s", newPhase)
			}
		}
	}
	return nil
}

func checkFinishedExecution(old, current *appv1.ModificationRequestStatus, phase appv1.ModificationRequestPhase) error {
	if old.Execution == nil || current.Execution == nil {
		return fmt.Errorf("a finished execution keeps its claim record")
	}
	if old.Execution.AttemptUID != current.Execution.AttemptUID || old.Execution.Executor != current.Execution.Executor ||
		old.Execution.StartedAt == nil || current.Execution.StartedAt == nil || !old.Execution.StartedAt.Time.Equal(current.Execution.StartedAt.Time) {
		return fmt.Errorf("a finished execution keeps the same attempt UID, executor and start time")
	}
	if current.Execution.FinishedAt == nil || current.Execution.FinishedAt.IsZero() {
		return fmt.Errorf("a finished execution records its finish time")
	}
	if current.Execution.Message == "" {
		return fmt.Errorf("a finished execution records its result message")
	}
	want := appv1.ModificationExecutionOutcome("")
	switch phase {
	case appv1.ModificationRequestPhaseApplied:
		want = appv1.ModificationExecutionOutcomeApplied
	case appv1.ModificationRequestPhaseFailed:
		want = appv1.ModificationExecutionOutcomeFailed
	case appv1.ModificationRequestPhaseUnknown:
		want = appv1.ModificationExecutionOutcomeUnknown
	}
	if current.Execution.Outcome != want {
		return fmt.Errorf("the execution outcome %q does not match the phase %s", current.Execution.Outcome, phase)
	}
	return nil
}

// ValidateModificationApprovalPolicy checks a policy object's restrictive shape.
func ValidateModificationApprovalPolicy(policy *appv1.ModificationApprovalPolicy) error {
	return modification.ValidatePolicy(policy)
}

// ValidateModificationApprovalPolicyUpdate keeps a policy's scope identity
// fixed: moving a tenant policy to another tenant would silently change who is
// governed without a new decision.
func ValidateModificationApprovalPolicyUpdate(old, current *appv1.ModificationApprovalPolicy) error {
	if old == nil || current == nil {
		return fmt.Errorf("a policy update needs both objects")
	}
	if err := ValidateModificationApprovalPolicy(current); err != nil {
		return err
	}
	if old.Spec.Scope != current.Spec.Scope || modification.PolicyKey(old) != modification.PolicyKey(current) {
		return fmt.Errorf("a modification approval policy's scope and scope identity are immutable")
	}
	return nil
}
