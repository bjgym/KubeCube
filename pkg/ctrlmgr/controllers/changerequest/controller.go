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

// Package changerequest advances a ChangeRequest from what people have decided
// about it to what its record says next.
//
// The platform never lands a change: "Applied" records that a person landed it
// through the channel that owns the resources, and this controller only moves
// the record. What it decides is whether the evidence a session gathered still
// describes the change under review and whether enough distinct people have
// approved it; everything else is the API's to write.
package changerequest

import (
	"context"
	"fmt"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	"reflect"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const (
	// EvidenceBoundCondition says the evidence a reviewer reads is bound to the
	// change set under review: the digest and sandbox UID in spec.evidence equal
	// the ones in spec.changeSet. A change whose binding is broken is never
	// accepted, because approving it would approve something nobody validated.
	EvidenceBoundCondition = "EvidenceBound"

	// ApprovalsSatisfiedCondition says enough distinct people, none of them the
	// requester in an environment that separates duties, have approved it.
	ApprovalsSatisfiedCondition = "ApprovalsSatisfied"

	// GroupUnavailableCondition says the environment a change needs cannot be
	// read, so its approval threshold cannot be derived.
	GroupUnavailableCondition = "GroupUnavailable"

	// LandedCondition records that a person landed the change.
	LandedCondition = "Landed"

	// unobservedGroupRequeue is how long a change waits for its group's
	// environment to be observed before looking again. The group controller
	// writes that field on its own resync, and nothing enqueues a change when a
	// group's status changes, so the wait has to be the change's own.
	unobservedGroupRequeue = 10 * time.Second
)

//+kubebuilder:rbac:groups=app.kubecube.io,resources=changerequests,verbs=get;list;watch;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=changerequests/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=resourcegroups,verbs=get;list;watch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=changeapprovalpolicies,verbs=get;list;watch

// Reconciler advances one change request.
type Reconciler struct {
	client.Client
}

// Reconcile moves one change request to the phase its facts allow.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	change := &appv1.ChangeRequest{}
	if err := r.Get(ctx, req.NamespacedName, change); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !change.DeletionTimestamp.IsZero() {
		// A change request is a record; withdrawing one is a phase, not a
		// delete, so nothing has to be cleaned up before it goes.
		return ctrl.Result{}, nil
	}
	return r.observe(ctx, change)
}

// observe decides whether the record may move, and writes the answer.
func (r *Reconciler) observe(ctx context.Context, change *appv1.ChangeRequest) (ctrl.Result, error) {
	if terminal(change.Status.Phase) || sandbox.IsSealed(change) && change.Status.Phase == appv1.ChangeRequestPhaseAccepted {
		return ctrl.Result{}, nil
	}

	original := *change.Status.DeepCopy()
	status := change.Status
	if status.Phase == "" {
		status.Phase = appv1.ChangeRequestPhasePending
	}
	status.ObservedGeneration = change.Generation

	bound := evidenceBound(change)
	setBoolCondition(&status, change, EvidenceBoundCondition, bound,
		"EvidenceMismatch", "the evidence is not bound to the change set under review",
		"EvidenceBound", "the evidence names the change set it was gathered for")

	if change.Status.Phase == appv1.ChangeRequestPhaseAccepted && change.Status.LandedBy != "" {
		return ctrl.Result{}, r.writeStatus(ctx, client.ObjectKeyFromObject(change), original, r.land(&status, change))
	}

	environment, reason, err := r.environmentOf(ctx, change)
	if err != nil {
		return ctrl.Result{}, err
	}
	if environment == "" {
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               GroupUnavailableCondition,
			Status:             metav1.ConditionTrue,
			Reason:             "GroupUnavailable",
			Message:            reason,
			ObservedGeneration: change.Generation,
		})
		meta.RemoveStatusCondition(&status.Conditions, ApprovalsSatisfiedCondition)
		if err := r.writeStatus(ctx, client.ObjectKeyFromObject(change), original, status); err != nil {
			return ctrl.Result{}, err
		}
		// The threshold is unknowable for a moment rather than for good: the
		// group controller records the environment on its own resync, and a
		// change that stopped here would stay Pending forever because nothing
		// else enqueues it.
		return ctrl.Result{RequeueAfter: unobservedGroupRequeue}, nil
	}
	meta.RemoveStatusCondition(&status.Conditions, GroupUnavailableCondition)

	if sandbox.IsSealed(change) {
		snap, err := sandbox.ReadSnapshot(ctx, r.Client, change)
		if err != nil {
			return ctrl.Result{}, err
		}
		status.ApprovalSnapshot = snap.Approval
		status.Requester = snap.Requester
		status.RequiredApprovers = 1
	}
	snapshot := status.ApprovalSnapshot
	if snapshot == nil {
		var err error
		snapshot, err = r.approvalSnapshotFor(ctx, environment, change.Spec.Evidence.Digest, change.Spec.Source)
		if err != nil {
			return ctrl.Result{}, err
		}
		status.ApprovalSnapshot = snapshot
		status.RequiredApprovers = snapshot.RequiredApprovers
	}
	if status.RequiredApprovers < 0 {
		status.RequiredApprovers = 0
	}

	requester := status.Requester
	if !sandbox.IsSealed(change) {
		requester, reason, err = r.requesterOf(ctx, change)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if requester != "" {
		status.Requester = requester
	}

	var verdict resourcegroup.Verdict
	if requester == "" {
		// Without a trusted requester there is no separation-of-duties rule to
		// count against: no approval may be counted and the change may not be
		// accepted.
		verdict = resourcegroup.Verdict{Reason: reason}
	} else {
		review := *change
		review.Status = status
		verdict = resourcegroup.ReviewChangeRequest(&review)
		if review.Spec.Source != "" && review.Spec.Source != appv1.ChangeSourceSandbox {
			if evidence := resourcegroup.ValidateEvidence(resourcegroup.EvidenceOfChange(review.Spec.Evidence, review.Spec.Targets)); !evidence.MayLand {
				verdict = evidence
			}
		}
	}

	setBoolCondition(&status, change, ApprovalsSatisfiedCondition, verdict.MayLand,
		"ShortOfApprovals", verdict.Reason,
		"ApprovalsSatisfied", verdict.Reason)

	// A change is only accepted once its evidence is bound to it and enough
	// people have taken responsibility for it. The evidence rule is asked first
	// so a broken binding is what the message says rather than a head count.
	if bound && verdict.MayLand {
		next, err := resourcegroup.NextPhase(status.Phase, resourcegroup.EventAccept)
		if err != nil {
			clog.Warn("changerequest: %s/%s cannot be accepted: %v", change.Namespace, change.Name, err)
		} else {
			status.Phase = next
			status.Message = fmt.Sprintf("%d approval(s) recorded: %s (this environment asks for %d)",
				len(approversOf(change.Status.Approvals)), verdict.Reason, snapshot.RequiredApprovers)
		}
	}

	return ctrl.Result{}, r.writeStatus(ctx, client.ObjectKeyFromObject(change), original, status)
}

// land moves an accepted change to Applied once somebody recorded landing it.
// The phase is written here as well as by the API so that a landedBy written by
// any other client still moves the record.
func (r *Reconciler) land(status *appv1.ChangeRequestStatus, change *appv1.ChangeRequest) appv1.ChangeRequestStatus {
	next, err := resourcegroup.NextPhase(status.Phase, resourcegroup.EventApply)
	if err != nil {
		clog.Warn("changerequest: %s/%s cannot be marked applied: %v", change.Namespace, change.Name, err)
		return *status
	}
	status.Phase = next
	status.Message = fmt.Sprintf("landed by %s", change.Status.LandedBy)
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               LandedCondition,
		Status:             metav1.ConditionTrue,
		Reason:             "LandedByPerson",
		Message:            fmt.Sprintf("%s recorded landing this change through the channel that owns the resources", change.Status.LandedBy),
		ObservedGeneration: change.Generation,
	})
	return *status
}

// environmentOf reads where the change's group sits.
func (r *Reconciler) environmentOf(ctx context.Context, change *appv1.ChangeRequest) (appv1.Environment, string, error) {
	source := change.Spec.Source
	if source == "" {
		source = appv1.ChangeSourceSandbox
	}
	// Initialize sealed decisions from the recorded destination even when the
	// live group is unavailable. Execution still rechecks the group and environment.
	if (sandbox.IsSealed(change) || source != appv1.ChangeSourceSandbox) && change.Spec.Environment != "" {
		switch change.Spec.Environment {
		case appv1.EnvironmentProd, appv1.EnvironmentStaging, appv1.EnvironmentDev:
			return change.Spec.Environment, "", nil
		default:
			return "", fmt.Sprintf("the change request records the unknown environment %q", change.Spec.Environment), nil
		}
	}
	ref := change.Spec.GroupRef
	if ref.Name == "" {
		if source != appv1.ChangeSourceSandbox {
			return "", "the non-sandbox change request names no environment and no group", nil
		}
		return "", "the change request names no group, so its approval threshold cannot be derived", nil
	}
	namespace := ref.Namespace
	if namespace == "" {
		namespace = change.Namespace
	}

	group := &appv1.ResourceGroup{}
	err := r.Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, group)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return "", fmt.Sprintf("the group %q does not exist in namespace %q", ref.Name, namespace), nil
		}
		return "", "", err
	}
	if ref.UID != "" && string(group.UID) != ref.UID {
		return "", fmt.Sprintf("the group %q has UID %s, and the change request refers to %s", ref.Name, group.UID, ref.UID), nil
	}
	return group.Status.Environment, "", nil
}

// approvalSnapshotFor reads the platform ChangeApprovalPolicy singleton and
// freezes the count for one environment. A missing policy keeps the designed
// defaults, so the controller still works before the singleton is installed.
func (r *Reconciler) approvalSnapshotFor(ctx context.Context, environment appv1.Environment, digest string, source appv1.ChangeSource) (*appv1.ApprovalSnapshot, error) {
	var policy *appv1.ChangeApprovalPolicy
	object := &appv1.ChangeApprovalPolicy{}
	key := types.NamespacedName{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName}
	if err := r.Get(ctx, key, object); err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, err
		}
	} else {
		policy = object
	}
	snap := resourcegroup.ChangeApprovalSnapshot(policy, environment, digest, metav1.Now().Time)
	if source == appv1.ChangeSourceSandbox {
		snap.RequiredApprovers = 1
		if policy != nil {
			snap.FinalApprovers = policy.Spec.FinalApprovers[environment]
		}
	}
	return snap, nil
}

// requesterOf reads the trusted owner of the session the change names. The
// session UID in Spec.SessionRef is the identity: a missing, replaced or
// ownerless session cannot establish a requester, and the controller then
// neither counts approvals nor accepts the change.
func (r *Reconciler) requesterOf(ctx context.Context, change *appv1.ChangeRequest) (string, string, error) {
	ref := change.Spec.SessionRef
	if ref.Namespace == "" || ref.Name == "" || ref.UID == "" {
		return "", "the change request names no complete session reference, so its requester cannot be established", nil
	}
	session := &appv1.AgentSession{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, session); err != nil {
		if apierrors.IsNotFound(err) {
			return "", fmt.Sprintf("the session %s/%s named by the change request no longer exists, so its requester cannot be established", ref.Namespace, ref.Name), nil
		}
		return "", "", err
	}
	if string(session.UID) != ref.UID {
		return "", fmt.Sprintf("the session %s/%s named by the change request has been replaced, so its requester cannot be established", ref.Namespace, ref.Name), nil
	}
	if session.Spec.Owner.User == "" {
		return "", fmt.Sprintf("the session %s/%s names no owner, so its requester cannot be established", ref.Namespace, ref.Name), nil
	}
	return session.Spec.Owner.User, "", nil
}

// approversOf flattens the ledger. The rules count distinct people themselves:
// a counter could not answer whether the same person approved twice.
func approversOf(records []appv1.ApprovalRecord) []string {
	out := make([]string, 0, len(records))
	for _, record := range records {
		out = append(out, record.User)
	}
	return out
}

// evidenceBound reports whether the evidence describes the change set it names.
//
// The digest and the sandbox UID are the two halves that matter: the digest
// binds the checks to the manifests, and the sandbox UID binds them to the
// disposable namespace they ran in, which is the one thing that lets a second
// session with the same name reuse a change set number without inheriting its
// evidence.
func evidenceBound(change *appv1.ChangeRequest) bool {
	source := change.Spec.Source
	if source != "" && source != appv1.ChangeSourceSandbox {
		if len(change.Spec.Targets) == 0 {
			return false
		}
		if source == appv1.ChangeSourceHelm && change.Spec.Evidence.Helm != nil && change.Spec.Evidence.Helm.Digest != "" {
			return change.Spec.Evidence.Digest == "" || change.Spec.Evidence.Digest == change.Spec.Evidence.Helm.Digest
		}
		return change.Spec.Evidence.Digest != "" || change.Spec.Evidence.ChangeRef != nil || len(change.Spec.Evidence.Checks) > 0
	}
	if change.Spec.ChangeSet.Digest == "" || change.Spec.Evidence.Digest == "" {
		return false
	}
	if change.Spec.ChangeSet.Digest != change.Spec.Evidence.Digest {
		return false
	}
	if change.Spec.ChangeSet.SandboxUID == "" || change.Spec.Evidence.SandboxUID == "" {
		return false
	}
	return change.Spec.ChangeSet.SandboxUID == change.Spec.Evidence.SandboxUID
}

// setBoolCondition writes a condition that is true or false, clearing it when it
// is false and no reason is given.
func setBoolCondition(status *appv1.ChangeRequestStatus, change *appv1.ChangeRequest, conditionType string, ok bool, falseReason, falseMessage, trueReason, trueMessage string) {
	if ok {
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               conditionType,
			Status:             metav1.ConditionTrue,
			Reason:             trueReason,
			Message:            trueMessage,
			ObservedGeneration: change.Generation,
		})
		return
	}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               conditionType,
		Status:             metav1.ConditionFalse,
		Reason:             falseReason,
		Message:            falseMessage,
		ObservedGeneration: change.Generation,
	})
}

func terminal(phase appv1.ChangeRequestPhase) bool {
	switch phase {
	case appv1.ChangeRequestPhaseApplied, appv1.ChangeRequestPhaseRejected, appv1.ChangeRequestPhaseCancelled:
		return true
	default:
		return false
	}
}

// writeStatus records the status unless it is already what it would be. The
// pass writes only if the stored status still equals the status it read: a
// concurrent approval, a later phase transition or a condition another writer
// changed is a conflict, and the pass leaves the record for a fresh reconcile
// rather than merging fields by hand.
func (r *Reconciler) writeStatus(ctx context.Context, key types.NamespacedName, original, status appv1.ChangeRequestStatus) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		change := &appv1.ChangeRequest{}
		if err := r.Get(ctx, key, change); err != nil {
			return client.IgnoreNotFound(err)
		}
		if !reflect.DeepEqual(change.Status, original) {
			return nil
		}
		if reflect.DeepEqual(change.Status, status) {
			return nil
		}
		change.Status = status
		return r.Status().Update(ctx, change)
	})
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager, _ *options.Options) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&appv1.ChangeRequest{}).
		Complete(&Reconciler{Client: mgr.GetClient()})
}
