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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// AddChangeRequestApisTo registers the one agent tool that hands a change to a
// person. It writes no production object: it reads a sandbox's evidence and
// leaves a record a human decides about.
func AddChangeRequestApisTo(group *gin.RouterGroup) {
	group.POST(relative(agentapi.ChangeRequests()), proposeChange)
}

// AddChangeRequestHumanApisTo registers the human side of a change request: the
// list and the detail a reviewer reads, and the four decisions they make.
func AddChangeRequestHumanApisTo(r *gin.RouterGroup, h *Handler) {
	r.GET("/changerequests", h.listChangeRequests)
	r.GET("/changerequests/:namespace/:name", h.getChangeRequest)
	r.POST("/changerequests/:namespace/:name/approve", h.approveChangeRequest)
	r.POST("/changerequests/:namespace/:name/reject", h.rejectChangeRequest)
	r.POST("/changerequests/:namespace/:name/land", h.landChangeRequest)
	r.POST("/changerequests/:namespace/:name/cancel", h.cancelChangeRequest)
}

// proposeRequestBody is what propose_change accepts.
type proposeRequestBody struct {
	Summary        string `json:"summary"`
	ChangeSet      string `json:"changeSet"`
	IdempotencyKey string `json:"idempotencyKey"`

	// Source is Sandbox, Helm, Session or Manual. An empty value with a
	// changeSet is the legacy sandbox proposal; an empty value with targets or
	// evidence is inferred from the evidence.
	Source appv1.ChangeSource `json:"source,omitempty"`

	// Targets are the complete object set a non-sandbox change touches.
	Targets []appv1.ChangeTarget `json:"targets,omitempty"`

	// Evidence is the validation evidence a non-sandbox source carries. The
	// server validates its shape and binds it to the targets and digest.
	Evidence *appv1.Evidence `json:"evidence,omitempty"`
}

// proposeChange creates the record a person reviews.
//
// The four checks before the write are the evidence binding (D14/N16): the
// change set the caller names has to exist in the caller's sandbox, the evidence
// stored on it has to name that same set and sandbox, and the manifests in it
// have to target the sandbox. Approving a change whose evidence describes
// something else is the failure this refusal exists to prevent.
func proposeChange(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if session.Status.Phase != appv1.SessionPhaseReady {
		fail(c, http.StatusConflict, "the session is %s, and a change is proposed from a %s session", session.Status.Phase, appv1.SessionPhaseReady)
		return
	}
	if !sandboxToolListed(session, appv1.ToolProposeChange) {
		fail(c, http.StatusForbidden, "the session was not granted the tool %s", appv1.ToolProposeChange)
		return
	}

	var body proposeRequestBody
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the request could not be read: %s", err.Error())
		return
	}
	if body.IdempotencyKey == "" {
		fail(c, http.StatusBadRequest, "a change needs an idempotency key")
		return
	}
	source := body.Source
	if source == "" {
		switch {
		case body.ChangeSet != "":
			source = appv1.ChangeSourceSandbox
		case body.Evidence != nil && body.Evidence.Helm != nil:
			source = appv1.ChangeSourceHelm
		case body.Evidence != nil || len(body.Targets) > 0:
			source = appv1.ChangeSourceSession
		default:
			source = appv1.ChangeSourceSandbox
		}
	}
	if source != appv1.ChangeSourceSandbox {
		proposeNonSandboxChange(c, session, body, source)
		return
	}
	if body.ChangeSet == "" {
		fail(c, http.StatusBadRequest, "a sandbox change needs the change set its evidence was gathered for")
		return
	}

	cluster := sessionScopeCluster(&session)
	namespace := session.Status.SandboxNamespace
	if cluster == "" || namespace == "" {
		fail(c, http.StatusConflict, "the session has no sandbox, so there is no change set to propose")
		return
	}

	sessionUID := string(session.UID)
	sandboxClient, err := sandboxClientOf(cluster, session.Spec.Owner.User, sessionUID)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	record, err := loadChangeSet(c.Request.Context(), sandboxClient, namespace, body.ChangeSet)
	if err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the change set %q was not found in the session's sandbox", body.ChangeSet)
			return
		}
		fail(c, http.StatusInternalServerError, "reading the change set: %s", err.Error())
		return
	}

	evidence, err := evidenceOfChangeSet(record)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if reason := evidenceMismatch(record, evidence, session); reason != "" {
		fail(c, http.StatusBadRequest, "the evidence does not describe this change: %s", reason)
		return
	}
	if reason := targetsOutsideSandbox(record, namespace); reason != "" {
		fail(c, http.StatusBadRequest, "the change set targets something outside the session's sandbox: %s", reason)
		return
	}

	group, err := resourceGroupOf(c.Request.Context(), session.Spec.GroupRef.Namespace, session.Spec.GroupRef.Name)
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the session's group: %s", err.Error())
		return
	}
	if group == nil || (session.Spec.GroupRef.UID != "" && string(group.UID) != session.Spec.GroupRef.UID) {
		fail(c, http.StatusConflict, "the session's group is gone or has been replaced")
		return
	}

	changePolicy, err := loadChangeApprovalPolicy(c.Request.Context())
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	approval := resourcegroup.ChangeApprovalFor(group.Status.Environment, changePolicy)

	name, err := agentapi.RequestName(constants.RequestIDPrefixChange, sessionUID, body.IdempotencyKey)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	argsDigest, err := agentapi.ArgsDigest(struct {
		Summary   string `json:"summary"`
		ChangeSet string `json:"changeSet"`
		Digest    string `json:"digest"`
	}{Summary: body.Summary, ChangeSet: body.ChangeSet, Digest: record.digest})
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	change := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: session.Namespace,
			Labels:    map[string]string{constants.LabelSessionUID: sessionUID},
		},
		Spec: appv1.ChangeRequestSpec{
			GroupRef:    session.Spec.GroupRef,
			SessionRef:  appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: sessionUID},
			Source:      appv1.ChangeSourceSandbox,
			Environment: group.Status.Environment,
			Targets:     changeTargetsFromObjects(record, cluster),
			Summary:     body.Summary,
			ChangeSet: appv1.ChangeSet{
				Namespace:    namespace,
				ConfigMapRef: body.ChangeSet,
				Digest:       evidence.Digest,
				SandboxUID:   evidence.SandboxUID,
			},
			Evidence: appv1.Evidence{
				Source:     appv1.ChangeSourceSandbox,
				Digest:     evidence.Digest,
				SandboxUID: evidence.SandboxUID,
				DryRun:     evidence.DryRun,
				Policy:     evidence.Policy,
				Quota:      evidence.Quota,
				SmokeTest:  evidence.SmokeTest,
			},
			IdempotencyKey: body.IdempotencyKey,
			ArgsDigest:     argsDigest,
		},
		Status: appv1.ChangeRequestStatus{
			Phase:             appv1.ChangeRequestPhasePending,
			Requester:         session.Spec.Owner.User,
			RequiredApprovers: approval.Approvers,
			ApprovalSnapshot:  resourcegroup.ChangeApprovalSnapshot(changePolicy, group.Status.Environment, evidence.Digest, time.Now()),
			Message:           "waiting for people to approve it",
		},
	}

	pivotClient, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := pivotClient.Direct().Create(c.Request.Context(), change); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			fail(c, http.StatusInternalServerError, "creating the change request: %s", err.Error())
			return
		}
		existing := &appv1.ChangeRequest{}
		if getErr := pivotClient.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: change.Namespace, Name: change.Name}, existing); getErr != nil {
			fail(c, http.StatusInternalServerError, "reading the recorded change request: %s", getErr.Error())
			return
		}
		if !agentapi.SameSubmission(existing.Spec.ArgsDigest, argsDigest) {
			fail(c, http.StatusConflict, "the idempotency key %q was already used for a different change", body.IdempotencyKey)
			return
		}
		succeed(c, receiptBody(changeReceiptOf(existing)))
		return
	}

	succeedAccepted(c, receiptBody(changeReceiptOf(change)))
}

// evidenceOfChangeSet reads the evidence validate stored on a change set.
func evidenceOfChangeSet(record *recordedChangeSet) (changeSetEvidence, error) {
	encoded := record.data[evidenceDataKey]
	if encoded == "" {
		return changeSetEvidence{}, fmt.Errorf("the change set %q has not been validated: it carries no evidence", record.name)
	}
	var evidence changeSetEvidence
	if err := json.Unmarshal([]byte(encoded), &evidence); err != nil {
		return changeSetEvidence{}, fmt.Errorf("the evidence on the change set %q cannot be read: %w", record.name, err)
	}
	return evidence, nil
}

// evidenceMismatch answers why evidence does not describe this change, or "" when
// it does. It is D14's four items: the set's digest, the sandbox UID, the session
// UID and the set itself.
func evidenceMismatch(record *recordedChangeSet, evidence changeSetEvidence, session appv1.AgentSession) string {
	sessionUID := string(session.UID)
	switch {
	case evidence.Digest == "" || evidence.Digest != record.digest:
		return fmt.Sprintf("the evidence names digest %q, and the change set holds %q", evidence.Digest, record.digest)
	case evidence.SandboxUID == "" || evidence.SandboxUID != session.Status.SandboxNamespaceUID:
		return fmt.Sprintf("the evidence was gathered in sandbox %q, and the session's sandbox is %q",
			evidence.SandboxUID, session.Status.SandboxNamespaceUID)
	case evidence.SessionUID == "" || evidence.SessionUID != sessionUID:
		return fmt.Sprintf("the evidence was gathered by session %q, and this request is session %q", evidence.SessionUID, sessionUID)
	}
	return ""
}

// targetsOutsideSandbox answers the first object in a change set that does not
// target the session's sandbox.
func targetsOutsideSandbox(record *recordedChangeSet, sandboxNamespace string) string {
	for i := range record.objects {
		namespace := record.objects[i].GetNamespace()
		if namespace == "" {
			continue
		}
		if namespace != sandboxNamespace {
			return fmt.Sprintf("%s %s/%s", record.objects[i].GetKind(), namespace, record.objects[i].GetName())
		}
	}
	return ""
}

// resourceGroupOf reads one group from the pivot, answering nil when it is not
// there.
func resourceGroupOf(ctx context.Context, namespace, name string) (*appv1.ResourceGroup, error) {
	pivotClient, err := pivot()
	if err != nil {
		return nil, err
	}
	group := &appv1.ResourceGroup{}
	if err := pivotClient.Direct().Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, group); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return group, nil
}

// changeReceiptOf is the receipt one change request answers with. The phase is
// read from the record rather than inferred, because the record's status is the
// only truth about what happened to it.
func changeReceiptOf(change *appv1.ChangeRequest) agentapi.Receipt {
	phase := string(change.Status.Phase)
	if phase == "" {
		phase = string(appv1.ChangeRequestPhasePending)
	}
	return agentapi.Receipt{
		RequestID:  change.Name,
		Kind:       agentapi.RequestKindChange,
		Phase:      phase,
		WaitingOn:  agentapi.WaitingOnFor(agentapi.RequestKindChange, phase),
		NextAction: agentapi.NextActionFor(agentapi.RequestKindChange, phase),
		Message:    change.Status.Message,
	}
}

// A list hint is specific to this caller. The write endpoint still checks
// the latest authorization and ledger before recording an approval.
type changeRequestRow struct {
	appv1.ChangeRequest
	CanApprove bool `json:"canApprove"`
}

func awaitingApproval(change *appv1.ChangeRequest, user string) bool {
	if change.Status.Phase != appv1.ChangeRequestPhasePending || change.Status.Requester == "" || change.Status.Requester == user || user == "" {
		return false
	}
	for _, record := range change.Status.Approvals {
		if record.User == user {
			return false
		}
	}
	return true
}

// listChangeRequests answers the change requests the caller may read. Each
// record is authorized on its own cluster: a list that answered everything in a
// namespace would be a list of records from projects the caller may not see.
func (h *Handler) listChangeRequests(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}

	pivotClient, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	options := make([]client.ListOption, 0, 1)
	if namespace := c.Query("namespace"); namespace != "" {
		options = append(options, client.InNamespace(namespace))
	}

	list := &appv1.ChangeRequestList{}
	if err := pivotClient.Direct().List(c.Request.Context(), list, options...); err != nil {
		fail(c, http.StatusInternalServerError, "listing change requests: %s", err.Error())
		return
	}

	items := make([]changeRequestRow, 0, len(list.Items))
	byScope := map[[2]string]bool{}
	for i := range list.Items {
		change := &list.Items[i]
		cluster := change.Spec.GroupRef.Cluster
		if cluster == "" {
			continue
		}
		if err := checkReadAuthorized(c.Request.Context(), cluster, user, change.Namespace, "changerequests"); err != nil {
			continue
		}
		row := changeRequestRow{ChangeRequest: *change}
		if awaitingApproval(change, user) {
			key := [2]string{cluster, change.Namespace}
			allowed, known := byScope[key]
			if !known {
				attrs := sessionAuthorizerAttributes(user, constants.UpdateVerb, change.Namespace, "changerequests", changeRequestSubresourceApprovals)
				allowed = checkAuthorize(c.Request.Context(), cluster, user, attrs) == nil
				byScope[key] = allowed
			}
			row.CanApprove = allowed
		}
		items = append(items, row)
	}

	succeed(c, listResult{Total: len(items), Items: items})
}

// getChangeRequest answers one change request a caller may read.
func (h *Handler) getChangeRequest(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}

	change, found := readChangeRequest(c, c.Param("namespace"), c.Param("name"))
	if !found {
		return
	}
	cluster := change.Spec.GroupRef.Cluster
	if cluster == "" {
		fail(c, http.StatusConflict, "the change request names no cluster, so its RBAC cannot be found")
		return
	}
	if err := checkReadAuthorized(c.Request.Context(), cluster, user, change.Namespace, "changerequests"); err != nil {
		fail(c, http.StatusForbidden, "%s", err.Error())
		return
	}
	succeed(c, change)
}

// approveChangeRequest records one approval in the ledger.
//
// The phase is not written here: the controller advances it once enough distinct
// people have approved, so two approvals arriving at once cannot both conclude
// the request is short of one. What this writes is the record of who approved.
func (h *Handler) approveChangeRequest(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	change, found := readChangeRequest(c, c.Param("namespace"), c.Param("name"))
	if !found {
		return
	}
	if !authorizeChangeRequestAction(c, user, change, changeRequestSubresourceApprovals) {
		return
	}
	if change.Status.Phase != appv1.ChangeRequestPhasePending {
		fail(c, http.StatusConflict, "the change request is %s, and approvals are recorded while it is %s",
			change.Status.Phase, appv1.ChangeRequestPhasePending)
		return
	}
	if change.Status.Requester == "" {
		fail(c, http.StatusConflict, "the change request records no requester, so its approvals cannot be counted")
		return
	}
	if user == change.Status.Requester {
		fail(c, http.StatusForbidden, "the requester's own approval never counts for this change")
		return
	}
	for _, record := range change.Status.Approvals {
		if record.User == user {
			fail(c, http.StatusConflict, "the approval of %q is already recorded", user)
			return
		}
	}

	updated, err := mutateChangeRequestStatus(c.Request.Context(), change, func(current *appv1.ChangeRequest) {
		current.Status.Approvals = append(current.Status.Approvals, appv1.ApprovalRecord{User: user, At: metav1.Now()})
		current.Status.Message = fmt.Sprintf("approved by %s", user)
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, "recording the approval: %s", err.Error())
		return
	}
	succeedAccepted(c, receiptBody(changeReceiptOf(updated)))
}

// rejectChangeRequest records a rejection.
func (h *Handler) rejectChangeRequest(c *gin.Context) {
	h.decideChangeRequest(c, resourcegroup.EventReject, "rejected", changeRequestSubresourceApprovals)
}

// cancelChangeRequest withdraws a pending change.
func (h *Handler) cancelChangeRequest(c *gin.Context) {
	h.decideChangeRequest(c, resourcegroup.EventCancel, "withdrawn", changeRequestSubresourceCancel)
}

// decideChangeRequest applies one event that ends a pending change.
func (h *Handler) decideChangeRequest(c *gin.Context, event resourcegroup.ChangeEvent, verb, subresource string) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	change, found := readChangeRequest(c, c.Param("namespace"), c.Param("name"))
	if !found {
		return
	}
	if !authorizeChangeRequestAction(c, user, change, subresource) {
		return
	}

	reason := ""
	if event == resourcegroup.EventReject {
		var err error
		reason, err = readRejectionReason(c)
		if err != nil {
			fail(c, http.StatusBadRequest, "%s", err.Error())
			return
		}
	}

	next, err := resourcegroup.NextPhase(change.Status.Phase, event)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}

	updated, err := mutateChangeRequestStatus(c.Request.Context(), change, func(current *appv1.ChangeRequest) {
		current.Status.Phase = next
		current.Status.Message = decisionMessage(verb, user, reason)
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, "recording the decision: %s", err.Error())
		return
	}
	succeedAccepted(c, receiptBody(changeReceiptOf(updated)))
}

// landChangeRequest lands an accepted change.
//
// A Helm change is executed here, by the platform, as the person landing it:
// the executor re-reads the release, the binding and the policy, requires the
// plan digest the change was approved against, and only then performs the
// write. When the platform cannot perform it — no runner, no trusted content,
// no live session, a release that moved after approval — the answer says so and
// the record stays Accepted. A landing that was not performed is never
// recorded as performed.
//
// Every other source is a record of a decision: the person landed it through
// the channel that owns those resources, and nothing is applied here.
func (h *Handler) landChangeRequest(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	change, found := readChangeRequest(c, c.Param("namespace"), c.Param("name"))
	if !found {
		return
	}
	if !authorizeChangeRequestAction(c, user, change, changeRequestSubresourceLand) {
		return
	}
	if change.Status.LandedBy != "" {
		fail(c, http.StatusConflict, "the change was already landed by %s", change.Status.LandedBy)
		return
	}

	next, err := resourcegroup.NextPhase(change.Status.Phase, resourcegroup.EventApply)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}

	// Claim the one landing attempt before any member write. A retry or a
	// concurrent land sees the claim and never starts a second Helm execution.
	claimed, err := claimChangeLanding(c.Request.Context(), change, user)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	change = claimed

	var helmOutcome *helmLandingOutcome
	if change.Spec.Source == appv1.ChangeSourceHelm {
		landed, ok := helmLandChange(c, change, user)
		if !ok {
			// A pre-runner refusal releases the claim. A runner error may have
			// changed the member, so it keeps the claim and records that manual
			// verification is required before any retry.
			settleFailedHelmLanding(c, change, user, landed)
			return
		}
		helmOutcome = &landed
	}

	var writebackErr error
	if helmOutcome != nil {
		writebackErr = helmWriteBackBinding(c.Request.Context(), change, *helmOutcome)
	}

	updated, err := mutateChangeRequestStatusChecked(c.Request.Context(), change, func(current *appv1.ChangeRequest) error {
		if current.Status.Phase != appv1.ChangeRequestPhaseAccepted || current.Status.LandedBy != "" {
			return fmt.Errorf("the change is no longer Accepted or was already landed")
		}
		claim := meta.FindStatusCondition(current.Status.Conditions, landingConditionType)
		if claim == nil || claim.Reason != landingClaimReason || claim.Message != fmt.Sprintf("landing by %s", user) {
			return fmt.Errorf("the landing claim for %s was lost before the landing could be recorded", user)
		}

		current.Status.Phase = next
		current.Status.LandedBy = user
		message := fmt.Sprintf("landed by %s", user)
		reason := "Landed"
		conditionMessage := fmt.Sprintf("landed by %s", user)
		if helmOutcome != nil {
			message = helmOutcome.message(user)
			reason = helmOutcome.reason()
			conditionMessage = helmOutcome.condition(user)
		}
		if writebackErr != nil {
			warning := fmt.Sprintf("; Helm binding writeback failed: %s", writebackErr.Error())
			message += warning
			conditionMessage += warning
		}
		current.Status.Message = message
		meta.SetStatusCondition(&current.Status.Conditions, metav1.Condition{
			Type:               landingConditionType,
			Status:             metav1.ConditionTrue,
			Reason:             reason,
			Message:            conditionMessage,
			ObservedGeneration: current.Generation,
		})
		if helmOutcome != nil {
			if writebackErr != nil {
				meta.SetStatusCondition(&current.Status.Conditions, metav1.Condition{
					Type:               "HelmBindingSynced",
					Status:             metav1.ConditionFalse,
					Reason:             "WriteBackFailed",
					Message:            writebackErr.Error(),
					ObservedGeneration: current.Generation,
				})
			} else {
				meta.SetStatusCondition(&current.Status.Conditions, metav1.Condition{
					Type:               "HelmBindingSynced",
					Status:             metav1.ConditionTrue,
					Reason:             "BindingUpdated",
					Message:            "the resource group Helm binding was updated from the landed release",
					ObservedGeneration: current.Generation,
				})
			}
		}
		return nil
	})
	if err != nil {
		if helmOutcome == nil {
			releaseChangeLandingClaim(c.Request.Context(), change, user)
		} else {
			// The member write ran before this status write. Audit the actual
			// execution even though recording it failed, and keep the claim so
			// a retry cannot execute it a second time.
			helmSetLandingAudit(c, change, user, *helmOutcome)
		}
		fail(c, http.StatusInternalServerError, "recording the landing: %s", err.Error())
		return
	}
	if helmOutcome != nil {
		helmSetLandingAudit(c, change, user, *helmOutcome)
	} else {
		setChangeLandingAudit(c, change, user, nil)
	}
	succeedAccepted(c, receiptBody(changeReceiptOf(updated)))
}

// claimChangeLanding writes the single landing claim into the status. The
// status resourceVersion makes the claim atomic between concurrent land calls.
func claimChangeLanding(ctx context.Context, change *appv1.ChangeRequest, user string) (*appv1.ChangeRequest, error) {
	pivotClient, err := pivot()
	if err != nil {
		return nil, err
	}
	var updated *appv1.ChangeRequest
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.ChangeRequest{}
		if err := pivotClient.Direct().Get(ctx, types.NamespacedName{Namespace: change.Namespace, Name: change.Name}, current); err != nil {
			return err
		}
		if current.Status.LandedBy != "" {
			return fmt.Errorf("the change was already landed by %s", current.Status.LandedBy)
		}
		if current.Status.Phase != appv1.ChangeRequestPhaseAccepted {
			return fmt.Errorf("the change is %s, so it cannot be landed", current.Status.Phase)
		}
		if claim := meta.FindStatusCondition(current.Status.Conditions, landingConditionType); claim != nil && claim.Status != metav1.ConditionTrue {
			return fmt.Errorf("the change is already being landed or requires manual verification: %s", claim.Message)
		}
		meta.SetStatusCondition(&current.Status.Conditions, metav1.Condition{
			Type:               landingConditionType,
			Status:             metav1.ConditionFalse,
			Reason:             landingClaimReason,
			Message:            fmt.Sprintf("landing by %s", user),
			ObservedGeneration: current.Generation,
		})
		if err := pivotClient.Direct().Status().Update(ctx, current); err != nil {
			return err
		}
		updated = current
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// releaseChangeLandingClaim removes only the landing claim the named caller
// wrote, after a refusal or a failed non-Helm landing. It never rewrites a
// landed record.
func releaseChangeLandingClaim(ctx context.Context, change *appv1.ChangeRequest, user string) {
	pivotClient, err := pivot()
	if err != nil {
		return
	}
	_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.ChangeRequest{}
		if err := pivotClient.Direct().Get(ctx, types.NamespacedName{Namespace: change.Namespace, Name: change.Name}, current); err != nil {
			return err
		}
		if current.Status.LandedBy != "" {
			return nil
		}
		expected := fmt.Sprintf("landing by %s", user)
		conditions := make([]metav1.Condition, 0, len(current.Status.Conditions))
		changed := false
		for _, condition := range current.Status.Conditions {
			if condition.Type == landingConditionType && condition.Reason == landingClaimReason && condition.Message == expected {
				changed = true
				continue
			}
			conditions = append(conditions, condition)
		}
		if !changed {
			return nil
		}
		current.Status.Conditions = conditions
		return pivotClient.Direct().Status().Update(ctx, current)
	})
}

const (
	changeRequestSubresourceApprovals = "approvals"
	changeRequestSubresourceCancel    = "cancel"
	changeRequestSubresourceLand      = "land"
)

// authorizeChangeRequestAction checks the caller may perform one decision
// through its own subresource on the cluster the change request names. It is
// fail-closed: the legacy changerequests/status grant never authorizes a
// decision, so approving, cancelling and landing remain separate duties.
func authorizeChangeRequestAction(c *gin.Context, user string, change *appv1.ChangeRequest, subresource string) bool {
	cluster := change.Spec.GroupRef.Cluster
	if cluster == "" {
		fail(c, http.StatusConflict, "the change request names no cluster, so its RBAC cannot be found")
		return false
	}
	return authorizeNow(c, cluster, user, constants.UpdateVerb, change.Namespace, "changerequests", subresource)
}

// changeRequestReadAttributes is the authorization question a read asks:
// whether the caller may read change requests in the namespace they live in.
func checkReadAuthorized(ctx context.Context, cluster, user, namespace, resource string) error {
	attrs := &authorizer.AttributesRecord{
		User:            &userinfo.DefaultInfo{Name: user},
		Verb:            constants.GetVerb,
		Namespace:       namespace,
		APIGroup:        appGroupVersion.Group,
		APIVersion:      appGroupVersion.Version,
		Resource:        resource,
		ResourceRequest: true,
	}
	return checkAuthorize(ctx, cluster, user, attrs)
}

// mutateChangeRequestStatus reads the record again inside a retry and writes its
// status, so two decisions racing cannot overwrite each other's ledger.
func mutateChangeRequestStatus(ctx context.Context, change *appv1.ChangeRequest, mutate func(*appv1.ChangeRequest)) (*appv1.ChangeRequest, error) {
	return mutateChangeRequestStatusChecked(ctx, change, func(current *appv1.ChangeRequest) error {
		mutate(current)
		return nil
	})
}

// mutateChangeRequestStatusChecked is mutateChangeRequestStatus with a
// precondition: a mutation that decides the current object may no longer be
// changed returns an error instead of overwriting the newer ledger.
func mutateChangeRequestStatusChecked(ctx context.Context, change *appv1.ChangeRequest, mutate func(*appv1.ChangeRequest) error) (*appv1.ChangeRequest, error) {
	pivotClient, err := pivot()
	if err != nil {
		return nil, err
	}
	var updated *appv1.ChangeRequest
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.ChangeRequest{}
		if err := pivotClient.Direct().Get(ctx, types.NamespacedName{Namespace: change.Namespace, Name: change.Name}, current); err != nil {
			return err
		}
		if err := mutate(current); err != nil {
			return err
		}
		if err := pivotClient.Direct().Status().Update(ctx, current); err != nil {
			return err
		}
		updated = current
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// readChangeRequest reads one change request and answers the request when it is
// not there.
func readChangeRequest(c *gin.Context, namespace, name string) (*appv1.ChangeRequest, bool) {
	pivotClient, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}
	change := &appv1.ChangeRequest{}
	if err := pivotClient.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: namespace, Name: name}, change); err != nil {
		failNotFound(c, "change request", err)
		return nil, false
	}
	return change, true
}

// proposeNonSandboxChange records a Helm, session-generated or manual change.
// It never writes a member object: it validates the evidence the source
// supplied, checks every target is inside the session's scope, freezes the
// platform change-approval count and leaves the record for a person.
func proposeNonSandboxChange(c *gin.Context, session appv1.AgentSession, body proposeRequestBody, source appv1.ChangeSource) {
	if body.Evidence == nil {
		fail(c, http.StatusBadRequest, "a %s change needs its validation evidence", source)
		return
	}
	evidence := body.Evidence.DeepCopy()
	if evidence.Source == "" {
		evidence.Source = source
	}
	if evidence.Source != source {
		fail(c, http.StatusBadRequest, "the evidence names source %q, and the proposal names %q", evidence.Source, source)
		return
	}
	switch source {
	case appv1.ChangeSourceHelm:
		if evidence.Helm == nil {
			fail(c, http.StatusBadRequest, "a Helm change needs its rendered revision evidence")
			return
		}
	case appv1.ChangeSourceSession:
		if evidence.ChangeRef == nil {
			fail(c, http.StatusBadRequest, "a session change needs the trusted content reference it was validated against")
			return
		}
		if len(body.Targets) == 0 {
			fail(c, http.StatusBadRequest, "a session change needs its complete target set")
			return
		}
	case appv1.ChangeSourceManual:
		if len(body.Targets) == 0 {
			fail(c, http.StatusBadRequest, "a manual change needs its complete target set")
			return
		}
	default:
		fail(c, http.StatusBadRequest, "the change source %q is not a non-sandbox source", source)
		return
	}

	scopeTargets := changeTargetsForScope(evidence, body.Targets)
	if len(scopeTargets) == 0 {
		fail(c, http.StatusBadRequest, "the change names no object it would touch")
		return
	}
	for _, target := range scopeTargets {
		reason, err := changeTargetScopeRefusal(c.Request.Context(), &session, target)
		if err != nil {
			fail(c, http.StatusInternalServerError, "reading the target scope: %s", err.Error())
			return
		}
		if reason != "" {
			fail(c, http.StatusForbidden, "%s", reason)
			return
		}
	}

	recordTargets := body.Targets
	if len(recordTargets) == 0 {
		recordTargets = scopeTargets
	}
	verdict := resourcegroup.ValidateEvidence(resourcegroup.EvidenceOfChange(*evidence, recordTargets))
	if !verdict.MayLand {
		fail(c, http.StatusBadRequest, "%s", verdict.Reason)
		return
	}

	environment, err := changeEnvironmentForTargets(c.Request.Context(), scopeTargets)
	if err != nil {
		fail(c, http.StatusInternalServerError, "resolving the change environment: %s", err.Error())
		return
	}
	changePolicy, err := loadChangeApprovalPolicy(c.Request.Context())
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	approval := resourcegroup.ChangeApprovalFor(environment, changePolicy)

	contentDigest := evidence.Digest
	if contentDigest == "" && evidence.Helm != nil {
		contentDigest = evidence.Helm.Digest
	}
	argsDigest, err := agentapi.ArgsDigest(struct {
		Summary  string               `json:"summary"`
		Source   appv1.ChangeSource   `json:"source"`
		Targets  []appv1.ChangeTarget `json:"targets"`
		Digest   string               `json:"digest"`
		Evidence *appv1.Evidence      `json:"evidence"`
	}{Summary: body.Summary, Source: source, Targets: recordTargets, Digest: contentDigest, Evidence: evidence})
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	name, err := agentapi.RequestName(constants.RequestIDPrefixChange, string(session.UID), body.IdempotencyKey)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	change := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: session.Namespace,
			Labels:    map[string]string{constants.LabelSessionUID: string(session.UID)},
		},
		Spec: appv1.ChangeRequestSpec{
			GroupRef:       session.Spec.GroupRef,
			SessionRef:     appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
			Source:         source,
			Environment:    environment,
			Targets:        recordTargets,
			Summary:        body.Summary,
			Evidence:       *evidence,
			IdempotencyKey: body.IdempotencyKey,
			ArgsDigest:     argsDigest,
		},
		Status: appv1.ChangeRequestStatus{
			Phase:             appv1.ChangeRequestPhasePending,
			Requester:         session.Spec.Owner.User,
			RequiredApprovers: approval.Approvers,
			ApprovalSnapshot:  resourcegroup.ChangeApprovalSnapshot(changePolicy, environment, contentDigest, time.Now()),
			Message:           "waiting for people to approve it",
		},
	}

	pivotClient, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := pivotClient.Direct().Create(c.Request.Context(), change); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			fail(c, http.StatusInternalServerError, "creating the change request: %s", err.Error())
			return
		}
		existing := &appv1.ChangeRequest{}
		if getErr := pivotClient.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: change.Namespace, Name: change.Name}, existing); getErr != nil {
			fail(c, http.StatusInternalServerError, "reading the recorded change request: %s", getErr.Error())
			return
		}
		if !agentapi.SameSubmission(existing.Spec.ArgsDigest, argsDigest) {
			fail(c, http.StatusConflict, "the idempotency key %q was already used for a different change", body.IdempotencyKey)
			return
		}
		succeed(c, receiptBody(changeReceiptOf(existing)))
		return
	}
	succeedAccepted(c, receiptBody(changeReceiptOf(change)))
}

func changeTargetsFromObjects(record *recordedChangeSet, cluster string) []appv1.ChangeTarget {
	if record == nil {
		return nil
	}
	targets := make([]appv1.ChangeTarget, 0, len(record.objects))
	for i := range record.objects {
		object := &record.objects[i]
		targets = append(targets, appv1.ChangeTarget{
			Cluster:    cluster,
			APIVersion: object.GetAPIVersion(),
			Kind:       object.GetKind(),
			Namespace:  object.GetNamespace(),
			Name:       object.GetName(),
			UID:        string(object.GetUID()),
			Operation:  appv1.ChangeTargetUpdate,
		})
	}
	return targets
}

func changeTargetsForScope(evidence *appv1.Evidence, targets []appv1.ChangeTarget) []appv1.ChangeTarget {
	out := make([]appv1.ChangeTarget, 0, len(targets))
	seen := map[string]bool{}
	add := func(target appv1.ChangeTarget) {
		key := target.Cluster + "\x00" + target.APIVersion + "\x00" + target.Kind + "\x00" + target.Namespace + "\x00" + target.Name + "\x00" + target.UID
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, target)
	}
	for _, target := range targets {
		add(target)
	}
	if evidence != nil && evidence.Helm != nil {
		for _, list := range [][]appv1.ChangeTarget{
			evidence.Helm.Current, evidence.Helm.Desired, evidence.Helm.Added,
			evidence.Helm.Modified, evidence.Helm.Removed, evidence.Helm.Hooks,
		} {
			for _, target := range list {
				add(target)
			}
		}
	}
	return out
}

func changeTargetScopeRefusal(ctx context.Context, session *appv1.AgentSession, target appv1.ChangeTarget) (string, error) {
	if target.Cluster == "" {
		return "the change target names no cluster", nil
	}
	if target.Namespace == "" {
		return fmt.Sprintf("the cluster-scoped target %s %s is not supported by a session-scoped change", target.Kind, target.Name), nil
	}
	targetScope, err := memberScope(ctx, target.Cluster, target.Namespace)
	if err != nil {
		return "", err
	}
	scope, _ := session.EffectiveScope()
	if scope.Ref.Cluster != "" && target.Cluster != scope.Ref.Cluster {
		return fmt.Sprintf("the target %s %s/%s is outside the session's cluster %q", target.Kind, target.Namespace, target.Name, scope.Ref.Cluster), nil
	}
	switch scope.Kind {
	case appv1.SessionScopeKindResourceGroup:
		groupScope, err := memberScope(ctx, target.Cluster, scope.Ref.Namespace)
		if err != nil {
			return "", err
		}
		if err := sameModificationBoundary(groupScope, targetScope); err != nil {
			return err.Error(), nil
		}
		group, err := resourceGroupOf(ctx, scope.Ref.Namespace, scope.Ref.Name)
		if err != nil {
			return "", err
		}
		if group != nil {
			if scope.Ref.UID != "" && string(group.UID) != scope.Ref.UID {
				return "the session's resource group was replaced", nil
			}
			if refused, kind, err := scopeKindRefusal(group, target.APIVersion, target.Kind); err != nil {
				return "", err
			} else if refused {
				return fmt.Sprintf("the group's kind policy does not allow %s", kind), nil
			}
			impact := ModificationImpact{
				Cluster: target.Cluster, APIVersion: target.APIVersion, Kind: target.Kind,
				Namespace: target.Namespace, Name: target.Name, UID: target.UID,
			}
			if reason := groupScopeRefusal(group, impact); reason != "" {
				return reason, nil
			}
		}
	case appv1.SessionScopeKindTenant:
		if targetScope.PlatformOwned || targetScope.Tenant != scope.Ref.Name {
			return fmt.Sprintf("the target %s %s/%s is outside the session's tenant %q", target.Kind, target.Namespace, target.Name, scope.Ref.Name), nil
		}
	case appv1.SessionScopeKindProject:
		if targetScope.PlatformOwned || targetScope.Project != scope.Ref.Name {
			return fmt.Sprintf("the target %s %s/%s is outside the session's project %q", target.Kind, target.Namespace, target.Name, scope.Ref.Name), nil
		}
	default:
		return fmt.Sprintf("the session scope kind %q is not one the platform knows", scope.Kind), nil
	}
	impact := ModificationImpact{
		Cluster: target.Cluster, APIVersion: target.APIVersion, Kind: target.Kind,
		Namespace: target.Namespace, Name: target.Name, UID: target.UID,
	}
	if reason := sessionSelectionRefusal(session, impact); reason != "" {
		return reason, nil
	}
	return "", nil
}

func changeEnvironmentForTargets(ctx context.Context, targets []appv1.ChangeTarget) (appv1.Environment, error) {
	environment := appv1.Environment("")
	for _, target := range targets {
		if target.Namespace == "" {
			continue
		}
		namespace, err := readMemberNamespace(ctx, target.Cluster, target.Namespace)
		if err != nil {
			return "", err
		}
		scope, err := scopeOfMemberNamespace(namespace)
		if err != nil {
			return "", err
		}
		derived := modificationEnvironment(ctx, target.Cluster, target.Namespace, namespace.Labels, scope)
		environment = stricterEnvironment(environment, derived)
	}
	if environment == "" {
		environment = appv1.EnvironmentProd
	}
	return environment, nil
}

func stricterEnvironment(a, b appv1.Environment) appv1.Environment {
	rank := func(environment appv1.Environment) int {
		switch environment {
		case appv1.EnvironmentDev:
			return 0
		case appv1.EnvironmentStaging:
			return 1
		default:
			return 2
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}
