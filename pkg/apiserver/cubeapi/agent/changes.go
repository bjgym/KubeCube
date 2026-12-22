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
	if body.ChangeSet == "" || body.IdempotencyKey == "" {
		fail(c, http.StatusBadRequest, "a change needs the change set its evidence was gathered for and an idempotency key")
		return
	}

	cluster := session.Spec.GroupRef.Cluster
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

	approval := resourcegroup.ApprovalFor(group.Status.Environment)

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
			GroupRef:   session.Spec.GroupRef,
			SessionRef: appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: sessionUID},
			Summary:    body.Summary,
			ChangeSet: appv1.ChangeSet{
				Namespace:    namespace,
				ConfigMapRef: body.ChangeSet,
				Digest:       evidence.Digest,
				SandboxUID:   evidence.SandboxUID,
			},
			Evidence: appv1.Evidence{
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

	items := make([]appv1.ChangeRequest, 0, len(list.Items))
	for i := range list.Items {
		change := &list.Items[i]
		cluster := change.Spec.GroupRef.Cluster
		if cluster == "" {
			continue
		}
		if err := checkReadAuthorized(c.Request.Context(), cluster, user, change.Namespace, "changerequests"); err != nil {
			continue
		}
		items = append(items, *change)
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
	if !authorizeChangeRequestWrite(c, user, change) {
		return
	}
	if change.Status.Phase != appv1.ChangeRequestPhasePending {
		fail(c, http.StatusConflict, "the change request is %s, and approvals are recorded while it is %s",
			change.Status.Phase, appv1.ChangeRequestPhasePending)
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
	h.decideChangeRequest(c, resourcegroup.EventReject, "rejected")
}

// cancelChangeRequest withdraws a pending change.
func (h *Handler) cancelChangeRequest(c *gin.Context) {
	h.decideChangeRequest(c, resourcegroup.EventCancel, "withdrawn")
}

// decideChangeRequest applies one event that ends a pending change.
func (h *Handler) decideChangeRequest(c *gin.Context, event resourcegroup.ChangeEvent, verb string) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	change, found := readChangeRequest(c, c.Param("namespace"), c.Param("name"))
	if !found {
		return
	}
	if !authorizeChangeRequestWrite(c, user, change) {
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

// landChangeRequest records that a person landed an accepted change through the
// channel that owns the resources.
//
// Nothing is applied here. The change request is a record of a decision, and a
// platform that wrote production objects would be a second write path nobody
// reviewed.
func (h *Handler) landChangeRequest(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	change, found := readChangeRequest(c, c.Param("namespace"), c.Param("name"))
	if !found {
		return
	}
	if !authorizeChangeRequestWrite(c, user, change) {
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

	updated, err := mutateChangeRequestStatus(c.Request.Context(), change, func(current *appv1.ChangeRequest) {
		current.Status.Phase = next
		current.Status.LandedBy = user
		current.Status.Message = fmt.Sprintf("landed by %s", user)
		meta.SetStatusCondition(&current.Status.Conditions, metav1.Condition{
			Type:               "Landed",
			Status:             metav1.ConditionTrue,
			Reason:             "LandedByPerson",
			Message:            fmt.Sprintf("%s recorded landing this change through the channel that owns the resources", user),
			ObservedGeneration: current.Generation,
		})
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, "recording the landing: %s", err.Error())
		return
	}
	succeedAccepted(c, receiptBody(changeReceiptOf(updated)))
}

// authorizeChangeRequestWrite checks the caller may write a change request's
// status on the cluster its group names.
func authorizeChangeRequestWrite(c *gin.Context, user string, change *appv1.ChangeRequest) bool {
	cluster := change.Spec.GroupRef.Cluster
	if cluster == "" {
		fail(c, http.StatusConflict, "the change request names no cluster, so its RBAC cannot be found")
		return false
	}
	return authorizeNow(c, cluster, user, constants.UpdateVerb, change.Namespace, "changerequests", "status")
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
	pivotClient, err := pivot()
	if err != nil {
		return nil, err
	}
	current := &appv1.ChangeRequest{}
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := pivotClient.Direct().Get(ctx, types.NamespacedName{Namespace: change.Namespace, Name: change.Name}, current); err != nil {
			return err
		}
		mutate(current)
		return pivotClient.Direct().Status().Update(ctx, current)
	})
	if err != nil {
		return nil, err
	}
	return current, nil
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
