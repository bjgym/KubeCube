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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	maxDecisionMessageRunes = 500
	executionCallTimeout    = 20 * time.Second
)

type modificationFailure struct {
	code    int
	message string
}

func (e *modificationFailure) Error() string { return e.message }

func modFail(code int, format string, args ...interface{}) error {
	return &modificationFailure{code: code, message: fmt.Sprintf(format, args...)}
}

func writeModificationError(c *gin.Context, err error) {
	var failure *modificationFailure
	if errors.As(err, &failure) {
		fail(c, failure.code, "%s", failure.message)
		return
	}
	if apierrors.IsNotFound(err) {
		fail(c, http.StatusNotFound, "the modification request was not found")
		return
	}
	if apierrors.IsConflict(err) {
		fail(c, http.StatusConflict, "the modification request changed concurrently; refresh and try again")
		return
	}
	fail(c, http.StatusInternalServerError, "%s", err.Error())
}

// mutateModificationRequest performs one server-owned status transition with
// optimistic concurrency. A final approval and its Executing claim are one
// status update, so two final approvers can never both claim the execution.
func mutateModificationRequest(ctx context.Context, caller, namespace, name string, mutate func(*appv1.ModificationRequest) (bool, error)) (*appv1.ModificationRequest, bool, error) {
	cli, err := pivot()
	if err != nil {
		return nil, false, err
	}
	var updated *appv1.ModificationRequest
	claimed := false
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.ModificationRequest{}
		if err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, current); err != nil {
			return err
		}
		if !modificationCanView(ctx, caller, current) {
			return modFail(http.StatusForbidden, "the modification request is private")
		}
		claim, err := mutate(current)
		if err != nil {
			return err
		}
		if err := cli.Direct().Status().Update(ctx, current); err != nil {
			return err
		}
		updated = current.DeepCopy()
		claimed = claim
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return updated, claimed, nil
}

func expireModificationIfDue(request *appv1.ModificationRequest) bool {
	if request.Status.DecisionDeadline == nil {
		return false
	}
	if time.Now().Before(request.Status.DecisionDeadline.Time) {
		return false
	}
	if request.Status.Phase != appv1.ModificationRequestPhasePendingUser && request.Status.Phase != appv1.ModificationRequestPhasePendingAuthority {
		return false
	}
	request.Status.Phase = appv1.ModificationRequestPhaseTimedOut
	request.Status.Message = "the decision deadline passed before the required approvals were reached"
	request.Status.Execution = nil
	return true
}

func isTerminalModificationPhase(phase appv1.ModificationRequestPhase) bool {
	switch phase {
	case appv1.ModificationRequestPhasePendingUser, appv1.ModificationRequestPhasePendingAuthority, appv1.ModificationRequestPhaseExecuting:
		return false
	default:
		return true
	}
}

func claimModificationExecution(request *appv1.ModificationRequest, executor string, now metav1.Time) {
	request.Status.Phase = appv1.ModificationRequestPhaseExecuting
	request.Status.Execution = &appv1.ModificationExecution{
		AttemptUID: uuid.New().String(),
		Executor:   executor,
		StartedAt:  &now,
	}
	request.Status.Message = "the final approval claimed the one execution attempt"
}

func decodeDecisionBody(c *gin.Context, into interface{}, allowEmpty bool) error {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 16<<10))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("the request carries no body")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	return nil
}

func validateDecisionMessage(message string) error {
	if len([]rune(message)) > maxDecisionMessageRunes {
		return fmt.Errorf("the message is longer than %d characters", maxDecisionMessageRunes)
	}
	return nil
}

type consentBody struct {
	Decision appv1.ConsentDecision `json:"decision"`
	Message  string                `json:"message"`
	Escalate bool                  `json:"escalate"`
}

func (h *Handler) consentModificationRequest(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	body := &consentBody{}
	if err := decodeDecisionBody(c, body, false); err != nil {
		fail(c, http.StatusBadRequest, "the consent decision could not be read: %s", err.Error())
		return
	}
	if body.Escalate && body.Decision != appv1.ConsentDecisionApprove {
		fail(c, http.StatusBadRequest, "only an approving owner may request administrator review")
		return
	}
	if body.Decision != appv1.ConsentDecisionApprove && body.Decision != appv1.ConsentDecisionReject {
		fail(c, http.StatusBadRequest, "decision must be approve or reject")
		return
	}
	if err := validateDecisionMessage(body.Message); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	ctx := c.Request.Context()
	request, claimed, err := mutateModificationRequest(ctx, caller, namespace, name, func(req *appv1.ModificationRequest) (bool, error) {
		if expireModificationIfDue(req) {
			return false, nil
		}
		if req.Status.Phase != appv1.ModificationRequestPhasePendingUser {
			return false, modFail(http.StatusConflict, "the request is %s; owner consent is only accepted while PendingUser", req.Status.Phase)
		}
		if req.Status.Owner == "" || req.Status.Owner != caller {
			return false, modFail(http.StatusForbidden, "only the session owner may consent to this request")
		}
		if req.Status.Consent != nil {
			return false, modFail(http.StatusConflict, "the owner consent is already recorded")
		}
		now := metav1.Now()
		if body.Decision == appv1.ConsentDecisionReject {
			req.Status.Consent = &appv1.ConsentRecord{User: caller, Decision: appv1.ConsentDecisionReject, At: now, Digest: req.Spec.RequestDigest, Message: body.Message}
			req.Status.Phase = appv1.ModificationRequestPhaseRejected
			req.Status.Message = body.Message
			if req.Status.Message == "" {
				req.Status.Message = "the session owner rejected the modification request"
			}
			return false, nil
		}
		// A stale browser must never turn a private consent into disclosure or
		// turn a request to ask an administrator into an immediate write.
		if req.Status.RequiredAuthorityApprovers != 1 {
			return false, modFail(http.StatusConflict, "withdraw and resubmit this request under the current approval policy")
		}
		allowed, err := requestTargetRBAC(ctx, req, caller)
		if err != nil {
			return false, modFail(http.StatusServiceUnavailable, "the target RBAC could not be checked: %s", err.Error())
		}
		if allowed == body.Escalate {
			return false, modFail(http.StatusConflict, "refresh the request and explicitly choose the action matching your current target permissions")
		}
		req.Status.Consent = &appv1.ConsentRecord{User: caller, Decision: appv1.ConsentDecisionApprove, At: now, Digest: req.Spec.RequestDigest, Message: body.Message}
		if allowed {
			req.Status.Approvals = append(req.Status.Approvals, appv1.ApprovalRecord{User: caller, At: now, Digest: req.Spec.RequestDigest})
			claimModificationExecution(req, caller, now)
			return true, nil
		}
		if _, err := reviewedModificationObject(ctx, req); err != nil {
			return false, modFail(http.StatusConflict, "the operation cannot be sent for review: %s", err.Error())
		}
		req.Status.Phase = appv1.ModificationRequestPhasePendingAuthority
		req.Status.Message = "the session owner requested approval by a target administrator"
		req.Status.Escalation = &appv1.EscalationRecord{Reason: modification.OwnerRequested, At: now}
		return false, nil
	})
	if err != nil {
		h.auditModificationDecisionRefusal(c, audit.ConsentModificationRequest, namespace, name, caller, "decision", err)
		writeModificationError(c, err)
		return
	}
	h.afterModificationDecision(c, caller, request, claimed, audit.ConsentModificationRequest)
}

func (h *Handler) approveModificationRequest(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	ctx := c.Request.Context()
	request, claimed, err := mutateModificationRequest(ctx, caller, namespace, name, func(req *appv1.ModificationRequest) (bool, error) {
		if expireModificationIfDue(req) {
			return false, nil
		}
		if req.Status.Phase != appv1.ModificationRequestPhasePendingAuthority {
			if req.Status.Phase == appv1.ModificationRequestPhasePendingUser {
				return false, modFail(http.StatusConflict, "the session owner has not consented; an authority may not approve before that")
			}
			return false, modFail(http.StatusConflict, "the request is %s and cannot be approved", req.Status.Phase)
		}
		if req.Status.Owner == caller || !ownerRequestedAuthority(req) {
			return false, modFail(http.StatusForbidden, "a separate target administrator must be explicitly requested by the owner")
		}
		for _, approval := range req.Status.Approvals {
			if approval.User == caller {
				return false, modFail(http.StatusConflict, "you have already approved this request")
			}
		}
		now := metav1.Now()
		req.Status.Approvals = append(req.Status.Approvals, appv1.ApprovalRecord{User: caller, At: now, Digest: req.Spec.RequestDigest})
		if len(req.Status.Approvals) >= req.Status.RequiredAuthorityApprovers {
			claimModificationExecution(req, caller, now)
			return true, nil
		}
		remaining := req.Status.RequiredAuthorityApprovers - len(req.Status.Approvals)
		req.Status.Message = fmt.Sprintf("approval recorded; %d more distinct authority approver(s) required", remaining)
		return false, nil
	})
	if err != nil {
		h.auditModificationDecisionRefusal(c, audit.ApproveModificationRequest, namespace, name, caller, "decision", err)
		writeModificationError(c, err)
		return
	}
	h.afterModificationDecision(c, caller, request, claimed, audit.ApproveModificationRequest)
}

func (h *Handler) rejectModificationRequest(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	body := &struct {
		Message string `json:"message"`
	}{}
	if err := decodeDecisionBody(c, body, true); err != nil {
		fail(c, http.StatusBadRequest, "the rejection could not be read: %s", err.Error())
		return
	}
	if err := validateDecisionMessage(body.Message); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	ctx := c.Request.Context()
	request, claimed, err := mutateModificationRequest(ctx, caller, namespace, name, func(req *appv1.ModificationRequest) (bool, error) {
		if expireModificationIfDue(req) {
			return false, nil
		}
		if req.Status.Phase == appv1.ModificationRequestPhasePendingUser {
			if req.Status.Owner != caller {
				return false, modFail(http.StatusForbidden, "only the session owner may reject before authority approval")
			}
			now := metav1.Now()
			req.Status.Consent = &appv1.ConsentRecord{User: caller, Decision: appv1.ConsentDecisionReject, At: now, Digest: req.Spec.RequestDigest, Message: body.Message}
			req.Status.Phase = appv1.ModificationRequestPhaseRejected
			req.Status.Message = body.Message
			if req.Status.Message == "" {
				req.Status.Message = "the session owner rejected the modification request"
			}
			return false, nil
		}
		if req.Status.Phase != appv1.ModificationRequestPhasePendingAuthority {
			return false, modFail(http.StatusConflict, "the request is %s and cannot be rejected now", req.Status.Phase)
		}
		if req.Status.Owner == caller || !ownerRequestedAuthority(req) {
			return false, modFail(http.StatusForbidden, "only the requested target administrator may reject an escalated request")
		}
		if userAlreadyInApprovals(req, caller) {
			return false, modFail(http.StatusConflict, "you have already approved this request and cannot now reject it")
		}
		req.Status.Phase = appv1.ModificationRequestPhaseRejected
		req.Status.Message = body.Message
		if req.Status.Message == "" {
			req.Status.Message = "a target authority rejected the modification request"
		}
		return false, nil
	})
	if err != nil {
		h.auditModificationDecisionRefusal(c, audit.RejectModificationRequest, namespace, name, caller, "decision", err)
		writeModificationError(c, err)
		return
	}
	h.afterModificationDecision(c, caller, request, claimed, audit.RejectModificationRequest)
}

func (h *Handler) cancelModificationRequest(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	body := &struct {
		Message string `json:"message"`
	}{}
	if err := decodeDecisionBody(c, body, true); err != nil {
		fail(c, http.StatusBadRequest, "the cancellation could not be read: %s", err.Error())
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	ctx := c.Request.Context()
	request, _, err := mutateModificationRequest(ctx, caller, namespace, name, func(req *appv1.ModificationRequest) (bool, error) {
		if expireModificationIfDue(req) {
			return false, nil
		}
		if req.Status.Phase != appv1.ModificationRequestPhasePendingUser && req.Status.Phase != appv1.ModificationRequestPhasePendingAuthority {
			return false, modFail(http.StatusConflict, "the request is %s and cannot be cancelled", req.Status.Phase)
		}
		allowed := req.Status.Owner == caller || (req.Status.Phase == appv1.ModificationRequestPhasePendingAuthority &&
			ownerRequestedAuthority(req) && !userAlreadyInApprovals(req, caller))
		if !allowed {
			return false, modFail(http.StatusForbidden, "only the session owner or an eligible target authority may cancel this request")
		}
		req.Status.Phase = appv1.ModificationRequestPhaseCancelled
		req.Status.Message = body.Message
		if req.Status.Message == "" {
			req.Status.Message = "the modification request was withdrawn before execution"
		}
		return false, nil
	})
	if err != nil {
		h.auditModificationDecisionRefusal(c, audit.CancelModificationRequest, namespace, name, caller, "decision", err)
		writeModificationError(c, err)
		return
	}
	h.afterModificationDecision(c, caller, request, false, audit.CancelModificationRequest)
}

func (h *Handler) afterModificationDecision(c *gin.Context, caller string, request *appv1.ModificationRequest, claimed bool, event *audit.EventInfo) {
	if request == nil {
		fail(c, http.StatusInternalServerError, "the modification request was not read back")
		return
	}
	// The waiting handler retains the original arguments and owns execution.
	if claimed && modification.IsDirectTool(request.Spec.Operation.Tool) {
		requestregistry.Notify(request.Name)
		claimed = false
	}
	if claimed {
		result := executeModificationRequest(request)
		finished, err := finishModificationExecution(request, result)
		if err != nil {
			clog.Warn("modification request %s/%s: recording execution result: %v", request.Namespace, request.Name, err)
		} else if finished != nil {
			request = finished
		}
		requestregistry.Notify(request.Name)
	}
	if request.Name == "" {
		return
	}
	current, err := h.getModificationRequestFor(c.Request.Context(), request.Namespace, request.Name)
	if err != nil {
		writeModificationError(c, err)
		return
	}
	view, visible := modificationViewOf(c.Request.Context(), caller, current)
	if !visible {
		fail(c, http.StatusForbidden, "you have no relation to this modification request")
		return
	}
	// One record per accepted decision, and one for a final approval plus its
	// execution. A refused decision is recorded where mutate returned its error.
	h.auditModificationDecision(c, event, caller, current, claimed)
	succeed(c, view)
}

func finishModificationExecution(request *appv1.ModificationRequest, result modificationExecutionResult) (*appv1.ModificationRequest, error) {
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	var finished *appv1.ModificationRequest
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.ModificationRequest{}
		if err := cli.Direct().Get(context.Background(), types.NamespacedName{Namespace: request.Namespace, Name: request.Name}, current); err != nil {
			return err
		}
		if current.Status.Phase != appv1.ModificationRequestPhaseExecuting || current.Status.Execution == nil ||
			current.Status.Execution.AttemptUID != result.AttemptUID {
			return fmt.Errorf("execution attempt %s no longer owns the request", result.AttemptUID)
		}
		now := metav1.Now()
		current.Status.Phase = result.Phase
		current.Status.Execution.FinishedAt = &now
		outcome := result.Outcome
		current.Status.Execution.Outcome = outcome
		current.Status.Execution.Message = result.Message
		current.Status.Execution.MemberRequestUID = result.MemberRequestUID
		current.Status.Message = result.Message
		if err := cli.Direct().Status().Update(context.Background(), current); err != nil {
			return err
		}
		finished = current.DeepCopy()
		return nil
	})
	return finished, err
}

type modificationExecutionResult struct {
	AttemptUID       string
	Phase            appv1.ModificationRequestPhase
	Outcome          appv1.ModificationExecutionOutcome
	Message          string
	MemberRequestUID string
}

func executeModificationRequest(request *appv1.ModificationRequest) modificationExecutionResult {
	result := modificationExecutionResult{
		Phase:   appv1.ModificationRequestPhaseFailed,
		Outcome: appv1.ModificationExecutionOutcomeFailed,
	}
	if request.Status.Execution == nil {
		result.Message = "the execution attempt has no claim record"
		return result
	}
	result.AttemptUID = request.Status.Execution.AttemptUID
	executor := request.Status.Execution.Executor
	ctx, cancel := context.WithTimeout(context.Background(), executionCallTimeout)
	defer cancel()

	target := request.Spec.Target
	var object *unstructured.Unstructured
	var err error
	if request.Status.DefaultApproval == nil {
		if executor != request.Status.Owner {
			scope, err := targetScopeOfRequest(ctx, request)
			if err != nil || !ownerRequestedAuthority(request) || !governsModificationTarget(callerUser(ctx, executor), scope) {
				result.Message = "the requested administrator no longer governs this target"
				return result
			}
		} else if request.Status.Escalation != nil {
			result.Message = "the owner cannot act as the requested administrator"
			return result
		}
		object, err = reviewedModificationObject(ctx, request)
		if err != nil {
			result.Message = "TARGET_CHANGED: " + err.Error()
			return result
		}
	} else if request.Spec.Operation.Tool == appv1.ToolRequestCreateDeployment {
		ns, nsErr := readMemberNamespace(ctx, target.Cluster, target.Namespace)
		if nsErr != nil {
			result.Message = "TARGET_CHANGED: reading the target namespace before execution failed: " + nsErr.Error()
			return result
		}
		object, err = resolveRequestObject(ctx, request.Spec.Operation, &target, ns.UID)
		if err != nil {
			result.Message = "TARGET_CHANGED: " + err.Error()
			return result
		}
	} else {
		object, err = resolveModificationTarget(ctx, target.Cluster, &target)
		if err != nil {
			if apierrors.IsNotFound(err) {
				result.Message = "TARGET_CHANGED: the target object no longer exists"
			} else {
				result.Message = "TARGET_CHANGED: reading the target before execution failed: " + err.Error()
			}
			return result
		}
		if string(object.GetUID()) != target.UID || object.GetResourceVersion() != target.ResourceVersion {
			result.Message = "TARGET_CHANGED: the target UID or resourceVersion no longer matches the approved request"
			return result
		}
	}
	if request.Status.DefaultApproval != nil && request.Spec.GroupRef.UID != "" {
		memberOfGroup, err := objectIsGroupMember(ctx, target.Cluster, request.Spec.GroupRef.UID, object)
		if err != nil {
			result.Message = "TARGET_CHANGED: checking the default-approved target's group membership failed: " + err.Error()
			return result
		}
		if !memberOfGroup {
			result.Message = "TARGET_CHANGED: the default-approved target is no longer a declared member of the request's resource group"
			return result
		}
	}
	if refused, kind, err := requestGroupKindRefusal(ctx, request.Spec.GroupRef, target.APIVersion, target.Kind); err != nil {
		result.Message = "TARGET_CHANGED: reading the group's kind policy before execution failed: " + err.Error()
		return result
	} else if refused {
		result.Message = "TARGET_CHANGED: the group's kind policy no longer allows " + kind
		return result
	}
	if ref := request.Spec.SessionRef; ref.UID != "" {
		live := &appv1.AgentSession{}
		cli, err := pivot()
		if err != nil || cli.Direct().Get(ctx, clientKey(ref.Namespace, ref.Name), live) != nil ||
			string(live.UID) != ref.UID || live.DeletionTimestamp != nil {
			result.Message = "the requesting session is no longer available"
			return result
		}
		if live.Spec.Permissions != nil {
			allowed, _ := modification.SessionPermissionForRequest(live.Spec.Permissions, request)
			if !allowed || live.Status.Phase != appv1.SessionPhaseReady || (live.Status.ExpiresAt != nil && time.Now().After(live.Status.ExpiresAt.Time)) {
				result.Message = "the session no longer permits this operation"
				return result
			}
		}
	}
	allowed, err := requestTargetRBAC(ctx, request, executor)
	if err != nil {
		result.Message = "live executor RBAC could not be checked: " + err.Error()
		return result
	}
	if !allowed {
		if request.Status.DefaultApproval != nil {
			result.Message = "the default approval's session owner no longer holds live modification RBAC for this operation"
		} else {
			result.Message = "the final approver no longer holds live modification RBAC for this operation"
		}
		return result
	}

	access, err := memberAccessFor(target.Cluster, executor, "")
	if err != nil {
		result.Message = "building the member executor client: " + err.Error()
		return result
	}
	gvr, err := modification.ResourceForKind(target.Kind)
	if err != nil {
		result.Message = err.Error()
		return result
	}
	result.MemberRequestUID = uuid.New().String()

	if request.Spec.Operation.Tool == appv1.ToolRequestCreateDeployment {
		_, err = access.dynamic.Resource(gvr).Namespace(target.Namespace).Create(ctx, object, metav1.CreateOptions{FieldManager: "kubecube-modification"})
	} else if request.Spec.Operation.Tool == appv1.ToolRequestDeleteWorkload {
		preconditions, propagation := modification.DeletePreconditions(target)
		err = access.dynamic.Resource(gvr).Namespace(target.Namespace).Delete(ctx, target.Name, metav1.DeleteOptions{
			Preconditions:     preconditions,
			PropagationPolicy: propagation,
		})
	} else {
		patch, patchErr := modification.BuildPatch(request.Spec.Operation.Tool, request.Spec.Operation, target, object, request.Name)
		if patchErr != nil {
			result.Message = "the single patch could not be built: " + patchErr.Error()
			return result
		}
		_, err = access.dynamic.Resource(gvr).Namespace(target.Namespace).Patch(ctx, target.Name, types.JSONPatchType, patch, metav1.PatchOptions{FieldManager: "kubecube-modification"})
	}
	return classifyModificationExecution(result, executor, err)
}

func classifyModificationExecution(result modificationExecutionResult, executor string, err error) modificationExecutionResult {
	if err == nil {
		result.Phase = appv1.ModificationRequestPhaseApplied
		result.Outcome = appv1.ModificationExecutionOutcomeApplied
		result.Message = "member write by " + executor + " was accepted by Kubernetes; rollout or dependent completion is not claimed"
		return result
	}
	if isDefiniteMemberRefusal(err) {
		result.Phase = appv1.ModificationRequestPhaseFailed
		result.Outcome = appv1.ModificationExecutionOutcomeFailed
		result.Message = "the member write definitely failed: " + err.Error()
		return result
	}
	result.Phase = appv1.ModificationRequestPhaseUnknown
	result.Outcome = appv1.ModificationExecutionOutcomeUnknown
	result.Message = "the member write outcome is unknown; inspect the target and submit a fresh request if needed: " + err.Error()
	return result
}

func isDefiniteMemberRefusal(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	switch {
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err), apierrors.IsBadRequest(err),
		apierrors.IsInvalid(err), apierrors.IsNotFound(err), apierrors.IsAlreadyExists(err),
		apierrors.IsConflict(err), apierrors.IsMethodNotSupported(err),
		apierrors.IsNotAcceptable(err), apierrors.IsRequestEntityTooLargeError(err):
		return true
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err), apierrors.IsInternalError(err),
		apierrors.IsServiceUnavailable(err), apierrors.IsTooManyRequests(err):
		return false
	default:
		return false
	}
}

// The original handler alone owns the arguments and executes the call. The
// approval record binds their digest, without storing commands or file data.
func approveCall(c *gin.Context, s *appv1.AgentSession, impact ModificationImpact, rv string, args any) (*appv1.ModificationRequest, bool) {
	return approveImpacts(c, s, rv, args, false, impact)
}

// One resource write can affect more than one workload operation. Evaluate the
// whole change both before waiting and after consent, but only issue one request.
func approveImpacts(c *gin.Context, s *appv1.AgentSession, rv string, args any, requireManual bool, impacts ...ModificationImpact) (*appv1.ModificationRequest, bool) {
	ctx := c.Request.Context()
	d, err := DecideSessionModification(ctx, s, impacts...)
	if err != nil {
		directDecisionError(c, err)
		return nil, false
	}
	if d.Allowed() && !requireManual {
		return nil, true
	}
	if (!d.Allowed() && d.Action != appv1.ApprovalActionManual) || len(impacts) == 0 || !modification.IsDirectTool(impacts[0].Tool) {
		refuseDirectWrite(c, d.Reason)
		return nil, false
	}
	req, err := waitForCall(c, s, impacts[0], rv, args, d)
	if err != nil {
		writeModificationError(c, err)
		return nil, false
	}
	if !revalidateAgentSession(c, *s) {
		finishCall(c, req)
		return nil, false
	}
	live := &appv1.AgentSession{}
	cli, err := pivot()
	if err != nil || cli.Direct().Get(ctx, clientKey(s.Namespace, s.Name), live) != nil || live.Generation != s.Generation || live.UID != s.UID || live.DeletionTimestamp != nil {
		refuseDirectWrite(c, "session configuration changed during approval")
		finishCall(c, req)
		return nil, false
	}
	allowed, err := requestTargetRBAC(ctx, req, s.Spec.Owner.User)
	current, checkErr := DecideSessionModification(ctx, live, impacts...)
	if err != nil || !allowed || checkErr != nil || current == nil || (current.Action != appv1.ApprovalActionManual && !current.Allowed()) || ctx.Err() != nil {
		refuseDirectWrite(c, "the operation is no longer authorized")
		finishCall(c, req)
		return nil, false
	}
	return req, true
}

func waitForCall(c *gin.Context, s *appv1.AgentSession, i ModificationImpact, rv string, args any, d *SessionModificationDecision) (*appv1.ModificationRequest, error) {
	helm, isHelm := args.(helmCall)
	ctx := c.Request.Context()
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	owner := s.Spec.Owner.User
	target := appv1.ModificationTarget{Cluster: i.Cluster, APIVersion: i.APIVersion, Kind: i.Kind, Namespace: i.Namespace, Name: i.Name, UID: i.UID, ResourceVersion: rv}
	ns, err := readMemberNamespace(ctx, i.Cluster, i.Namespace)
	if err != nil {
		return nil, err
	}
	if i.Tool == appv1.ToolResourceApply && !i.Exists {
		if ns.UID == "" || ns.DeletionTimestamp != nil {
			return nil, modFail(409, "the creation namespace is unavailable")
		}
		target.UID = modification.CreationNamespacePrefix + string(ns.UID)
		target.ResourceVersion = modification.CreationResourceVersion
	}
	boundary, err := scopeOfMemberNamespace(ns)
	if err != nil {
		return nil, err
	}
	environment := modificationEnvironment(ctx, i.Cluster, i.Namespace, ns.Labels, boundary)
	hash, err := agentapi.ArgsDigest(args)
	if err != nil {
		return nil, err
	}
	key := uuid.NewString()
	if isHelm {
		key = helm.Key
	}
	name, err := agentapi.RequestName(constants.RequestIDPrefixModification, string(s.UID), key)
	if err != nil {
		return nil, err
	}
	op := appv1.ModificationOperation{Tool: i.Tool, Version: modification.ToolVersion}
	preview := appv1.ModificationPreview{Summary: fmt.Sprintf("%s %s %s/%s", i.Tool, i.Kind, i.Namespace, i.Name), Impact: hash}
	if isHelm {
		preview.Changes = helm.Changes
	}
	digest, err := modification.RequestDigest(name, target, op, preview, nil)
	if err != nil {
		return nil, err
	}
	req := &appv1.ModificationRequest{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.Namespace}, Spec: appv1.ModificationRequestSpec{
		SessionRef: appv1.ObjectRef{Namespace: s.Namespace, Name: s.Name, UID: string(s.UID)}, GroupRef: s.Spec.GroupRef, Target: target, Operation: op, Preview: preview, Reason: preview.Summary, ArgsDigest: hash, IdempotencyKey: key, RequestDigest: digest}}
	if err = cli.Direct().Create(ctx, req); err != nil {
		return nil, err
	}
	req.Status = initialModificationStatus(time.Now(), s, owner, environment, d.Resolution)
	if err = cli.Direct().Status().Update(ctx, req); err != nil {
		return nil, err
	}
	sendModificationCreate(c, req, s)
	requestregistry.Notify(name)
	deadline := req.Status.DecisionDeadline.Time
	if s.Status.ExpiresAt != nil && s.Status.ExpiresAt.Time.Before(deadline) {
		deadline = s.Status.ExpiresAt.Time
	}
	// Subscribe before reading so an immediate approval cannot be lost.
	wake, stop := requestregistry.DefaultBus().Subscribe(name)
	defer stop()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	wait, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for {
		current := &appv1.ModificationRequest{}
		if err = cli.Direct().Get(wait, clientKey(s.Namespace, name), current); err != nil {
			break
		}
		if current.UID != req.UID || current.Spec.RequestDigest != digest {
			return nil, modFail(409, "the approval request was replaced")
		}
		switch current.Status.Phase {
		case appv1.ModificationRequestPhaseExecuting:
			if current.Status.Execution == nil {
				return nil, modFail(409, "the execution claim is missing")
			}
			return current, nil
		case appv1.ModificationRequestPhasePendingUser, appv1.ModificationRequestPhasePendingAuthority:
		default:
			return nil, modFail(403, "the request was not approved: %s", current.Status.Phase)
		}
		select {
		case <-wake:
		case <-ticker.C:
		case <-wait.Done():
		}
	}
	// A disconnected caller cannot resume. Close the pending record, including
	// the race where the last approval was recorded while the caller left.
	cleanup, end := context.WithTimeout(context.Background(), 5*time.Second)
	defer end()
	_, _, closeErr := mutateModificationRequest(cleanup, owner, s.Namespace, name, func(r *appv1.ModificationRequest) (bool, error) {
		if r.UID != req.UID || isTerminalModificationPhase(r.Status.Phase) {
			return false, fmt.Errorf("request already closed")
		}
		if expireModificationIfDue(r) {
			return false, nil
		}
		if r.Status.Phase == appv1.ModificationRequestPhaseExecuting {
			now := metav1.Now()
			r.Status.Execution.Message = "the original call stopped before execution"
			r.Status.Execution.FinishedAt = &now
			r.Status.Execution.Outcome = appv1.ModificationExecutionOutcomeFailed
			r.Status.Phase = appv1.ModificationRequestPhaseFailed
		} else {
			r.Status.Phase = appv1.ModificationRequestPhaseCancelled
		}
		r.Status.Message = "the original call stopped before execution"
		return false, nil
	})
	if closeErr != nil {
		clog.Warn("closing %s: %v", name, closeErr)
	}
	requestregistry.Notify(name)
	return nil, modFail(408, "approval wait stopped: %v", err)
}

func finishCall(c *gin.Context, r *appv1.ModificationRequest) {
	result := modificationExecutionResult{AttemptUID: r.Status.Execution.AttemptUID, Phase: appv1.ModificationRequestPhaseFailed, Outcome: appv1.ModificationExecutionOutcomeFailed, Message: "the approved call did not complete"}
	if c.Writer.Written() && c.Writer.Status() == http.StatusOK {
		result.Phase = appv1.ModificationRequestPhaseApplied
		result.Outcome = appv1.ModificationExecutionOutcomeApplied
		result.Message = "the approved call completed"
	}
	if _, err := finishModificationExecution(r, result); err != nil {
		clog.Warn("recording %s execution: %v", r.Name, err)
	}
	requestregistry.Notify(r.Name)
}
