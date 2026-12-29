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
	"net/http"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// modificationView is one request as a human caller may see it. Every verdict
// is derived on the server: the browser renders actions and labels without
// recomputing authority or quorum.
type modificationView struct {
	Request            *appv1.ModificationRequest `json:"request"`
	Access             string                     `json:"access"`
	Tenant             string                     `json:"tenant,omitempty"`
	Project            string                     `json:"project,omitempty"`
	Decidable          bool                       `json:"decidable"`
	Why                string                     `json:"why,omitempty"`
	RemainingApprovals int                        `json:"remainingApprovals"`
	WillExecute        bool                       `json:"willExecute"`
	Actions            []string                   `json:"actions,omitempty"`
	CanCancel          bool                       `json:"canCancel"`
}

func remainingAuthorityApprovals(request *appv1.ModificationRequest) int {
	if request.Status.DefaultApproval != nil {
		return 0
	}
	remaining := request.Status.RequiredAuthorityApprovers - len(request.Status.Approvals)
	if remaining < 0 {
		return 0
	}
	return remaining
}

func userAlreadyInApprovals(request *appv1.ModificationRequest, caller string) bool {
	for i := range request.Status.Approvals {
		if request.Status.Approvals[i].User == caller {
			return true
		}
	}
	return false
}

func hasModificationAction(view *modificationView, action string) bool {
	for _, current := range view.Actions {
		if current == action {
			return true
		}
	}
	return false
}

// An old automatic escalation does not prove that the owner agreed to disclose
// the request. Such records remain private and may be withdrawn or time out.
func ownerRequestedAuthority(r *appv1.ModificationRequest) bool {
	s := &r.Status
	return s.Owner != "" && s.Escalation != nil && s.Escalation.Reason == modification.OwnerRequested &&
		s.Consent != nil && s.Consent.Decision == appv1.ConsentDecisionApprove &&
		s.Consent.User == s.Owner && s.Consent.Digest == r.Spec.RequestDigest && r.Spec.RequestDigest != ""
}

// The list, detail, technical snapshot and decision endpoints share the same
// visibility boundary. An administrator must also hold the target operation.
func modificationCanView(ctx context.Context, caller string, request *appv1.ModificationRequest) bool {
	if request == nil || caller == "" {
		return false
	}
	if request.Status.Owner == caller {
		return true
	}
	if !ownerRequestedAuthority(request) {
		return false
	}
	scope, err := targetScopeOfRequest(ctx, request)
	if err != nil {
		return false
	}
	eligible, _ := authorityForRequest(ctx, callerUser(ctx, caller), request, scope)
	return eligible
}

// modificationViewOf answers whether a caller may see a request, and what they
// may do with it. It is deliberately a function rather than fields supplied by
// the client: authority is always live.
func modificationViewOf(ctx context.Context, caller string, request *appv1.ModificationRequest) (modificationView, bool) {
	view := modificationView{
		Request:            request,
		Access:             "readonly",
		RemainingApprovals: remainingAuthorityApprovals(request),
	}
	if !modificationCanView(ctx, caller, request) {
		return view, false
	}
	isOwner := request.Status.Owner == caller
	scope, scopeErr := targetScopeOfRequest(ctx, request)
	view.Tenant = scope.Tenant
	view.Project = scope.Project
	if scope.PlatformOwned {
		view.Tenant = ""
		view.Project = ""
	}

	phase := request.Status.Phase
	if scopeErr != nil || decisionDeadlineIsPast(request.Status.DecisionDeadline) &&
		(phase == appv1.ModificationRequestPhasePendingUser || phase == appv1.ModificationRequestPhasePendingAuthority) {
		if scopeErr != nil {
			view.Why = "the target scope could not be read: " + scopeErr.Error()
		} else {
			view.Why = "the decision deadline passed"
		}
		return view, isOwner
	}

	switch phase {
	case appv1.ModificationRequestPhasePendingUser:
		if !isOwner {
			return view, false
		}
		view.CanCancel = true
		allowed, err := requestTargetRBAC(ctx, request, caller)
		switch {
		case request.Status.RequiredAuthorityApprovers != 1:
			view.Why = "this request uses a previous approval policy; withdraw and resubmit it"
		case err != nil:
			view.Why = "the target RBAC could not be checked: " + err.Error()
		case allowed:
			view.Actions = append(view.Actions, "consent")
			view.WillExecute = true
		default:
			view.Actions = append(view.Actions, "escalate")
			view.Why = "you may ask a target administrator to execute this operation once"
		}
		view.Actions = append(view.Actions, "reject")
		view.Decidable = true

	case appv1.ModificationRequestPhasePendingAuthority:
		switch {
		case isOwner:
			view.CanCancel = true
			view.Why = "waiting for a target authority administrator to decide"
			if !ownerRequestedAuthority(request) {
				view.Why = "this request uses a previous approval policy; withdraw and resubmit it"
			}
		case userAlreadyInApprovals(request, caller):
			view.Why = "you have already approved this request"
		default:
			view.Actions = append(view.Actions, "approve", "reject")
			view.Decidable = true
			view.WillExecute = view.RemainingApprovals <= 1
			view.CanCancel = true
		}

	case appv1.ModificationRequestPhaseExecuting:
		if request.Status.DefaultApproval != nil {
			view.Why = "the session policy's default approval claimed the one execution attempt as the owner"
		} else {
			view.Why = "the final approval claimed the one execution attempt"
		}
	case appv1.ModificationRequestPhaseApplied:
		if modification.IsDirectTool(request.Spec.Operation.Tool) {
			view.Why = "the approved call completed"
		} else {
			view.Why = "the Kubernetes write was accepted; this does not claim rollout completion"
		}
	case appv1.ModificationRequestPhaseFailed:
		view.Why = request.Status.Message
		if view.Why == "" {
			view.Why = "the write definitely failed; a retry needs a fresh request"
		}
	case appv1.ModificationRequestPhaseUnknown:
		view.Why = request.Status.Message
		if view.Why == "" {
			view.Why = "the write outcome is unknown; inspect the target and submit a fresh request if needed"
		}
	case appv1.ModificationRequestPhaseRejected:
		view.Why = request.Status.Message
		if view.Why == "" {
			view.Why = "the request was rejected"
		}
	case appv1.ModificationRequestPhaseTimedOut:
		view.Why = request.Status.Message
		if view.Why == "" {
			view.Why = "the decision deadline passed"
		}
	case appv1.ModificationRequestPhaseCancelled:
		view.Why = request.Status.Message
		if view.Why == "" {
			view.Why = "the request was withdrawn"
		}
	}

	if view.Decidable {
		view.Access = "decide"
	}
	if view.CanCancel && !hasModificationAction(&view, "cancel") {
		view.Actions = append(view.Actions, "cancel")
	}
	return view, true
}

func (h *Handler) listModificationRequests(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	opts := []client.ListOption{}
	if namespace := c.Query("namespace"); namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	list := &appv1.ModificationRequestList{}
	if err := cli.Direct().List(c.Request.Context(), list, opts...); err != nil {
		fail(c, http.StatusInternalServerError, "listing modification requests: %s", err.Error())
		return
	}
	storage := map[string]bool{}
	if c.Query("namespace") == "" {
		storage, err = agentgrain.StorageNamespaceNames(c.Request.Context(), cli.Direct())
		if err != nil {
			fail(c, http.StatusInternalServerError, "reading the agent storage namespaces: %s", err.Error())
			return
		}
	}
	phase := c.Query("phase")
	views := make([]modificationView, 0, len(list.Items))
	for i := range list.Items {
		request := &list.Items[i]
		if storage[request.Namespace] {
			continue
		}
		if !phaseMatches(phase, string(request.Status.Phase)) {
			continue
		}
		view, visible := modificationViewOf(c.Request.Context(), user, request)
		if !visible {
			continue
		}
		views = append(views, view)
	}
	if len(views) > maxRequestListItems {
		views = views[:maxRequestListItems]
	}
	succeed(c, listResult{Total: len(views), Items: views})
}

func (h *Handler) getModificationRequest(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	request := &appv1.ModificationRequest{}
	key := types.NamespacedName{Namespace: c.Param("namespace"), Name: c.Param("name")}
	if err := cli.Direct().Get(c.Request.Context(), key, request); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "%s", modificationNotFoundMessage(key.Name))
			return
		}
		fail(c, http.StatusInternalServerError, "reading the modification request: %s", err.Error())
		return
	}
	view, visible := modificationViewOf(c.Request.Context(), user, request)
	if !visible {
		sendModificationDeny(c, request, user, "visibility", "you have no relation to this modification request", http.StatusForbidden)
		fail(c, http.StatusForbidden, "you have no relation to this modification request")
		return
	}
	succeed(c, view)
}

func (h *Handler) getModificationRequestFor(ctx context.Context, namespace, name string) (*appv1.ModificationRequest, error) {
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	request := &appv1.ModificationRequest{}
	if err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, request); err != nil {
		return nil, err
	}
	return request, nil
}

// PermissionRequestDecidable reports whether caller may decide this permission
// request under the same audience and grant-scope rule the console uses.
func PermissionRequestDecidable(ctx context.Context, caller string, request *appv1.PermissionRequest) bool {
	if request == nil {
		return false
	}
	return readRequestView(ctx, caller, request).Decidable
}

// ChangeRequestDecidable reports whether caller may record a decision for this
// change request: the request must still await this caller and the caller must
// hold its live read and approvals-subresource authorization.
func ChangeRequestDecidable(ctx context.Context, caller string, change *appv1.ChangeRequest) bool {
	if change == nil || change.Spec.GroupRef.Cluster == "" || !awaitingApproval(change, caller) {
		return false
	}
	cluster := change.Spec.GroupRef.Cluster
	if err := checkReadAuthorized(ctx, cluster, caller, change.Namespace, "changerequests"); err != nil {
		return false
	}
	return checkAuthorize(ctx, cluster, caller,
		sessionAuthorizerAttributes(caller, constants.UpdateVerb, change.Namespace, "changerequests", changeRequestSubresourceApprovals)) == nil
}

// ModificationRequestDecidable reports whether caller may see and decide this
// modification request under the console's own live visibility rule.
func ModificationRequestDecidable(ctx context.Context, caller string, request *appv1.ModificationRequest) bool {
	view, visible := modificationViewOf(ctx, caller, request)
	return visible && view.Decidable
}
