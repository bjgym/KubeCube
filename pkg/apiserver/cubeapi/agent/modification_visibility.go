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
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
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

// modificationViewer is the caller's relationship to one request. Visibility
// and decision eligibility both derive from it, so a reader and a decider
// cannot be told different things about who the caller is.
type modificationViewer struct {
	isOwner    bool
	isPlatform bool
	governs    bool
	scope      modificationTargetScope
	scopeErr   error
}

// canView reports whether the caller has any relation to the request. An
// unreadable target scope is not a relation unless the caller is the owner.
func (v modificationViewer) canView() bool {
	return v.isOwner || (v.scopeErr == nil && (v.isPlatform || v.governs))
}

func viewerOfModification(ctx context.Context, caller string, request *appv1.ModificationRequest) modificationViewer {
	viewer := modificationViewer{}
	if request == nil {
		return viewer
	}
	owner := request.Status.Owner
	viewer.isOwner = owner != "" && owner == caller
	user := callerUser(ctx, caller)
	viewer.isPlatform = user != nil && userv1.IsPlatformAdmin(user)
	viewer.scope, viewer.scopeErr = targetScopeOfRequest(ctx, request)
	viewer.governs = viewer.scopeErr == nil && governsModificationTarget(user, viewer.scope)
	return viewer
}

// modificationCanView reports whether the caller may read a request at all.
// It is the visibility relation modificationViewOf applies; the technical
// details endpoint uses it so it can never be broader than the detail endpoint.
func modificationCanView(ctx context.Context, caller string, request *appv1.ModificationRequest) bool {
	return viewerOfModification(ctx, caller, request).canView()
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
	viewer := viewerOfModification(ctx, caller, request)
	isOwner, isPlatform := viewer.isOwner, viewer.isPlatform
	scope, scopeErr := viewer.scope, viewer.scopeErr
	scopeKnown := scopeErr == nil
	governs := viewer.governs
	related := isOwner || isPlatform || governs
	if !related {
		return view, false
	}
	view.Tenant = scope.Tenant
	view.Project = scope.Project
	if scope.PlatformOwned {
		view.Tenant = ""
		view.Project = ""
	}

	phase := request.Status.Phase
	terminal := phase == appv1.ModificationRequestPhaseApplied ||
		phase == appv1.ModificationRequestPhaseRejected ||
		phase == appv1.ModificationRequestPhaseTimedOut ||
		phase == appv1.ModificationRequestPhaseCancelled ||
		phase == appv1.ModificationRequestPhaseFailed ||
		phase == appv1.ModificationRequestPhaseUnknown

	// Live RBAC is needed for every decision, including execution eligibility.
	liveAllowed := false
	liveReason := ""
	if !terminal && phase != appv1.ModificationRequestPhaseExecuting && scopeKnown {
		allowed, err := targetRBAC(ctx, request.Spec.Target.Cluster, caller, request.Spec.Operation.Tool, request.Spec.Target.Kind, request.Spec.Target.Namespace)
		if err != nil {
			liveReason = "the target RBAC could not be checked: " + err.Error()
		} else if !allowed {
			liveReason = "you do not hold live modification RBAC for this exact operation"
		} else {
			liveAllowed = true
		}
	} else if scopeErr != nil {
		liveReason = "the target scope could not be read: " + scopeErr.Error()
	}

	authorityEligible := governs && liveAllowed
	ownerEligible := isOwner && liveAllowed

	if scopeErr != nil {
		view.Why = liveReason
		if isOwner {
			return view, true
		}
		return view, false
	}

	switch phase {
	case appv1.ModificationRequestPhasePendingUser:
		if isOwner {
			view.Actions = append(view.Actions, "consent", "reject")
			view.Decidable = true
			view.WillExecute = ownerEligible && remainingAuthorityApprovals(request) <= 1
		} else {
			view.Why = "waiting for the session owner's consent"
			if governs && !liveAllowed {
				view.Why = liveReason
			}
		}
		view.CanCancel = isOwner

	case appv1.ModificationRequestPhasePendingAuthority:
		remaining := remainingAuthorityApprovals(request)
		alreadyApproved := userAlreadyInApprovals(request, caller)
		switch {
		case authorityEligible && !alreadyApproved:
			view.Actions = append(view.Actions, "approve", "reject")
			view.Decidable = true
			view.WillExecute = remaining <= 1
			view.CanCancel = true
		case authorityEligible && alreadyApproved:
			view.Why = "you have already approved this request; waiting for other approvers"
		case governs && !liveAllowed:
			if liveReason != "" {
				view.Why = liveReason
			} else {
				view.Why = "you do not hold the live modification RBAC for this exact operation"
			}
		case isPlatform && !scope.PlatformOwned:
			view.Why = "platform administrators are read-only for tenant-targeted modification requests"
		case isOwner:
			view.Why = "waiting for a target authority administrator to decide"
		default:
			view.Why = "waiting for target authority approval"
		}
		if isOwner {
			view.CanCancel = true
		}

	case appv1.ModificationRequestPhaseExecuting:
		if request.Status.DefaultApproval != nil {
			view.Why = "the session policy's default approval claimed the one execution attempt as the owner"
		} else {
			view.Why = "the final approval claimed the one execution attempt"
		}
	case appv1.ModificationRequestPhaseApplied:
		view.Why = "the Kubernetes write was accepted; this does not claim rollout completion"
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
