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
	"fmt"
	"net/http"

	"github.com/google/uuid"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// defaultApprovalMatch is a standing grant that matched the submitted target
// and tool. The grant is the target itself; live membership and owner RBAC are
// checked before the match becomes effective.
type defaultApprovalMatch struct {
	Policy appv1.ObjectRef
	Member appv1.ModificationTarget
}

// resolveDefaultApproval validates a standing auto-approval the shared decision
// produced from the session's own explicit rules. The grant is bound to the
// submitted target itself, not to a parallel member table: the target must be
// a declared member of the session's group, carry the pinned UID and belong to
// the group's cluster, and the owner must still hold live RBAC for this exact
// operation. Only an explicit request may fall back to private owner review.
func resolveDefaultApproval(
	ctx context.Context,
	session *appv1.AgentSession,
	tool appv1.ToolName,
	target *appv1.ModificationTarget,
	object *unstructured.Unstructured,
	reviewRequest bool,
) (*defaultApprovalMatch, error) {
	if session == nil || target == nil {
		return nil, nil
	}
	if session.Spec.GroupRef.UID == "" || session.Spec.GroupRef.Cluster == "" {
		return nil, modFail(http.StatusForbidden, "the session names no resource group cluster and UID, so its default approval cannot be applied")
	}
	if target.Cluster != session.Spec.GroupRef.Cluster {
		return nil, modFail(http.StatusConflict, "the target %s %s/%s is not in the session group's cluster %q", target.Kind, target.Namespace, target.Name, session.Spec.GroupRef.Cluster)
	}
	if target.UID == "" {
		return nil, modFail(http.StatusConflict, "the target %s %s/%s has no UID, so an auto approval cannot be pinned to it", target.Kind, target.Namespace, target.Name)
	}
	memberOfGroup, err := objectIsGroupMember(ctx, target.Cluster, session.Spec.GroupRef.UID, object)
	if err != nil {
		return nil, modFail(http.StatusServiceUnavailable, "checking membership of the auto-approved %s %s/%s: %s", target.Kind, target.Namespace, target.Name, err.Error())
	}
	if !memberOfGroup {
		return nil, modFail(http.StatusConflict, "the auto-approved %s %s/%s is no longer a declared member of this session's resource group; update the session's approval policy", target.Kind, target.Namespace, target.Name)
	}
	owner := session.Spec.Owner.User
	if owner == "" {
		return nil, modFail(http.StatusForbidden, "the session has no owner to execute the default-approved modification")
	}
	allowed, err := namedTargetRBAC(ctx, target.Cluster, owner, tool, target.Kind, target.Namespace, target.Name)
	if err != nil {
		return nil, modFail(http.StatusServiceUnavailable, "checking the session owner's live RBAC for the default approval: %s", err.Error())
	}
	if !allowed {
		if reviewRequest {
			return nil, nil
		}
		return nil, modFail(http.StatusForbidden, "the session owner %s no longer holds live modification RBAC for this operation; update the session's approval policy or use normal approval", owner)
	}
	return &defaultApprovalMatch{
		Policy: appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
		Member: *target,
	}, nil
}

// applyDefaultApprovalStatus makes a request Executing immediately, owned by
// the session owner. It never sets Consent or Approvals: the standing grant is
// the approval, and the owner's live RBAC is checked again by the executor.
func applyDefaultApprovalStatus(
	status *appv1.ModificationRequestStatus,
	match *defaultApprovalMatch,
	tool appv1.ToolName,
	owner string,
	digest string,
	now metav1.Time,
) {
	if status == nil || match == nil {
		return
	}
	status.Phase = appv1.ModificationRequestPhaseExecuting
	status.DefaultApproval = &appv1.DefaultApprovalRecord{
		Policy:  match.Policy,
		Tool:    tool,
		Owner:   owner,
		At:      now,
		Digest:  digest,
		Message: fmt.Sprintf("default-approved by session policy %s/%s; executing once as %s", match.Policy.Namespace, match.Policy.Name, owner),
	}
	status.Execution = &appv1.ModificationExecution{
		AttemptUID: uuid.New().String(),
		Executor:   owner,
		StartedAt:  &now,
	}
	status.Message = status.DefaultApproval.Message
	status.Consent = nil
	status.Approvals = nil
	status.Escalation = nil
	status.RejectedByPolicy = nil
}
