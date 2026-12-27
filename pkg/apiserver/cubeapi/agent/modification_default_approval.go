/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
	"github.com/kubecube-io/kubecube/pkg/modification"
)

// defaultApprovalMatch is a session policy's standing grant that matched the
// submitted target and tool. Live membership and owner RBAC are checked before
// the match becomes effective.
type defaultApprovalMatch struct {
	Policy appv1.ObjectRef
	Member appv1.ModificationDefaultApproval
	Kind   string
}

// resolveDefaultApproval decides whether a submission is covered by its
// session policy's standing approval. It returns (nil, nil) when no grant names
// this tool and target identity, or when another applicable policy rejects the
// request (the normal policy rejection path owns that outcome). A matched grant
// whose target UID, declared group membership or owner live RBAC no longer
// holds is a refusal, never a silent fallback: the owner's stored intent and
// the live facts disagree, so the caller must update the session policy.
func resolveDefaultApproval(
	ctx context.Context,
	session *appv1.AgentSession,
	tool appv1.ToolName,
	target *appv1.ModificationTarget,
	object *unstructured.Unstructured,
	resolution modification.PolicyResolution,
) (*defaultApprovalMatch, error) {
	if session == nil || target == nil {
		return nil, nil
	}
	if resolution.Reject {
		return nil, nil
	}
	candidate, ok := modification.DefaultApprovalFor(tool, *target, resolution)
	var kindPolicy appv1.ObjectRef
	kindRule := false
	if !ok {
		kindPolicy, ok = modification.AutoApprovedKindFor(tool, *target, resolution)
		if !ok {
			return nil, nil
		}
		kindRule = true
	}
	if session.Spec.GroupRef.UID == "" || session.Spec.GroupRef.Cluster == "" {
		return nil, modFail(http.StatusForbidden, "the session names no resource group cluster and UID, so its default approval cannot be applied")
	}
	if target.Cluster != session.Spec.GroupRef.Cluster {
		return nil, modFail(http.StatusConflict, "the target %s/%s is not in the session group's cluster %q", target.Kind, target.Name, session.Spec.GroupRef.Cluster)
	}
	if kindRule {
		if target.UID == "" {
			return nil, modFail(http.StatusConflict, "the auto-approved %s %s/%s has no pinned UID; refresh the target and submit again", target.Kind, target.Namespace, target.Name)
		}
		if object == nil || string(object.GetUID()) != target.UID {
			return nil, modFail(http.StatusConflict, "the auto-approved %s %s/%s was replaced before approval; submit again", target.Kind, target.Namespace, target.Name)
		}
	} else {
		if candidate.Member.Cluster != session.Spec.GroupRef.Cluster {
			return nil, modFail(http.StatusConflict, "the default-approved member %s/%s is not in the session group's cluster %q", candidate.Member.Kind, candidate.Member.Name, session.Spec.GroupRef.Cluster)
		}
		if target.UID == "" || candidate.Member.UID != target.UID {
			return nil, modFail(http.StatusConflict, "the default-approved %s %s/%s was replaced (UID mismatch); update the session's approval policy and submit again", candidate.Member.Kind, candidate.Member.Namespace, candidate.Member.Name)
		}
	}
	memberOfGroup, err := objectIsGroupMember(ctx, target.Cluster, session.Spec.GroupRef.UID, object)
	if err != nil {
		if kindRule {
			return nil, modFail(http.StatusServiceUnavailable, "checking membership of the auto-approved %s %s/%s: %s", target.Kind, target.Namespace, target.Name, err.Error())
		}
		return nil, modFail(http.StatusServiceUnavailable, "checking membership of the default-approved %s %s/%s: %s", candidate.Member.Kind, candidate.Member.Namespace, candidate.Member.Name, err.Error())
	}
	if !memberOfGroup {
		if kindRule {
			return nil, modFail(http.StatusConflict, "the auto-approved %s %s/%s is not a declared member of this session's resource group", target.Kind, target.Namespace, target.Name)
		}
		return nil, modFail(http.StatusConflict, "the default-approved %s %s/%s is no longer a declared member of this session's resource group; update the session's approval policy", candidate.Member.Kind, candidate.Member.Namespace, candidate.Member.Name)
	}
	owner := session.Spec.Owner.User
	if owner == "" {
		return nil, modFail(http.StatusForbidden, "the session has no owner to execute the default-approved modification")
	}
	allowed, err := targetRBAC(ctx, target.Cluster, owner, tool, target.Kind, target.Namespace)
	if err != nil {
		return nil, modFail(http.StatusServiceUnavailable, "checking the session owner's live RBAC for the default approval: %s", err.Error())
	}
	if !allowed {
		return nil, modFail(http.StatusForbidden, "the session owner %s no longer holds live modification RBAC for this operation; update the session's approval policy or use normal approval", owner)
	}
	if kindRule {
		return &defaultApprovalMatch{Policy: kindPolicy, Kind: target.Kind}, nil
	}
	return &defaultApprovalMatch{Policy: candidate.Policy, Member: candidate.Member, Kind: candidate.Member.Kind}, nil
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
