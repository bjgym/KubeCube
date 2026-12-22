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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
)

// auditCreateSessionApprovalRefused records a session create that carried a
// policy but was refused before the session object existed. The provisional
// session names the requested owner, group and policy so the audit trail can
// still explain what was attempted.
func auditCreateSessionApprovalRefused(c *gin.Context, caller, storageNamespace, name, reason string, group *appv1.ResourceGroup, approval *appv1.SessionModificationApproval) {
	if group == nil {
		return
	}
	auditSessionApprovalMutation(c, audit.CreateAgentSessionModificationApproval, caller, "create", "refused", reason,
		&appv1.AgentSession{
			ObjectMeta: metav1.ObjectMeta{Namespace: storageNamespace, Name: name},
			Spec: appv1.AgentSessionSpec{
				Owner:                appv1.SessionOwner{User: caller},
				GroupRef:             appv1.GroupRef{Name: group.Name, UID: string(group.UID), Cluster: group.Spec.Cluster, Namespace: group.Namespace},
				ModificationApproval: approval,
			},
		}, approval)
}

// prepareSessionApproval resolves the live facts an embedded session approval
// policy must satisfy before it is stored on an AgentSession: every
// default-approved entry names a declared member of this session's group and
// the owner actually holds the live member RBAC for each listed tool. It fills
// member UIDs left blank by the caller so the stored session (and its webhook
// check) always pins the object instance, and normalizes a no-op policy to nil.
func prepareSessionApproval(ctx context.Context, group appv1.GroupRef, owner string, approval *appv1.SessionModificationApproval) (*appv1.SessionModificationApproval, error) {
	if approval == nil {
		return nil, nil
	}
	candidate := approval.DeepCopy()
	for i := range candidate.DefaultApprovedMembers {
		if candidate.DefaultApprovedMembers[i].Cluster == "" {
			candidate.DefaultApprovedMembers[i].Cluster = group.Cluster
		}
	}
	if err := modification.ValidateSessionApprovalRequest(candidate); err != nil {
		return nil, modFail(http.StatusBadRequest, "%s", err.Error())
	}
	if modification.SessionApprovalIsEmpty(candidate) {
		return nil, nil
	}
	if owner == "" {
		return nil, modFail(http.StatusBadRequest, "a session approval policy needs the session owner")
	}
	if group.Cluster == "" || group.UID == "" {
		return nil, modFail(http.StatusBadRequest, "the session names no group cluster and UID")
	}
	for i := range candidate.DefaultApprovedMembers {
		member := &candidate.DefaultApprovedMembers[i]
		if member.Cluster != group.Cluster {
			return nil, modFail(http.StatusBadRequest, "default-approved member %s/%s is in cluster %q, but the session's group is in %q", member.Kind, member.Name, member.Cluster, group.Cluster)
		}
		target := appv1.ModificationTarget{
			Cluster:    member.Cluster,
			APIVersion: "apps/v1",
			Kind:       member.Kind,
			Namespace:  member.Namespace,
			Name:       member.Name,
			UID:        member.UID,
		}
		object, err := resolveModificationTarget(ctx, member.Cluster, &target)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil, modFail(http.StatusBadRequest, "the default-approved member %s/%s %s/%s was not found", member.Kind, member.Name, member.Cluster, member.Namespace)
			}
			return nil, modFail(http.StatusServiceUnavailable, "reading the default-approved member %s/%s %s/%s: %s", member.Kind, member.Name, member.Cluster, member.Namespace, err.Error())
		}
		uid := string(object.GetUID())
		if uid == "" {
			return nil, modFail(http.StatusConflict, "the default-approved member %s/%s %s/%s has no UID and cannot be pinned", member.Kind, member.Name, member.Cluster, member.Namespace)
		}
		if member.UID != "" && member.UID != uid {
			return nil, modFail(http.StatusConflict, "the default-approved member %s/%s %s/%s was replaced (UID mismatch); remove the old entry and select the member again", member.Kind, member.Name, member.Cluster, member.Namespace)
		}
		member.UID = uid
		memberOfGroup, err := objectIsGroupMember(ctx, member.Cluster, group.UID, object)
		if err != nil {
			return nil, modFail(http.StatusServiceUnavailable, "checking membership of %s/%s %s/%s: %s", member.Kind, member.Name, member.Cluster, member.Namespace, err.Error())
		}
		if !memberOfGroup {
			return nil, modFail(http.StatusBadRequest, "%s/%s %s/%s is not a declared member of this session's resource group", member.Kind, member.Name, member.Cluster, member.Namespace)
		}
		for _, tool := range member.Tools {
			if err := modification.ValidateTargetRef(tool, target); err != nil {
				return nil, modFail(http.StatusBadRequest, "%s", err.Error())
			}
			allowed, err := targetRBAC(ctx, member.Cluster, owner, tool, member.Kind, member.Namespace)
			if err != nil {
				return nil, modFail(http.StatusServiceUnavailable, "checking the session owner's live RBAC for %s on %s/%s %s/%s: %s", tool, member.Cluster, member.Namespace, member.Kind, member.Name, err.Error())
			}
			if !allowed {
				return nil, modFail(http.StatusForbidden, "the session owner %s does not hold live RBAC for %s on %s/%s %s/%s, so it cannot be default-approved", owner, tool, member.Cluster, member.Namespace, member.Kind, member.Name)
			}
		}
	}
	if err := modification.ValidateSessionApproval(candidate); err != nil {
		return nil, modFail(http.StatusBadRequest, "%s", err.Error())
	}
	return candidate, nil
}

// prepareSessionApprovalForGroup is prepareSessionApproval for create paths,
// where the session object does not exist yet and only its group is known.
func prepareSessionApprovalForGroup(ctx context.Context, group *appv1.ResourceGroup, owner string, approval *appv1.SessionModificationApproval) (*appv1.SessionModificationApproval, error) {
	if group == nil {
		return nil, modFail(http.StatusBadRequest, "the resource group is missing")
	}
	return prepareSessionApproval(ctx, appv1.GroupRef{
		Name:      group.Name,
		UID:       string(group.UID),
		Cluster:   group.Spec.Cluster,
		Namespace: group.Namespace,
	}, owner, approval)
}

// updateSessionModificationApproval edits the policy embedded in one session.
// Only the session's owner may change it; clearing the policy is expressed by
// an absent/null/empty spec. Existing requests keep the policy they resolved at
// creation; the change affects later submissions on this session only.
func (h *Handler) updateSessionModificationApproval(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	session, addr, found := getSessionObject(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if addr.Grain {
		fail(c, http.StatusForbidden, "namespace-grain workspaces do not support session modification approval policies")
		return
	}
	body := &struct {
		Spec *appv1.SessionModificationApproval `json:"spec"`
	}{}
	if err := decodePolicyBody(c, body); err != nil {
		fail(c, http.StatusBadRequest, "the session approval policy could not be read: %s", err.Error())
		return
	}
	if session.Spec.Owner.User != caller {
		auditSessionApprovalMutation(c, audit.UpdateAgentSessionModificationApproval, caller, "update", "refused",
			"only the session owner may configure this session's approval policy", session, body.Spec)
		fail(c, http.StatusForbidden, "only the session owner may configure this session's approval policy")
		return
	}
	previous := session.Spec.ModificationApproval
	prepared, err := prepareSessionApproval(c.Request.Context(), session.Spec.GroupRef, session.Spec.Owner.User, body.Spec)
	if err != nil {
		event := audit.UpdateAgentSessionModificationApproval
		if modification.SessionApprovalIsEmpty(body.Spec) {
			event = audit.DeleteAgentSessionModificationApproval
		}
		auditSessionApprovalMutation(c, event, caller, "update", "refused", modificationFailureReason(err), session, body.Spec)
		writeModificationError(c, err)
		return
	}
	session.Spec.ModificationApproval = prepared
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Update(c.Request.Context(), session); err != nil {
		if apierrors.IsConflict(err) {
			auditSessionApprovalMutation(c, audit.UpdateAgentSessionModificationApproval, caller, "update", "refused",
				"the session changed concurrently; refresh and try again", session, body.Spec)
			fail(c, http.StatusConflict, "the session changed concurrently; refresh and try again")
			return
		}
		fail(c, http.StatusInternalServerError, "updating the session approval policy: %s", err.Error())
		return
	}
	event, action, actionSpec := audit.UpdateAgentSessionModificationApproval, "update", prepared
	switch {
	case prepared == nil:
		event, action, actionSpec = audit.DeleteAgentSessionModificationApproval, "delete", nil
	case previous == nil:
		event, action = audit.CreateAgentSessionModificationApproval, "create"
	}
	auditSessionApprovalMutation(c, event, caller, action, "ok", "", session, actionSpec)
	presentSession(addr, session)
	succeed(c, gin.H{"session": session})
}
