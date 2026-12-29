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

package platformmcp

import (
	"context"
	"net/http"
	"strings"
)

const actionResourceGroupCreate = "resource_group_create"
const actionResourceGroupUpdate = "resource_group_update"
const actionResourceGroupMemberDeclare = "resource_group_member_declare"
const actionResourceGroupMemberRelease = "resource_group_member_release"
const actionAgentSessionCreate = "agent_session_create"
const actionAgentSessionRevoke = "agent_session_revoke"
const actionPermissionDecision = "permission_decision"
const actionPlatformUser = "platform_user"

// resolveResourceGroupTarget validates the resource group an action names and
// returns the real target, including its UID. A namespace-grain group is
// resolved only through its cluster and through the platform-administrator
// boundary, never through the base pivot address.
func (h *Handler) resolveResourceGroupTarget(ctx context.Context, identity Identity, cluster, namespace, name string) (ResourceGroupSummary, error) {
	if h.Pivot == nil {
		return ResourceGroupSummary{}, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	if cluster != "" {
		if _, grain := h.grainManaged(cluster); grain {
			if err := h.requireGrainUser(identity, cluster); err != nil {
				return ResourceGroupSummary{}, err
			}
			gp, ok := h.asGrainPivot()
			if !ok {
				return ResourceGroupSummary{}, &Refusal{Status: http.StatusInternalServerError, Message: "the platform data source cannot address a namespace-grain workspace"}
			}
			group, err := gp.GetResourceGroupIn(ctx, cluster, namespace, name)
			if err != nil {
				return ResourceGroupSummary{}, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
			}
			if _, err := requireTargetUID(group.UID, "resource group", namespace, name); err != nil {
				return ResourceGroupSummary{}, err
			}
			return group, nil
		}
	}
	group, err := h.Pivot.GetResourceGroup(ctx, namespace, name)
	if err != nil {
		return ResourceGroupSummary{}, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
	}
	if group.Grain {
		return ResourceGroupSummary{}, &Refusal{Status: http.StatusForbidden, Message: "a namespace-grain resource group must be addressed through its cluster"}
	}
	if cluster != "" && group.Cluster != "" && group.Cluster != cluster {
		return ResourceGroupSummary{}, &Refusal{Status: http.StatusNotFound, Message: "the resource group does not belong to the named cluster"}
	}
	if _, err := requireTargetUID(group.UID, "resource group", namespace, name); err != nil {
		return ResourceGroupSummary{}, err
	}
	return group, nil
}

// resolveAgentSessionTarget validates the session an action names, including
// its UID. Revocation permission is checked against this session, not against
// the resource group the session belongs to.
func (h *Handler) resolveAgentSessionTarget(ctx context.Context, identity Identity, cluster, namespace, name string) (AgentSessionSummary, error) {
	if h.Pivot == nil {
		return AgentSessionSummary{}, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	if cluster != "" {
		if _, grain := h.grainManaged(cluster); grain {
			if err := h.requireGrainUser(identity, cluster); err != nil {
				return AgentSessionSummary{}, err
			}
			gp, ok := h.asGrainPivot()
			if !ok {
				return AgentSessionSummary{}, &Refusal{Status: http.StatusInternalServerError, Message: "the platform data source cannot address a namespace-grain workspace"}
			}
			session, err := gp.GetAgentSessionIn(ctx, cluster, namespace, name)
			if err != nil {
				return AgentSessionSummary{}, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
			}
			if _, err := requireTargetUID(session.UID, "agent session", namespace, name); err != nil {
				return AgentSessionSummary{}, err
			}
			return session, nil
		}
	}
	session, err := h.Pivot.GetAgentSession(ctx, namespace, name)
	if err != nil {
		return AgentSessionSummary{}, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
	}
	if session.Grain {
		return AgentSessionSummary{}, &Refusal{Status: http.StatusForbidden, Message: "a namespace-grain session must be addressed through its cluster"}
	}
	if cluster != "" && session.Cluster != "" && session.Cluster != cluster {
		return AgentSessionSummary{}, &Refusal{Status: http.StatusNotFound, Message: "the session does not belong to the named cluster"}
	}
	if _, err := requireTargetUID(session.UID, "agent session", namespace, name); err != nil {
		return AgentSessionSummary{}, err
	}
	return session, nil
}

func requireTargetUID(uid, kind, namespace, name string) (string, error) {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return "", &Refusal{
			Status:  http.StatusConflict,
			Message: kind + " " + namespace + "/" + name + " has no UID, so the confirmation cannot pin the target",
		}
	}
	return uid, nil
}
