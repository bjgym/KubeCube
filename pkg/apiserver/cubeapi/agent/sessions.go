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
	replica "github.com/kubecube-io/kubecube/pkg/sandbox"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	agentgrain "github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// createSessionRequest is the human create body. Recreate is a create-time
// option, not a field of the stored session: when true and a terminal
// same-name session exists in the same group, that old record is replaced by a
// new one with the same name. The new session inherits the old session's
// `spec.approval` block unless the request states its own.
type createSessionRequest struct {
	ReplicaUIDs       []string                      `json:"replicaUIDs,omitempty"`
	PreviewOperations []appv1.SessionKindPermission `json:"previewOperations,omitempty"`
	APIVersion        string                        `json:"apiVersion,omitempty"`
	Kind              string                        `json:"kind,omitempty"`
	Metadata          metav1.ObjectMeta             `json:"metadata"`
	Spec              appv1.AgentSessionSpec        `json:"spec"`
	Recreate          bool                          `json:"recreate,omitempty"`

	resetTTL, resetApproval bool
}

// On rebuild, omitted fields inherit the old value. Explicit null clears it.
func (r *createSessionRequest) UnmarshalJSON(data []byte) error {
	type request createSessionRequest
	if err := json.Unmarshal(data, (*request)(r)); err != nil {
		return err
	}
	if r.Recreate {
		var fields struct {
			Spec struct {
				TTL      json.RawMessage `json:"ttl"`
				Approval json.RawMessage `json:"approval"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
		r.resetTTL = r.Spec.TTL == nil && fields.Spec.TTL != nil
		r.resetApproval = r.Spec.Approval == nil && fields.Spec.Approval != nil
	}
	return nil
}

// createSessionForGroup is the common creation path for a resource-group
// session. The session is created and its phase is the controller's to write:
// a readonly session becomes Ready on the next pass, and a sandbox session
// when its sandbox exists. No token is issued here. A token signed before the
// object records everything it carries would be a token the platform's own
// verifier refuses, so the caller is told 202 and collects the token afterwards.
func (h *Handler) createSessionForGroup(c *gin.Context, user string, group *appv1.ResourceGroup, addr agentgrain.Address, requested *createSessionRequest) {
	if string(group.UID) == "" {
		fail(c, http.StatusConflict, "the group %s/%s has no UID yet, so a session cannot be bound to it", addr.MemberNamespace, group.Name)
		return
	}

	grain := addr.Grain || agentgrain.IsGrainGroup(group)
	sandbox := requested.Spec.Sandbox.Enabled != nil && *requested.Spec.Sandbox.Enabled
	if grain && sandbox {
		fail(c, http.StatusBadRequest, "namespace-grain workspaces support readonly sessions only; sandbox is not available")
		return
	}

	if err := validateScopedSessionFields(&requested.Spec); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if err := validateResourceGroupScope(requested.Spec.Scope, group, addr.MemberNamespace); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	sessionScope := canonicalResourceGroupScope(group)
	if err := permission.ValidateSessionTTL(requested.Spec.TTL, group.Spec.Agent.MaxSessionTTL); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	tools := requested.Spec.Tools
	if len(tools) == 0 {
		switch {
		case grain:
			tools = agentgrain.GrainSessionTools()
		default:
			tools = defaultScopedSessionTools(appv1.SessionScopeKindResourceGroup, requested.Spec.Capabilities)
		}
	}
	if err := validateTools(tools); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if grain {
		if disallowed := agentgrain.GrainDisallowedTools(tools); len(disallowed) > 0 {
			names := make([]string, 0, len(disallowed))
			for _, tool := range disallowed {
				names = append(names, string(tool))
			}
			fail(c, http.StatusBadRequest,
				"namespace-grain sessions support readonly tools only; the tool(s) %s are not available in this workspace",
				strings.Join(names, ", "))
			return
		}
		if requested.Spec.Sandbox.TTL != nil {
			fail(c, http.StatusBadRequest,
				"namespace-grain sessions have no sandbox, so sandbox.ttl does not apply; the session lifetime is bounded by the platform and the group's maxSessionTTL")
			return
		}
		if requested.Spec.Approval != nil {
			auditSessionApprovalMutation(c, audit.CreateAgentSessionModificationApproval, user, "create", "refused",
				"namespace-grain workspaces do not support approval policies",
				&appv1.AgentSession{
					ObjectMeta: metav1.ObjectMeta{Namespace: addr.StorageNamespace, Name: requested.Metadata.Name},
					Spec: appv1.AgentSessionSpec{
						Owner:    appv1.SessionOwner{User: user},
						GroupRef: appv1.GroupRef{Name: group.Name, UID: string(group.UID), Cluster: group.Spec.Cluster, Namespace: group.Namespace},
						Approval: requested.Spec.Approval,
					},
				}, requested.Spec.Approval)
			fail(c, http.StatusBadRequest, "namespace-grain workspaces do not support approval policies")
			return
		}
	} else if err := permission.ValidateSandboxTTL(requested.Spec.Sandbox.TTL, group.Spec.Agent.MaxSessionTTL); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	storageKey := clientKey(addr.StorageNamespace, requested.Metadata.Name)
	previous := &appv1.AgentSession{}
	oldErr := cli.Direct().Get(c.Request.Context(), storageKey, previous)
	if oldErr != nil && !apierrors.IsNotFound(oldErr) {
		fail(c, http.StatusInternalServerError, "reading the existing session: %s", oldErr.Error())
		return
	}
	oldExists := oldErr == nil
	if oldExists && !requested.Recreate {
		fail(c, http.StatusConflict, "the session %s/%s already exists; revoke it and use rebuild to replace a terminal session", addr.MemberNamespace, requested.Metadata.Name)
		return
	}
	var rebuildFrom *appv1.AgentSession
	ownerClient := requested.Spec.Owner.Client
	sandboxSpec := requested.Spec.Sandbox
	sandboxSpec.Enabled = &sandbox
	if oldExists && requested.Recreate {
		switch {
		case previous.Spec.GroupRef.UID != string(group.UID) || previous.Spec.GroupRef.Cluster != group.Spec.Cluster:
			auditSessionRebuild(c, user, "refused", "the same-name session belongs to another group", previous, nil, requested.Spec.Approval)
			fail(c, http.StatusConflict, "the session %s/%s belongs to another group and cannot be rebuilt here", addr.MemberNamespace, requested.Metadata.Name)
			return
		case previous.Spec.Owner.User != user:
			auditSessionRebuild(c, user, "refused", "only the owner of the terminal session may rebuild it", previous, nil, requested.Spec.Approval)
			fail(c, http.StatusForbidden, "only the owner of the terminal session may rebuild it")
			return
		case previous.Status.Phase != appv1.SessionPhaseRevoked && previous.Status.Phase != appv1.SessionPhaseExpired:
			auditSessionRebuild(c, user, "refused", "only a terminal session may be rebuilt; revoke it first or wait for expiry", previous, nil, requested.Spec.Approval)
			fail(c, http.StatusConflict, "the session %s/%s is %s; only a terminal session may be rebuilt (revoke it first or wait for expiry)", addr.MemberNamespace, requested.Metadata.Name, previous.Status.Phase)
			return
		}
		rebuildFrom = previous.DeepCopy()
		if ownerClient == "" {
			ownerClient = rebuildFrom.Spec.Owner.Client
		}
		// A rebuild is the same session's successor: keep its tool allowlist and
		// sandbox lifetime unless the request chose new ones for a new sandbox
		// setting.
		if len(requested.Spec.Tools) == 0 && sandbox == rebuildFrom.WantsSandbox() && len(rebuildFrom.Spec.Tools) > 0 {
			tools = append([]appv1.ToolName(nil), rebuildFrom.Spec.Tools...)
			if err := validateTools(tools); err != nil {
				fail(c, http.StatusBadRequest, "%s", err.Error())
				return
			}
			if grain {
				if disallowed := agentgrain.GrainDisallowedTools(tools); len(disallowed) > 0 {
					names := make([]string, 0, len(disallowed))
					for _, tool := range disallowed {
						names = append(names, string(tool))
					}
					fail(c, http.StatusBadRequest, "namespace-grain sessions support readonly tools only; the tool(s) %s are not available in this workspace", strings.Join(names, ", "))
					return
				}
			}
		}

	}

	// Permission is checked, never widened: a resource-group create already
	// required the create verb above. The approval block is shape-validated here
	// and by the webhook; its live member facts are resolved on the write path
	// so a refusal cannot store a policy the caller may not hold.
	if err := validateSessionApprovalShape(requested.Spec.Approval); err != nil {
		if rebuildFrom != nil {
			auditSessionRebuild(c, user, "refused", err.Error(), rebuildFrom, nil, requested.Spec.Approval)
		} else {
			auditSessionApprovalMutation(c, audit.CreateAgentSessionModificationApproval, user, "create", "refused", err.Error(),
				&appv1.AgentSession{
					ObjectMeta: metav1.ObjectMeta{Namespace: addr.StorageNamespace, Name: requested.Metadata.Name},
					Spec: appv1.AgentSessionSpec{
						Owner:    appv1.SessionOwner{User: user},
						GroupRef: appv1.GroupRef{Name: group.Name, UID: string(group.UID), Cluster: group.Spec.Cluster, Namespace: group.Namespace},
						Approval: requested.Spec.Approval,
					},
				}, requested.Spec.Approval)
		}
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	var sessionTTL *metav1.Duration
	if requested.Spec.TTL != nil {
		sessionTTL = &metav1.Duration{Duration: requested.Spec.TTL.Duration}
	}
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: addr.StorageNamespace,
			Name:      requested.Metadata.Name,
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{
				User:   user,
				Client: ownerClient,
			},
			Scope: &sessionScope,
			GroupRef: appv1.GroupRef{
				Name:      group.Name,
				UID:       string(group.UID),
				Cluster:   group.Spec.Cluster,
				Namespace: group.Namespace,
			},
			Selection:               normalizedSessionSelection(requested.Spec.Selection),
			Capabilities:            append([]appv1.SessionCapability(nil), requested.Spec.Capabilities...),
			EnvironmentCapabilities: append([]appv1.EnvironmentCapability(nil), requested.Spec.EnvironmentCapabilities...),
			Tools:                   tools,
			Approval:                requested.Spec.Approval.DeepCopy(),
			Permissions:             requested.Spec.Permissions.DeepCopy(),
			TTL:                     sessionTTL,
		},
	}
	if rebuildFrom != nil && !sandbox {
		// A rebuild is the same session's successor: inherit the parts of the
		// three-level model the new request left unstated. A request that names
		// a new narrowing still wins; the scope identity is the same because the
		// rebuild was accepted against the same group.
		if session.Spec.Scope == nil && rebuildFrom.Spec.Scope != nil {
			session.Spec.Scope = rebuildFrom.Spec.Scope.DeepCopy()
		}
		if session.Spec.Selection == nil && rebuildFrom.Spec.Selection != nil {
			session.Spec.Selection = rebuildFrom.Spec.Selection.DeepCopy()
		}
		if len(session.Spec.Capabilities) == 0 && len(rebuildFrom.Spec.Capabilities) > 0 {
			session.Spec.Capabilities = append([]appv1.SessionCapability(nil), rebuildFrom.Spec.Capabilities...)
		}
		if requested.Spec.EnvironmentCapabilities == nil && rebuildFrom.Spec.EnvironmentCapabilities != nil {
			session.Spec.EnvironmentCapabilities = append([]appv1.EnvironmentCapability(nil), rebuildFrom.Spec.EnvironmentCapabilities...)
		}
		if session.Spec.Permissions == nil {
			session.Spec.Permissions = rebuildFrom.Spec.Permissions.DeepCopy()
		}
		if !requested.resetApproval && session.Spec.Approval == nil && rebuildFrom.Spec.Approval != nil {
			session.Spec.Approval = rebuildFrom.Spec.Approval.DeepCopy()
		}
		if !requested.resetTTL && session.Spec.TTL == nil && rebuildFrom.Spec.TTL != nil {
			if err := permission.ValidateSessionTTL(rebuildFrom.Spec.TTL, group.Spec.Agent.MaxSessionTTL); err != nil {
				fail(c, http.StatusBadRequest, "%s", err.Error())
				return
			}
			session.Spec.TTL = rebuildFrom.Spec.TTL.DeepCopy()
		}
	}
	if rebuildFrom != nil {
		// Rebuilding an AI-workbench session keeps the markers that let the AI
		// surface and its TTL apply to the replacement; ordinary sessions carry
		// none.
		if rebuildFrom.Labels[aiAccessLabel] == "true" {
			session.Labels = map[string]string{aiAccessLabel: "true"}
		}
		if preset := rebuildFrom.Annotations[aiPresetAnnotation]; preset != "" {
			session.Annotations = map[string]string{aiPresetAnnotation: preset}
		}
		if ttl := rebuildFrom.Annotations[aiTTLAnnotation]; ttl != "" && !requested.resetTTL && requested.Spec.TTL == nil {
			if session.Annotations == nil {
				session.Annotations = map[string]string{}
			}
			session.Annotations[aiTTLAnnotation] = ttl
		}
	}
	if grain {
		agentgrain.ApplyAddress(session, addr)
	} else {
		session.Spec.Sandbox = sandboxSpec
		if sandbox {
			if !setReplicaSelection(c, session, requested.ReplicaUIDs) {
				return
			}
		}
	}

	if !validateSessionObjects(c, session) {
		return
	}
	if rebuildFrom != nil {
		uid := rebuildFrom.UID
		if err := cli.Direct().Delete(c.Request.Context(), rebuildFrom, client.Preconditions{UID: &uid}); err != nil {
			auditSessionRebuild(c, user, "refused", "deleting the terminal session failed: "+err.Error(), rebuildFrom, nil, requested.Spec.Approval)
			if apierrors.IsConflict(err) {
				fail(c, http.StatusConflict, "the terminal session changed while rebuilding; refresh and retry")
				return
			}
			if apierrors.IsNotFound(err) {
				fail(c, http.StatusConflict, "the terminal session disappeared while rebuilding; retry")
				return
			}
			fail(c, http.StatusInternalServerError, "deleting the terminal session before rebuild: %s", err.Error())
			return
		}
		// The object carries a finalizer until its sandbox is disposed of, and
		// the name cannot be reused before the old object is gone.
		deadline := time.Now().Add(30 * time.Second)
		for {
			probe := &appv1.AgentSession{}
			probeErr := cli.Direct().Get(c.Request.Context(), storageKey, probe)
			if apierrors.IsNotFound(probeErr) {
				break
			}
			if probeErr != nil {
				fail(c, http.StatusInternalServerError, "waiting for the terminal session to be removed: %s", probeErr.Error())
				return
			}
			if time.Now().After(deadline) {
				reason := "the old session is still being cleaned up; retry the rebuild"
				auditSessionRebuild(c, user, "refused", reason, rebuildFrom, nil, requested.Spec.Approval)
				fail(c, http.StatusConflict, "%s", reason)
				return
			}
			select {
			case <-c.Request.Context().Done():
				fail(c, http.StatusGatewayTimeout, "waiting for the old session to be removed: %s", c.Request.Context().Err().Error())
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}

	if err := cli.Direct().Create(c.Request.Context(), session); err != nil {
		if rebuildFrom != nil {
			auditSessionRebuild(c, user, "refused", "creating the replacement session failed: "+err.Error(), rebuildFrom, nil, requested.Spec.Approval)
		}
		if apierrors.IsAlreadyExists(err) {
			fail(c, http.StatusConflict, "the session %s/%s already exists", addr.MemberNamespace, session.Name)
			return
		}
		fail(c, http.StatusInternalServerError, "creating the agent session: %s", err.Error())
		return
	}

	// The phase is reported rather than stored: a status subresource is the
	// controller's to write, and a creation that wrote it itself would race the
	// pass that decides whether the session can become Ready at all.
	session.Status.Phase = appv1.SessionPhasePending
	presentSession(addr, session)
	if rebuildFrom != nil {
		auditSessionRebuild(c, user, "ok", "", rebuildFrom, session, session.Spec.Approval)
	} else if session.Spec.Approval != nil {
		auditSessionApprovalMutation(c, audit.CreateAgentSessionModificationApproval, user, "create", "ok", "", session, session.Spec.Approval)
	}
	succeedAccepted(c, gin.H{"session": session})
}

// getSession answers one session.
func (h *Handler) getSession(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	session, addr, found := getSessionObject(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	cluster, err := sessionCluster(session)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	if !authorizeNow(c, cluster, user, constants.GetVerb, addr.MemberNamespace, "agentsessions", "") {
		return
	}

	presentSession(addr, session)
	succeed(c, session)
}

// revokeSession ends a session before its expiry.
//
// The object is kept: a session that was revoked is a record of what an agent
// did, and deleting it would delete the record together with the authority. What
// ends is the token: the phase stops being Ready and the recorded jti is
// cleared, so the next call with that token is refused even though it has not
// expired.
func (h *Handler) revokeSession(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	session, addr, found := getSessionObject(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	cluster, err := sessionCluster(session)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	if !authorizeNow(c, cluster, user, constants.DeleteVerb, addr.MemberNamespace, "agentsessions", "") {
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	updated, err := revokeSessionStatus(c.Request.Context(), cli.Direct(), session.Namespace, session.Name)
	if err != nil {
		fail(c, http.StatusInternalServerError, "revoking the agent session: %s", err.Error())
		return
	}

	presentSession(addr, updated)
	succeed(c, updated)
}

// revokeSessionStatus marks a session Revoked and clears its token id against
// the latest object. A controller status write that was already in flight from
// a Ready snapshot can race the human revoke; retrying on conflict makes the
// revocation win, and the controller's terminal guard then keeps it final.
func revokeSessionStatus(ctx context.Context, direct client.Client, namespace, name string) (*appv1.AgentSession, error) {
	var updated *appv1.AgentSession
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.AgentSession{}
		if err := direct.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, current); err != nil {
			return err
		}
		current.Status.Phase = appv1.SessionPhaseRevoked
		current.Status.TokenJTI = ""
		if err := direct.Status().Update(ctx, current); err != nil {
			return err
		}
		updated = current
		return nil
	})
	return updated, err
}

// issueToken issues the one token a session may carry, or rotates the one it has.
//
// Only a Ready session gets a token. That ordering is the point of the human
// API: a sandbox session's namespace and its UID do not exist when the session is
// created, and the token carries both, so a token signed at creation would be one
// the platform's verifier refuses. The token itself is never stored — the object
// records its id, which is what makes it revocable, and the string is answered
// once and never again.
func (h *Handler) issueToken(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	session, addr, found := getSessionObject(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	cluster, err := sessionCluster(session)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	if !authorizeNow(c, cluster, user, constants.UpdateVerb, addr.MemberNamespace, "agentsessions", "status") {
		return
	}

	if session.Status.Phase != appv1.SessionPhaseReady {
		fail(c, http.StatusConflict, "the session is %s, and a token is issued only once it is %s",
			session.Status.Phase, appv1.SessionPhaseReady)
		return
	}

	secret := env.MCPTokenSecret()
	if secret == "" {
		fail(c, http.StatusInternalServerError, "the platform has no token signing secret, so no token can be issued")
		return
	}

	jti, err := mcp.NewJTI()
	if err != nil {
		fail(c, http.StatusInternalServerError, "minting the token id: %s", err.Error())
		return
	}

	claims, err := func() (mcp.SessionClaims, error) {
		facts, err := agentmw.SessionFacts(session)
		if err != nil {
			return mcp.SessionClaims{}, err
		}
		return mcp.SessionClaimsOfWith(session, jti, time.Now(), facts)
	}()
	if err != nil {
		// The session says it is Ready but does not carry what a token has to
		// state. That is a session that is not usable yet, which is the same
		// answer as a session that is not Ready rather than a server fault.
		fail(c, http.StatusConflict, "the session cannot be issued a token yet: %s", err.Error())
		return
	}

	token, err := mcp.SignSession(secret, claims)
	if err != nil {
		fail(c, http.StatusInternalServerError, "signing the token: %s", err.Error())
		return
	}

	session.Status.TokenJTI = jti
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Status().Update(c.Request.Context(), session); err != nil {
		fail(c, http.StatusInternalServerError, "recording the token id: %s", err.Error())
		return
	}

	presentSession(addr, session)
	succeed(c, gin.H{"token": token, "session": session})
}

// validateTools refuses a tool list the platform does not offer.
//
// The enum on the CRD refuses these too, but it refuses them as an unreadable
// object, and the person who wrote the list is better served by an answer that
// says which name is not a tool.
func validateTools(tools []appv1.ToolName) error {
	known := make(map[appv1.ToolName]bool, len(appv1.ToolNames()))
	for _, name := range appv1.ToolNames() {
		known[name] = true
	}
	for _, name := range tools {
		if !known[name] && !mcp.IsBusinessTool(name) {
			return errString("the session asks for tool " + string(name) + ", which is not one of the tools the platform offers")
		}
	}
	return nil
}

func setReplicaSelection(c *gin.Context, s *appv1.AgentSession, ids []string) bool {
	if !replica.IsolationAvailable(s.Spec.GroupRef.Cluster) {
		fail(c, 403, "集群尚未确认沙箱网络和运行环境隔离，请联系管理员")
		return false
	}
	if s.Annotations == nil {
		s.Annotations = map[string]string{}
	}
	value := "*"
	if ids != nil {
		if len(ids) == 0 {
			fail(c, http.StatusBadRequest, "choose at least one resource to replicate")
			return false
		}
		for _, id := range ids {
			if id == "" || strings.ContainsAny(id, ",*") {
				fail(c, http.StatusBadRequest, "invalid replica UID")
				return false
			}
		}
		value = strings.Join(ids, ",")
	}
	s.Annotations[replica.ReplicaSelection] = value
	return true
}
