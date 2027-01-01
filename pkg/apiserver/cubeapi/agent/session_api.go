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
	replica "github.com/kubecube-io/kubecube/pkg/sandbox"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/permission"
	permscope "github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// listAgentSessions answers the sessions a person may see, across the scopes
// and namespaces. A session the caller may not read is left out rather than
// counted, because a count of invisible records is still a disclosure.
func (h *Handler) listAgentSessions(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	namespace := c.Query("namespace")
	cluster := requestCluster(c)
	if _, grain := agentgrain.GrainManagedNamespace(cluster); grain {
		if namespace == "" {
			namespace, _ = agentgrain.GrainManagedNamespace(cluster)
		}
		addr, ok := resolveAgentAddress(c, cluster, namespace)
		if !ok {
			return
		}
		list := &appv1.AgentSessionList{}
		if err := cli.Direct().List(c.Request.Context(), list, client.InNamespace(addr.StorageNamespace)); err != nil {
			fail(c, http.StatusInternalServerError, "listing agent sessions: %s", err.Error())
			return
		}
		items := make([]appv1.AgentSession, 0, len(list.Items))
		for i := range list.Items {
			session := &list.Items[i]
			if !sessionIsResourceGroupScoped(session) {
				continue
			}
			target, err := agentgrain.TargetNamespaceOfSession(session)
			if err != nil || session.Spec.GroupRef.Cluster != addr.Cluster || target != addr.MemberNamespace {
				continue
			}
			if !sessionVisibleTo(c, user, session) {
				continue
			}
			presentSession(addr, session)
			items = append(items, *session)
		}
		succeed(c, listResult{Total: len(items), Items: items})
		return
	}

	opts := make([]client.ListOption, 0, 1)
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	list := &appv1.AgentSessionList{}
	if err := cli.Direct().List(c.Request.Context(), list, opts...); err != nil {
		fail(c, http.StatusInternalServerError, "listing agent sessions: %s", err.Error())
		return
	}

	items := make([]appv1.AgentSession, 0, len(list.Items))
	for i := range list.Items {
		session := &list.Items[i]
		// The synthetic storage namespaces of a namespace-grain workspace are
		// not a place the ordinary API enumerates.
		if session.Annotations[constants.AgentMemberNamespaceAnnotation] != "" {
			continue
		}
		if !sessionVisibleTo(c, user, session) {
			continue
		}
		items = append(items, *session)
	}
	succeed(c, listResult{Total: len(items), Items: items})
}

// sessionVisibleTo answers whether a caller may read one session. The rule is
// the same per-object RBAC check the single-session route uses, applied without
// answering the request, so one unreadable row does not fail the list.
func sessionVisibleTo(c *gin.Context, user string, session *appv1.AgentSession) bool {
	cluster, err := sessionCluster(session)
	if err != nil {
		return false
	}
	return authorizeQuiet(c, cluster, user, constants.GetVerb, sessionAuthNamespace(session), "agentsessions", "")
}

// createAgentSession is the unified creation entry. A resource-group scope
// keeps the legacy group path; a tenant or project scope is created in the
// control plane namespace of that object.
func (h *Handler) createAgentSession(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	requested := &createSessionRequest{}
	if err := decodeBody(c, requested); err != nil {
		fail(c, http.StatusBadRequest, "the session could not be read: %s", err.Error())
		return
	}
	if requested.Metadata.Name == "" {
		fail(c, http.StatusBadRequest, "the session names no object")
		return
	}
	if err := validateScopedSessionFields(&requested.Spec); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	scope := requested.Spec.Scope
	if scope != nil && scope.Kind != "" && scope.Kind != appv1.SessionScopeKindResourceGroup {
		h.createControlPlaneSession(c, user, requested)
		return
	}

	group, addr, ok := h.resolveRequestedGroup(c, user, requested)
	if !ok {
		return
	}
	h.createSessionForGroup(c, user, group, addr, requested)
}

// resolveRequestedGroup resolves the group a create or preview request names
// and applies the create boundary on it.
func (h *Handler) resolveRequestedGroup(c *gin.Context, user string, requested *createSessionRequest) (*appv1.ResourceGroup, agentgrain.Address, bool) {
	cluster, namespace, name, uid := groupRequestIdentity(c, requested)
	if name == "" {
		fail(c, http.StatusBadRequest, "the session scope names no resource group")
		return nil, agentgrain.Address{}, false
	}
	if namespace == "" {
		fail(c, http.StatusBadRequest, "the resource-group scope names no namespace")
		return nil, agentgrain.Address{}, false
	}
	group, addr, found := getGroup(c.Request.Context(), c, cluster, namespace, name)
	if !found {
		return nil, agentgrain.Address{}, false
	}
	if uid != "" && uid != string(group.UID) {
		fail(c, http.StatusConflict, "the scope names group UID %q and the group is %q", uid, group.UID)
		return nil, agentgrain.Address{}, false
	}
	if err := validateResourceGroupScope(requested.Spec.Scope, group, addr.MemberNamespace); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return nil, agentgrain.Address{}, false
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.CreateVerb, addr.MemberNamespace, "agentsessions", "") {
		return nil, agentgrain.Address{}, false
	}
	return group, addr, true
}

// groupRequestIdentity reads the group a create request names from the new
// scope first and the legacy groupRef second.
func groupRequestIdentity(c *gin.Context, requested *createSessionRequest) (cluster, namespace, name, uid string) {
	if requested == nil {
		return "", "", "", ""
	}
	if requested.Spec.Scope != nil {
		cluster = requested.Spec.Scope.Ref.Cluster
		namespace = requested.Spec.Scope.Ref.Namespace
		name = requested.Spec.Scope.Ref.Name
		uid = requested.Spec.Scope.Ref.UID
	}
	if name == "" {
		name = requested.Spec.GroupRef.Name
	}
	if uid == "" {
		uid = requested.Spec.GroupRef.UID
	}
	if namespace == "" {
		namespace = requested.Spec.GroupRef.Namespace
	}
	if cluster == "" {
		cluster = requested.Spec.GroupRef.Cluster
	}
	if namespace == "" {
		namespace = requested.Metadata.Namespace
	}
	if namespace == "" {
		namespace = c.Query("namespace")
	}
	if cluster == "" {
		cluster = requestCluster(c)
	}
	return cluster, namespace, name, uid
}

// controlPlaneTarget is the resolved tenant or project a non-group session is
// bound to. The storage namespace is the control-plane namespace that holds
// the session object.
type controlPlaneTarget struct {
	tenant    string
	kind      appv1.SessionScopeKind
	name      string
	uid       string
	namespace string
}

// resolveControlPlaneTarget reads the tenant or project an explicit scope
// names and confirms the immutable identity.
func resolveControlPlaneTarget(c *gin.Context, scope *appv1.SessionScope) (*controlPlaneTarget, bool) {
	if scope == nil || scope.Ref.Name == "" {
		fail(c, http.StatusBadRequest, "the session scope names no tenant or project")
		return nil, false
	}
	if scope.Kind != appv1.SessionScopeKindTenant && scope.Kind != appv1.SessionScopeKindProject {
		fail(c, http.StatusBadRequest, "the session scope kind %q is not Tenant or Project", scope.Kind)
		return nil, false
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}

	target := &controlPlaneTarget{kind: scope.Kind}
	switch scope.Kind {
	case appv1.SessionScopeKindTenant:
		tenant := &tenantv1.Tenant{}
		if err := cli.Direct().Get(c.Request.Context(), types.NamespacedName{Name: scope.Ref.Name}, tenant); err != nil {
			failNotFound(c, "tenant", err)
			return nil, false
		}
		if scope.Ref.UID != "" && scope.Ref.UID != string(tenant.UID) {
			fail(c, http.StatusConflict, "the scope names tenant UID %q and the tenant is %q", scope.Ref.UID, tenant.UID)
			return nil, false
		}
		if tenant.UID == "" {
			fail(c, http.StatusConflict, "the tenant %s has no UID yet, so a session cannot be bound to it", tenant.Name)
			return nil, false
		}
		target.tenant = tenant.Name
		target.name = tenant.Name
		target.uid = string(tenant.UID)
		target.namespace = tenant.Spec.Namespace
		if target.namespace == "" {
			target.namespace = constants.TenantNsPrefix + tenant.Name
		}
	case appv1.SessionScopeKindProject:
		project := &tenantv1.Project{}
		if err := cli.Direct().Get(c.Request.Context(), types.NamespacedName{Name: scope.Ref.Name}, project); err != nil {
			failNotFound(c, "project", err)
			return nil, false
		}
		if scope.Ref.UID != "" && scope.Ref.UID != string(project.UID) {
			fail(c, http.StatusConflict, "the scope names project UID %q and the project is %q", scope.Ref.UID, project.UID)
			return nil, false
		}
		if project.UID == "" {
			fail(c, http.StatusConflict, "the project %s has no UID yet, so a session cannot be bound to it", project.Name)
			return nil, false
		}
		target.tenant = project.Labels[constants.TenantLabel]
		target.name = project.Name
		target.uid = string(project.UID)
		target.namespace = project.Spec.Namespace
		if target.namespace == "" {
			target.namespace = constants.ProjectNsPrefix + project.Name
		}
	}
	return target, true
}

// createControlPlaneSession creates a tenant- or project-scoped session in the
// control-plane namespace of that object.
func (h *Handler) createControlPlaneSession(c *gin.Context, user string, requested *createSessionRequest) {
	target, ok := resolveControlPlaneTarget(c, requested.Spec.Scope)
	if !ok {
		return
	}
	if !authorizeNow(c, constants.LocalCluster, user, constants.CreateVerb, target.namespace, "agentsessions", "") {
		return
	}
	session, ok := buildControlPlaneSession(c, user, requested, target)
	if !ok {
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	storageKey := clientKey(target.namespace, session.Name)
	previous := &appv1.AgentSession{}
	oldErr := cli.Direct().Get(c.Request.Context(), storageKey, previous)
	if oldErr != nil && !apierrors.IsNotFound(oldErr) {
		fail(c, http.StatusInternalServerError, "reading the existing session: %s", oldErr.Error())
		return
	}
	if oldErr == nil {
		if !requested.Recreate {
			fail(c, http.StatusConflict, "the session %s/%s already exists; revoke it and use rebuild to replace a terminal session", target.namespace, session.Name)
			return
		}
		// A rebuild is the same session's successor: inherit the configuration
		// the new request left unstated.
		if len(requested.Spec.Tools) == 0 && len(previous.Spec.Tools) > 0 {
			session.Spec.Tools = append([]appv1.ToolName(nil), previous.Spec.Tools...)
		}
		if session.Spec.Selection == nil && previous.Spec.Selection != nil {
			session.Spec.Selection = previous.Spec.Selection.DeepCopy()
		}
		if len(session.Spec.Capabilities) == 0 && len(previous.Spec.Capabilities) > 0 {
			session.Spec.Capabilities = append([]appv1.SessionCapability(nil), previous.Spec.Capabilities...)
		}
		if session.Spec.Permissions == nil {
			session.Spec.Permissions = previous.Spec.Permissions.DeepCopy()
		}
		if !requested.resetApproval && session.Spec.Approval == nil && previous.Spec.Approval != nil {
			session.Spec.Approval = previous.Spec.Approval.DeepCopy()
		}
		if !requested.resetTTL && session.Spec.TTL == nil && previous.Spec.TTL != nil {
			session.Spec.TTL = &metav1.Duration{Duration: previous.Spec.TTL.Duration}
		}
		prevScope, _ := previous.EffectiveScope()
		if prevScope.Kind != target.kind || prevScope.Ref.UID != target.uid {
			fail(c, http.StatusConflict, "the same-name session belongs to another scope and cannot be rebuilt here")
			return
		}
		if previous.Spec.Owner.User != user {
			fail(c, http.StatusForbidden, "only the owner of the terminal session may rebuild it")
			return
		}
		if previous.Status.Phase != appv1.SessionPhaseRevoked && previous.Status.Phase != appv1.SessionPhaseExpired {
			fail(c, http.StatusConflict, "the session %s/%s is %s; only a terminal session may be rebuilt", target.namespace, session.Name, previous.Status.Phase)
			return
		}
		if !validateSessionObjects(c, session) {
			return
		}
		uid := previous.UID
		if err := cli.Direct().Delete(c.Request.Context(), previous, client.Preconditions{UID: &uid}); err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				fail(c, http.StatusConflict, "the terminal session changed while rebuilding; refresh and retry")
				return
			}
			fail(c, http.StatusInternalServerError, "deleting the terminal session before rebuild: %s", err.Error())
			return
		}
		if err := waitForSessionGone(c, cli.Direct(), storageKey); err != nil {
			fail(c, http.StatusInternalServerError, "%s", err.Error())
			return
		}
	}
	if oldErr != nil && !validateSessionObjects(c, session) {
		return
	}
	if err := cli.Direct().Create(c.Request.Context(), session); err != nil {
		if apierrors.IsAlreadyExists(err) {
			fail(c, http.StatusConflict, "the session %s/%s already exists", target.namespace, session.Name)
			return
		}
		fail(c, http.StatusInternalServerError, "creating the agent session: %s", err.Error())
		return
	}
	session.Status.Phase = appv1.SessionPhasePending
	succeedAccepted(c, gin.H{"session": session})
}

// buildControlPlaneSession validates and assembles a tenant or project session
// without writing it. The preview route shares this so it cannot describe a
// session the create route would refuse.
func buildControlPlaneSession(c *gin.Context, user string, requested *createSessionRequest, target *controlPlaneTarget) (*appv1.AgentSession, bool) {
	if target == nil {
		return nil, false
	}
	if requested.Spec.AgentEnvGateway != nil {
		if err := checkGatewayOwner(c.Request.Context(), user, requested.Spec.AgentEnvGateway, target); err != nil {
			fail(c, http.StatusForbidden, "%s", err.Error())
			return nil, false
		}
	}
	if err := validateSessionApprovalShape(requested.Spec.Approval); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return nil, false
	}

	if requested.Spec.Sandbox.Enabled != nil && *requested.Spec.Sandbox.Enabled || requested.Spec.Sandbox.TTL != nil {
		fail(c, http.StatusBadRequest, "tenant and project sessions have no sandbox")
		return nil, false
	}

	scope := appv1.SessionScope{
		Kind: target.kind,
		Ref: appv1.ScopeRef{
			Name:      target.name,
			UID:       target.uid,
			Namespace: target.namespace,
		},
	}
	if requested.Spec.Scope != nil {
		scope.Ref.Cluster = requested.Spec.Scope.Ref.Cluster
	}
	if err := permission.ValidateSessionTTL(requested.Spec.TTL, nil); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return nil, false
	}

	tools := requested.Spec.Tools
	if len(tools) == 0 {
		tools = defaultScopedSessionTools(target.kind, requested.Spec.Capabilities)
	}
	if err := validateTools(tools); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return nil, false
	}
	for _, tool := range tools {
		if !permscope.ScopeAllowsTool(permscope.Kind(target.kind), tool) && !businessAllows(&requested.Spec, string(tool)) {
			fail(c, http.StatusBadRequest, "a %s session cannot use the tool %s", target.kind, tool)
			return nil, false
		}
	}

	var sessionTTL *metav1.Duration
	if requested.Spec.TTL != nil {
		sessionTTL = &metav1.Duration{Duration: requested.Spec.TTL.Duration}
	}
	sandboxDisabled := false
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: target.namespace,
			Name:      requested.Metadata.Name,
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{
				User:   user,
				Client: requested.Spec.Owner.Client,
			},
			Scope:           &scope,
			Selection:       normalizedSessionSelection(requested.Spec.Selection),
			Capabilities:    append([]appv1.SessionCapability(nil), requested.Spec.Capabilities...),
			AgentEnvGateway: requested.Spec.AgentEnvGateway.DeepCopy(),
			Tools:           tools,
			Approval:        requested.Spec.Approval.DeepCopy(),
			Permissions:     requested.Spec.Permissions.DeepCopy(),
			Sandbox:         appv1.SandboxSpec{Enabled: &sandboxDisabled},
			TTL:             sessionTTL,
		},
	}
	return session, true
}

// previewAgentSession answers the effective permissions a not-yet-created
// session would have. It writes nothing; every fact it reads is live.
func (h *Handler) previewAgentSession(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	requested := &createSessionRequest{}
	if err := decodeBody(c, requested); err != nil {
		fail(c, http.StatusBadRequest, "the session could not be read: %s", err.Error())
		return
	}
	if requested.Metadata.Name == "" {
		requested.Metadata.Name = "preview"
	}
	if err := validateScopedSessionFields(&requested.Spec); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	var candidate *appv1.AgentSession
	scope := requested.Spec.Scope
	if scope != nil && scope.Kind != "" && scope.Kind != appv1.SessionScopeKindResourceGroup {
		target, ok := resolveControlPlaneTarget(c, scope)
		if !ok {
			return
		}
		if !authorizeNow(c, constants.LocalCluster, user, constants.CreateVerb, target.namespace, "agentsessions", "") {
			return
		}
		candidate, ok = buildControlPlaneSession(c, user, requested, target)
		if !ok {
			return
		}
	} else {
		group, addr, ok := h.resolveRequestedGroup(c, user, requested)
		if !ok {
			return
		}
		candidate, ok = buildGroupPreviewSession(c, user, group, addr, requested)
		if !ok {
			return
		}
	}

	if !validateSessionObjects(c, candidate) {
		return
	}
	resolver, group, objects, err := buildSessionResolver(c.Request.Context(), candidate)
	if err != nil {
		fail(c, http.StatusBadGateway, "computing the session's effective permissions: %s", err.Error())
		return
	}
	view := computeEffectivePermissions(c.Request.Context(), candidate, group, resolver, objects)
	view.previewOperations(c.Request.Context(), candidate, group, resolver, requested.PreviewOperations)
	if candidate.WantsSandbox() {
		if !setReplicaSelection(c, candidate, requested.ReplicaUIDs) {
			return
		}
		cli, err := sandboxPlatformClientOf(candidate.Spec.GroupRef.Cluster)
		if err != nil {
			fail(c, http.StatusBadGateway, "%s", err.Error())
			return
		}
		view.Replicas, err = replica.Plan(c.Request.Context(), cli, group, candidate, "preview")
		if err != nil {
			fail(c, http.StatusBadGateway, "%s", err.Error())
			return
		}
		for i := range view.Replicas {
			view.Replicas[i].Original = nil
			view.Replicas[i].Initial = nil
		}
	}
	view.Preview = true
	succeed(c, view)
}

// buildGroupPreviewSession is the no-write form of the group creation path for
// the preview route. It applies the same validations, defaults and owner rule.
func buildGroupPreviewSession(c *gin.Context, user string, group *appv1.ResourceGroup, addr agentgrain.Address, requested *createSessionRequest) (*appv1.AgentSession, bool) {
	if string(group.UID) == "" {
		fail(c, http.StatusConflict, "the group %s/%s has no UID yet, so a session cannot be bound to it", addr.MemberNamespace, group.Name)
		return nil, false
	}
	grain := addr.Grain || agentgrain.IsGrainGroup(group)
	sandbox := requested.Spec.Sandbox.Enabled != nil && *requested.Spec.Sandbox.Enabled
	if grain && sandbox {
		fail(c, http.StatusBadRequest, "namespace-grain workspaces support readonly sessions only; sandbox is not available")
		return nil, false
	}
	if err := validateResourceGroupScope(requested.Spec.Scope, group, addr.MemberNamespace); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return nil, false
	}
	bound := canonicalResourceGroupScope(group)
	if err := permission.ValidateSessionTTL(requested.Spec.TTL, group.Spec.Agent.MaxSessionTTL); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return nil, false
	}
	if err := permission.ValidateSandboxTTL(requested.Spec.Sandbox.TTL, group.Spec.Agent.MaxSessionTTL); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return nil, false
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
		return nil, false
	}
	if grain {
		if requested.Spec.Sandbox.TTL != nil {
			fail(c, http.StatusBadRequest, "namespace-grain sessions have no sandbox, so sandbox.ttl does not apply")
			return nil, false
		}
		if disallowed := agentgrain.GrainDisallowedTools(tools); len(disallowed) > 0 {
			fail(c, http.StatusBadRequest, "namespace-grain sessions support readonly tools only")
			return nil, false
		}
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
				Client: requested.Spec.Owner.Client,
			},
			Scope: &bound,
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
	if !grain {
		session.Spec.Sandbox = requested.Spec.Sandbox
		session.Spec.Sandbox.Enabled = &sandbox
	} else {
		agentgrain.ApplyAddress(session, addr)
	}
	return session, true
}

// effectiveSessionPermissions answers one existing session's live effective
// permissions. The policy is recomputed on every call.
func (h *Handler) effectiveSessionPermissions(c *gin.Context) {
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
	resolver, group, objects, err := buildSessionResolver(c.Request.Context(), session)
	if err != nil {
		fail(c, http.StatusBadGateway, "computing the session's effective permissions: %s", err.Error())
		return
	}
	presented := session.DeepCopy()
	presentSession(addr, presented)
	view := computeEffectivePermissions(c.Request.Context(), presented, group, resolver, objects)
	view.previewOperations(c.Request.Context(), presented, group, resolver, nil)
	succeed(c, view)
}

// buildSessionResolver builds the live authorization state of one session. It
// is built per call rather than cached: a withdrawn grant, a released member,
// an edited selection or a changed scope must take effect on the next answer.
func buildSessionResolver(ctx context.Context, session *appv1.AgentSession) (permission.Resolver, *appv1.ResourceGroup, []*unstructured.Unstructured, error) {
	if session == nil {
		return nil, nil, nil, fmt.Errorf("no session was given")
	}
	effective, _ := session.EffectiveScope()
	var group *appv1.ResourceGroup
	var objects []*unstructured.Unstructured
	if effective.Kind == appv1.SessionScopeKindResourceGroup {
		// Discovery uses the same group identity as the permission loader.
		// Keep the original session for its scope consistency checks.
		scoped := *session
		scoped.Spec.GroupRef = appv1.GroupRef(effective.Ref)
		readGroup, err := GroupOfSession(ctx, &scoped)
		if err != nil {
			return nil, nil, nil, err
		}
		group = readGroup
		objects, err = groupObjectsOf(ctx, scoped)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	loader := permission.Loader{Facts: agentmw.FactsOf}
	if group != nil {
		loader.Group = func(context.Context, *appv1.AgentSession) (*appv1.ResourceGroup, error) {
			return group, nil
		}
		loader.Objects = func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return objects, nil
		}
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		return nil, nil, nil, err
	}
	return resolver, group, objects, nil
}

// waitForSessionGone waits for a rebuilt session's old object to be removed.
// A session carries a finalizer while its sandbox is disposed of, so the name
// cannot be reused before the old object is gone.
func waitForSessionGone(c *gin.Context, direct client.Client, key types.NamespacedName) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		probe := &appv1.AgentSession{}
		err := direct.Get(c.Request.Context(), key, probe)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("waiting for the terminal session to be removed: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the old session is still being cleaned up; retry the rebuild")
		}
		select {
		case <-c.Request.Context().Done():
			return fmt.Errorf("waiting for the old session to be removed: %w", c.Request.Context().Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}
