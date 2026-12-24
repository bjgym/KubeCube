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

// Package agent serves the two halves of the agent feature that are not
// controllers: the human-facing API a console uses to create groups, declare
// members, open sessions and issue tokens, and the read-only surface an agent
// session calls through the platform.
//
// The two halves sit in one package because they answer about the same objects
// and must agree about them. They are not the same boundary, though, and the
// difference is deliberate: the human API runs after the console's own
// authentication and authorizes every cluster-grain call against the caller's
// member RBAC (a namespace-grain call uses the pivot's platform-administrator
// boundary instead), while the agent surface runs on a session token that
// carries no cluster credential at all: it impersonates the session's owner on a
// cluster-grain member and uses the stored member credential on a readonly
// namespace-grain read path.
package agent

import (
	"context"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// appGroupVersion is where the agent's five types live. It is spelled once
// because every human-API authorization question is about a resource in it, and
// a question asked about the wrong group version resolves to nothing and is
// refused for the wrong reason.
var appGroupVersion = schema.GroupVersion{Group: "app.kubecube.io", Version: "v1"}

// Handler serves the human-facing API. It carries no state: everything it reads
// and writes lives in a cluster, and the cluster is named by the object rather
// than held here.
type Handler struct{}

// NewHandler returns the human-facing API handler.
func NewHandler() *Handler { return &Handler{} }

// AddApisTo registers the human-facing API under the platform's API root.
//
// It must be called after SetUpMiddlewares so that every route runs on the
// console's authentication: a session's token is not a person's token, and a
// route that accepted one where a person is expected would let an agent open
// sessions on its own behalf.
func (h *Handler) AddApisTo(root *gin.Engine) {
	r := root.Group(constants.ApiPathRoot)

	// Groups and their declared members.
	r.GET("/resourcegroups", h.listResourceGroups)
	r.POST("/resourcegroups", h.createResourceGroup)
	r.GET("/resourcegroups/:namespace/:name", h.getResourceGroup)
	r.GET("/resourcegroups/:namespace/:name/members", h.listMembers)
	r.GET("/resourcegroups/:namespace/:name/members/candidates", h.listMemberCandidates)
	r.PATCH("/resourcegroups/:namespace/:name", h.patchResourceGroup)
	r.DELETE("/resourcegroups/:namespace/:name", h.deleteResourceGroup)
	r.POST("/resourcegroups/:namespace/:name/members", h.declareMember)
	r.DELETE("/resourcegroups/:namespace/:name/members/:kind/:member", h.releaseMember)

	// A Helm release is a release record over a set of objects, not a
	// Kubernetes object, so it cannot be declared as a member. Association is
	// its own preview-then-confirm call: the server reads the release itself,
	// so a caller never supplies the identity it is being associated with and
	// never sees the release's stored values.
	r.POST("/resourcegroups/:namespace/:name/helm-bindings", h.bindHelmRelease)

	// Sandbox network reach is a property of one group's sandboxes. The policy
	// is stored as its own object because it is a CRD; this group-shaped API is
	// how a person configures it without learning that CRD's address.
	sandboxNetwork := r.Group("", grainUnsupported("sandbox network policies"))
	sandboxNetwork.GET("/resourcegroups/:namespace/:name/sandbox-network-policy", h.getSandboxNetworkPolicy)
	sandboxNetwork.PUT("/resourcegroups/:namespace/:name/sandbox-network-policy", h.putSandboxNetworkPolicy)
	sandboxNetwork.DELETE("/resourcegroups/:namespace/:name/sandbox-network-policy", h.deleteSandboxNetworkPolicy)

	// Sessions and the one token a session may carry.
	r.GET("/resourcegroups/:namespace/:name/sessions", h.listSessions)
	r.POST("/resourcegroups/:namespace/:name/sessions", h.createSession)
	r.GET("/agentsessions/:namespace/:name", h.getSession)
	r.DELETE("/agentsessions/:namespace/:name", h.revokeSession)
	r.POST("/agentsessions/:namespace/:name/token", h.issueToken)
	// A session's modification-approval policy is part of the session itself.
	// Only its owner edits it, and namespace-grain workspaces have no sandbox
	// or modification requests to approve.
	sessionPolicy := r.Group("", grainUnsupported("session modification approval policies"))
	sessionPolicy.PUT("/agentsessions/:namespace/:name/modification-approval", h.updateSessionModificationApproval)

	// The one-action AI access surface. A person or the composite onboarding
	// service calls these with a preset rather than a session spec; the
	// server resolves the preset, enforces the lifetime and is the only holder
	// of the issued token. The routes are authorized by resourcegroups/ai, not
	// by agentsessions.manage, so the role that may configure an AI work
	// environment cannot create or edit arbitrary sessions.
	r.GET("/resourcegroups/:namespace/:name/ai-presets", h.aiPresets)
	r.POST("/resourcegroups/:namespace/:name/ai-sessions", h.createAISession)
	r.GET("/resourcegroups/:namespace/:name/ai-sessions/:session", h.getAISession)
	r.POST("/resourcegroups/:namespace/:name/ai-sessions/:session/token", h.issueAISessionToken)
	r.POST("/resourcegroups/:namespace/:name/ai-sessions/:session/renew", h.renewAISession)
	r.POST("/resourcegroups/:namespace/:name/ai-sessions/:session/revoke", h.revokeAISession)

	// Authorizations. Reading runs a read-only session; the rest is the lifecycle
	// a person drives from the console: a Manual authorization is written by hand,
	// revoked in place, and previewed against the cluster before it is saved.
	//
	// The whole authorization/approval family is intentionally unavailable for a
	// namespace-grain workspace in this version: the workspace has no member-side
	// agent webhook and no sandbox, and the console disables these tabs. A grain
	// request gets an explicit refusal naming the limitation rather than a bare
	// permission error.
	permissions := r.Group("", grainUnsupported("manual authorizations and authorization previews"))
	permissions.GET("/resourcegroups/:namespace/:name/permission-options", h.listPermissionOptions)
	permissions.GET("/agentpermissions", h.listAgentPermissions)
	permissions.GET("/agentpermissions/:namespace/:name", h.getAgentPermission)
	permissions.POST("/agentpermissions", h.createAgentPermission)
	permissions.DELETE("/agentpermissions/:namespace/:name", h.deleteAgentPermission)
	permissions.POST("/agentpermissions/:namespace/:name/revoke", h.revokeAgentPermission)
	permissions.POST("/agentpermissions/:namespace/:name/restore", h.restoreAgentPermission)
	permissions.GET("/agentpermissions/:namespace/:name/resolved", h.resolveAgentPermission)

	// Unified session management across the three scopes. The legacy
	// /resourcegroups/:namespace/:name/sessions routes above stay as compatible
	// entries into the same creation logic.
	r.GET("/agentsessions", h.listAgentSessions)
	r.POST("/agentsessions", h.createAgentSession)
	r.POST("/agentsessions/preview", h.previewAgentSession)
	r.PATCH("/agentsessions/:namespace/:name", h.patchAgentSession)
	r.GET("/agentsessions/:namespace/:name/effective-permissions", h.effectiveSessionPermissions)
	r.POST("/agentsessions/:namespace/:name/simulate", h.simulateSession)

	// The authorization and approval family shares one route table. Permission
	// requests, modification requests, change requests and their policies are
	// registered by the approval files so an entry cannot be added on one
	// surface and forgotten on another.
	AddApprovalApisTo(r, h)
}

// checkAuthorize is the human API's authorization boundary.
//
// It is a variable so that a test can answer the question without a cluster and
// a REST mapper, which a fake cluster cannot supply. Production reads
// access.CheckAuthorize, whose refusals are the ones the API relies on.
var checkAuthorize = access.CheckAuthorize

// callerOf reads the logged-in user the console's authentication established.
func callerOf(c *gin.Context) (string, bool) {
	user := c.GetString(constants.UserName)
	return user, user != ""
}

// requireCaller refuses a request that reached a handler without an
// authenticated user. Every handler calls it first: the middleware chain is
// supposed to have run, and a handler that assumed it did would answer an
// unauthenticated request with whatever it reads next.
func requireCaller(c *gin.Context) (string, bool) {
	user, ok := callerOf(c)
	if !ok {
		response.FailReturn(c, errcode.AuthenticateError)
		return "", false
	}
	return user, true
}

// pivot returns the platform's own cluster client. The group, session and
// authorization objects live there, beside the RBAC that decides who may touch
// them; only a group's members live in the member cluster it names.
func pivot() (mgrclient.Client, error) {
	cli := clients.Interface().Kubernetes(constants.LocalCluster)
	if cli == nil {
		return nil, fmt.Errorf("the platform's own cluster client is not available")
	}
	return cli, nil
}

// authorizeNow asks whether the caller may perform one operation and answers
// the request itself when it may not.
//
// The verb, namespace and subresource are the ones RBAC names, so the built-in
// roles are what grant the operation: an item in the console's catalogue is a
// checkbox that writes those rules, and a check that asked a different question
// would be one the catalogue could not grant.
func authorizeNow(c *gin.Context, cluster, user, verb, namespace, resource, subresource string) bool {
	// A namespace-grain member cannot answer a console-user authorization
	// question: its credential cannot impersonate users and its member has no
	// agent RBAC. The pivot-side platform-administrator boundary answers instead,
	// and refuses anything it cannot verify.
	if _, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster); isNamespaceGrain {
		return requireGrainAdmin(c, cluster)
	}

	if err := checkAuthorize(c.Request.Context(), cluster, user, sessionAuthorizerAttributes(user, verb, namespace, resource, subresource)); err != nil {
		fail(c, http.StatusForbidden, "%s", err.Error())
		return false
	}
	return true
}

// sessionAuthorizerAttributes builds the RBAC question for one agent object.
func sessionAuthorizerAttributes(user, verb, namespace, resource, subresource string) *authorizer.AttributesRecord {
	return &authorizer.AttributesRecord{
		User:            &userinfo.DefaultInfo{Name: user},
		Verb:            verb,
		Namespace:       namespace,
		APIGroup:        appGroupVersion.Group,
		APIVersion:      appGroupVersion.Version,
		Resource:        resource,
		Subresource:     subresource,
		ResourceRequest: true,
	}
}

// authorizeQuiet asks the same question without answering the request. It is
// what a list uses to filter rows: one unreadable object must not turn the
// whole page into a 403.
func authorizeQuiet(c *gin.Context, cluster, user, verb, namespace, resource, subresource string) bool {
	if _, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster); isNamespaceGrain {
		_, allowed := access.NamespaceGrainUserAllowed(cluster, user)
		return allowed
	}
	return checkAuthorize(c.Request.Context(), cluster, user,
		sessionAuthorizerAttributes(user, verb, namespace, resource, subresource)) == nil
}

// getGroup reads one group and answers the request when it is not there.
//
// The request's cluster context selects the pivot storage address; the returned
// address is what callers use to present the logical namespace and to reach the
// member cluster. A namespace-grain request that names another cluster's storage
// or namespace is treated as absent rather than disclosed.
func getGroup(ctx context.Context, c *gin.Context, cluster, namespace, name string) (*appv1.ResourceGroup, agentgrain.Address, bool) {
	addr, ok := resolveAgentAddress(c, cluster, namespace)
	if !ok {
		return nil, agentgrain.Address{}, false
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, agentgrain.Address{}, false
	}

	group := &appv1.ResourceGroup{}
	if err := cli.Direct().Get(ctx, clientKey(addr.StorageNamespace, name), group); err != nil {
		failNotFound(c, "resource group", err)
		return nil, agentgrain.Address{}, false
	}
	if addr.Grain {
		target, err := agentgrain.TargetNamespaceOfGroup(group)
		if err != nil || group.Spec.Cluster != addr.Cluster || target != addr.MemberNamespace {
			fail(c, http.StatusNotFound, "the resource group was not found in this workspace")
			return nil, agentgrain.Address{}, false
		}
	}
	return group, addr, true
}

// getSession reads one session and answers the request when it is not there.
func getSessionObject(ctx context.Context, c *gin.Context, cluster, namespace, name string) (*appv1.AgentSession, agentgrain.Address, bool) {
	addr, ok := resolveAgentAddress(c, cluster, namespace)
	if !ok {
		return nil, agentgrain.Address{}, false
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, agentgrain.Address{}, false
	}

	session := &appv1.AgentSession{}
	if err := cli.Direct().Get(ctx, clientKey(addr.StorageNamespace, name), session); err != nil {
		failNotFound(c, "agent session", err)
		return nil, agentgrain.Address{}, false
	}
	if addr.Grain {
		if !sessionIsResourceGroupScoped(session) {
			fail(c, http.StatusNotFound, "the agent session was not found in this workspace")
			return nil, agentgrain.Address{}, false
		}
		target, err := agentgrain.TargetNamespaceOfSession(session)
		if err != nil || session.Spec.GroupRef.Cluster != addr.Cluster || target != addr.MemberNamespace {
			fail(c, http.StatusNotFound, "the agent session was not found in this workspace")
			return nil, agentgrain.Address{}, false
		}
	}
	return session, addr, true
}

// sessionIsResourceGroupScoped reports whether a session's effective scope is
// a resource group. A legacy session carries only GroupRef and reads as one.
func sessionIsResourceGroupScoped(session *appv1.AgentSession) bool {
	if session == nil {
		return false
	}
	effective, _ := session.EffectiveScope()
	return effective.Kind == appv1.SessionScopeKindResourceGroup
}

// GroupOfSession reads the ResourceGroup a session is scoped to. The session
// and its group live in the same pivot namespace: for a cluster-grain member
// that is the member namespace, and for a namespace-grain member it is the
// synthetic storage namespace derived from the member namespace. The group is
// read through the platform's own client because this feeds the session's
// authorization state, which is the platform's answer and not a caller's.
func GroupOfSession(ctx context.Context, session *appv1.AgentSession) (*appv1.ResourceGroup, error) {
	if session == nil {
		return nil, fmt.Errorf("no session was given, so its group cannot be read")
	}
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	group := &appv1.ResourceGroup{}
	key := clientKey(session.Namespace, session.Spec.GroupRef.Name)
	if err := cli.Direct().Get(ctx, key, group); err != nil {
		// A caller-supplied reference can name the logical namespace while the
		// object is stored under the synthetic one; the session itself always
		// carries the storage address, so try that before reporting failure.
		if session.Spec.GroupRef.Namespace != "" && session.Spec.GroupRef.Namespace != session.Namespace {
			alt := clientKey(session.Spec.GroupRef.Namespace, session.Spec.GroupRef.Name)
			if err := cli.Direct().Get(ctx, alt, group); err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	if string(group.UID) != session.Spec.GroupRef.UID {
		return nil, fmt.Errorf("the group named by the session has been replaced")
	}
	return group, nil
}

// sessionCluster is the cluster a session's RBAC lives in. A resource-group
// session lives in its group's cluster; a tenant or project scope names a
// control-plane object, whose authorizations live in the platform's own
// cluster.
func sessionCluster(session *appv1.AgentSession) (string, error) {
	if session == nil {
		return "", fmt.Errorf("no session was given, so its RBAC cannot be found")
	}
	effective, explicit := session.EffectiveScope()
	if explicit && effective.Kind != appv1.SessionScopeKindResourceGroup {
		return constants.LocalCluster, nil
	}
	cluster := effective.Ref.Cluster
	if cluster == "" {
		cluster = session.Spec.GroupRef.Cluster
	}
	if cluster == "" {
		return "", fmt.Errorf("the session %s/%s names no cluster, so its RBAC cannot be found", session.Namespace, session.Name)
	}
	return cluster, nil
}

// sessionScopeCluster is the member cluster a session's effective scope
// addresses. A resource-group session names its group's cluster; a legacy
// session keeps that meaning through its group reference. A tenant or project
// scope records the cluster the create request selected. An omitted cluster is
// left empty: choosing a cluster here would widen what the session can read.
func sessionScopeCluster(session *appv1.AgentSession) string {
	if session == nil {
		return ""
	}
	effective, _ := session.EffectiveScope()
	cluster := effective.Ref.Cluster
	if cluster == "" {
		cluster = session.Spec.GroupRef.Cluster
	}
	return cluster
}

// sessionAuthNamespace is the logical namespace a session's RBAC is checked
// in. A resource-group session uses the group's namespace; a scoped control
// plane session uses the namespace it is stored in.
func sessionAuthNamespace(session *appv1.AgentSession) string {
	if session == nil {
		return ""
	}
	effective, explicit := session.EffectiveScope()
	if explicit && effective.Kind != appv1.SessionScopeKindResourceGroup {
		if session.Namespace != "" {
			return session.Namespace
		}
		return effective.Ref.Namespace
	}
	if target, err := agentgrain.TargetNamespaceOfSession(session); err == nil && target != "" {
		return target
	}
	if effective.Ref.Namespace != "" {
		return effective.Ref.Namespace
	}
	return session.Spec.GroupRef.Namespace
}

// clientKey names one object the way the client does.
func clientKey(namespace, name string) types.NamespacedName {
	return types.NamespacedName{Namespace: namespace, Name: name}
}

// failNotFound answers an object read that failed, distinguishing "there is no
// such object" from "the platform could not tell".
func failNotFound(c *gin.Context, what string, err error) {
	if errors.IsNotFound(err) {
		fail(c, http.StatusNotFound, "the %s was not found", what)
		return
	}
	fail(c, http.StatusInternalServerError, "reading the %s: %s", what, err.Error())
}

// succeed answers a successful call with its object.
func succeed(c *gin.Context, obj interface{}) {
	c.JSON(http.StatusOK, obj)
	c.Abort()
}

// succeedAccepted answers a call that created something asynchronously, which is
// what a session creation is: the object exists, and its phase is the
// controller's.
func succeedAccepted(c *gin.Context, body interface{}) {
	c.JSON(http.StatusAccepted, body)
	c.Abort()
}

// fail answers a call with one error, in the platform's error shape.
func fail(c *gin.Context, code int, format string, params ...interface{}) {
	c.JSON(code, errcode.CustomReturn(code, format, params...))
	c.Abort()
}
