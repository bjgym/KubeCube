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
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// maxSessionTTL is the hard ceiling on a session's life, whatever a group asks
// for. The group's own cap is the usual bound; this one exists so that a group
// written with an enormous cap cannot produce a session that outlives the
// deployment that issued it. AI working environments can additionally ask for
// no practical limit through the AI access surface; that path records its own
// far-future expiry instead of widening this ceiling.
const maxSessionTTL = 24 * time.Hour

// createSession opens a session for one group.
//
// The session is created and its phase is the controller's to write: a
// read-only session becomes Ready on the next pass, and a sandbox session when
// its sandbox exists. No token is issued here. A token signed before the object
// records everything it carries would be a token the platform's own verifier
// refuses, so the caller is told 202 and collects the token afterwards.
//
// The owner is the logged-in user and nothing in the body can change that. A
// body that could name another owner would let anyone who may create a session
// create one with somebody else's authority.
func (h *Handler) createSession(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.CreateVerb, addr.MemberNamespace, "agentsessions", "") {
		return
	}

	requested := &appv1.AgentSession{}
	if err := decodeBody(c, requested); err != nil {
		fail(c, http.StatusBadRequest, "the session could not be read: %s", err.Error())
		return
	}
	if requested.Name == "" {
		fail(c, http.StatusBadRequest, "the session names no object")
		return
	}
	if string(group.UID) == "" {
		fail(c, http.StatusConflict, "the group %s/%s has no UID yet, so a session cannot be bound to it", addr.MemberNamespace, group.Name)
		return
	}

	grain := addr.Grain || agentgrain.IsGrainGroup(group)
	var mode appv1.SessionMode
	var err error
	if grain {
		mode, err = grainSessionMode(requested.Spec.Mode, group.Spec.Agent.DefaultMode)
	} else {
		mode, err = sessionModeOf(requested.Spec.Mode, group.Spec.Agent.DefaultMode)
	}
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	tools := requested.Spec.Tools
	if len(tools) == 0 {
		if grain {
			tools = agentgrain.GrainSessionTools()
		} else {
			tools = defaultSessionTools(mode)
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
	} else if err := validateSessionTTL(requested.Spec.Sandbox.TTL, group.Spec.Agent.MaxSessionTTL); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: addr.StorageNamespace,
			Name:      requested.Name,
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{
				User:   user,
				Client: requested.Spec.Owner.Client,
			},
			GroupRef: appv1.GroupRef{
				Name:      group.Name,
				UID:       string(group.UID),
				Cluster:   group.Spec.Cluster,
				Namespace: group.Namespace,
			},
			Mode:  mode,
			Tools: tools,
		},
	}
	if grain {
		agentgrain.ApplyAddress(session, addr)
	} else {
		session.Spec.Sandbox = requested.Spec.Sandbox
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Create(c.Request.Context(), session); err != nil {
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
	succeedAccepted(c, gin.H{"session": session})
}

// listSessions answers the sessions opened for one group.
func (h *Handler) listSessions(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.ListVerb, addr.MemberNamespace, "agentsessions", "") {
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	list := &appv1.AgentSessionList{}
	if err := cli.Direct().List(c.Request.Context(), list, client.InNamespace(group.Namespace)); err != nil {
		fail(c, http.StatusInternalServerError, "listing agent sessions: %s", err.Error())
		return
	}

	// A session records the group it belongs to by UID. The list is filtered on
	// that rather than on the group's name, because a name can be deleted and
	// created again and the sessions of the old group must not follow it.
	items := make([]appv1.AgentSession, 0, len(list.Items))
	for i := range list.Items {
		if list.Items[i].Spec.GroupRef.UID == string(group.UID) {
			presentSession(addr, &list.Items[i])
			items = append(items, list.Items[i])
		}
	}

	succeed(c, listResult{Total: len(items), Items: items})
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

	session.Status.Phase = appv1.SessionPhaseRevoked
	session.Status.TokenJTI = ""

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Status().Update(c.Request.Context(), session); err != nil {
		fail(c, http.StatusInternalServerError, "revoking the agent session: %s", err.Error())
		return
	}

	presentSession(addr, session)
	succeed(c, session)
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

	claims, err := mcp.SessionClaimsOf(session, jti, time.Now())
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

// sessionModeOf works out which mode a new session gets and refuses a value the
// platform does not know.
//
// An absent mode follows the group's default and then the platform's, because a
// caller that did not choose should get the narrow answer rather than the widest
// one.
func sessionModeOf(requested, groupDefault appv1.SessionMode) (appv1.SessionMode, error) {
	mode := requested
	if mode == "" {
		mode = groupDefault
	}
	if mode == "" {
		mode = appv1.SessionModeReadOnly
	}

	switch mode {
	case appv1.SessionModeReadOnly, appv1.SessionModeSandbox:
		return mode, nil
	default:
		return "", errString("the session asks for mode " + string(mode) + ", which is neither readonly nor sandbox")
	}
}

// grainSessionMode restricts a namespace-grain session to readonly.
//
// A grain has no sandbox namespace and no member-side write webhook, so a
// sandbox request is refused with a clear 400 rather than accepted and held. An
// absent mode follows the group's default only when that default is readonly;
// a group that somehow asks for sandbox is refused as well.
func grainSessionMode(requested, groupDefault appv1.SessionMode) (appv1.SessionMode, error) {
	mode := requested
	if mode == "" {
		mode = groupDefault
	}
	if mode == "" {
		mode = appv1.SessionModeReadOnly
	}
	if mode != appv1.SessionModeReadOnly {
		return "", errString("namespace-grain workspaces support readonly sessions only; sandbox is not available")
	}
	return appv1.SessionModeReadOnly, nil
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
		if !known[name] {
			return errString("the session asks for tool " + string(name) + ", which is not one of the tools the platform offers")
		}
	}
	return nil
}

// defaultSessionTools is the tool list a session gets when it does not choose
// one: every tool its mode can reach. A read-only session is not offered the
// sandbox writes, direct operations or modification request tools, because a
// list that named them would describe an ability the mode refuses anyway;
// propose_change and request_permission stay on it because a readonly session
// may still propose a change and ask for scope.
func defaultSessionTools(mode appv1.SessionMode) []appv1.ToolName {
	out := make([]appv1.ToolName, 0, len(appv1.ToolNames()))
	for _, name := range appv1.ToolNames() {
		if mode != appv1.SessionModeSandbox &&
			(permission.ClassOf(name) == permission.ClassSandboxWrite ||
				permission.ClassOf(name) == permission.ClassOperation ||
				permission.IsSandboxOnlyRequestTool(name)) {
			continue
		}
		out = append(out, name)
	}
	return out
}

// validateSessionTTL refuses a session that asks to live longer than its group
// allows.
//
// The expiry itself is written by the controller when the session becomes
// Ready, so this checks the request only: an asked-for TTL above the group's cap
// is refused rather than quietly shortened, because a caller that asked for more
// and got less would be told nothing about it.
func validateSessionTTL(requested, groupMax *metav1.Duration) error {
	if requested == nil {
		return nil
	}
	if requested.Duration <= 0 {
		return errString("the session asks for a ttl that is not positive")
	}
	if groupMax != nil && groupMax.Duration > 0 && requested.Duration > groupMax.Duration {
		return errString("the session asks to live for " + requested.Duration.String() +
			", and its group allows at most " + groupMax.Duration.String())
	}
	if requested.Duration > maxSessionTTL {
		return errString("the session asks to live for " + requested.Duration.String() +
			", and the platform allows at most " + maxSessionTTL.String())
	}
	return nil
}
