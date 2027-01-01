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

// Package agent authenticates the agent surface's requests.
//
// It is a middleware of its own rather than a case inside the console's auth
// because the two credentials are different on purpose: a console token carries
// a logged-in person and is verified against the console's signing key, and a
// session token carries an agent session scoped to one group. Accepting either
// on the other's surface would undo the separation the design asks for.
package agent

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// Context keys the surface reads. They are exported constants rather than
// string literals at each call site so that a handler and this middleware
// cannot disagree about a key name without a compile error.
const (
	ContextAgentSession        = "agentSession"
	ContextAgentSessionUID     = "agentSessionUID"
	ContextAgentGroupUID       = "agentGroupUID"
	ContextAgentSessionNS      = "agentSessionNamespace"
	ContextAgentSessionName    = "agentSessionName"
	ContextAgentOwner          = "agentOwner"
	ContextAgentMode           = "agentMode"
	ContextAgentSandboxNS      = "agentSandboxNamespace"
	ContextAgentSandboxNSUID   = "agentSandboxNamespaceUID"
	ContextAgentSessionTools   = "agentSessionTools"
	ContextAgentSessionCluster = "agentSessionCluster"
)

// AgentAuth verifies a session token and establishes the session of one request.
//
// The objects argument is where a baseline's full membership is read from; the
// handler package supplies its walk, and it arrives as a parameter because the
// package that owns the walk imports this one's context keys — a middleware
// that imported the surface back would be a cycle. A nil argument keeps the
// label-only membership, which is narrower than the group and never wider.
//
// Every failure is an authentication failure: an unreadable token, a session
// the platform does not have, a token that is no longer the session's current
// one, and a session that is not ready are all answered the same way, because
// the caller has no way to act on the difference and an answer that named it
// would tell an attacker which half of the credential was wrong.
func AgentAuth(objects permission.GroupObjectsFunc, groups permission.GroupFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		token, err := mcp.BearerToken(c.Request)
		if err != nil {
			refuse(c)
			return
		}

		established, err := (mcp.Verifier{Secret: env.MCPTokenSecret()}).Verify(token)
		if err != nil {
			refuse(c)
			return
		}

		session := &appv1.AgentSession{}
		key := types.NamespacedName{Namespace: established.SessionNamespace, Name: established.SessionName}
		if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(c.Request.Context(), key, session); err != nil {
			refuse(c)
			return
		}

		facts, err := SessionFacts(session)
		if err != nil {
			refuse(c)
			return
		}
		resolved, err := mcp.ResolveWith(session, established, facts)
		if err != nil {
			refuse(c)
			return
		}
		if session.WantsSandbox() {
			if session.Annotations[sandbox.ReplicaSelection] == "" {
				// Pre-replica namespaces have no attested isolation or trusted baseline.
				if ToolOf(c.Request.Method, c.Request.URL.Path) != appv1.ToolDestroySandbox {
					refuse(c)
					return
				}
			} else {
				member := clients.Interface().Kubernetes(session.Spec.GroupRef.Cluster)
				if member == nil || sandbox.CheckIsolation(c.Request.Context(), member.Direct(), session) != nil {
					refuse(c)
					return
				}
			}
			session.Spec.Tools = nil
			for _, name := range resolved.Tools {
				session.Spec.Tools = append(session.Spec.Tools, appv1.ToolName(name))
			}
		}
		if session.WantsSandbox() && c.Request.URL.Path != agentapi.SessionInfo() {
			tool := ToolOf(c.Request.Method, c.Request.URL.Path)
			selected := mcp.SandboxExternalRead(&session.Spec)
			if !mcp.SandboxToolAllowed(tool, selected) || tool == appv1.ToolProposeChange && established.SandboxNamespaceUID != session.Status.SandboxNamespaceUID {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
		}
		if established.HasVerificationTool() || resolved.HasVerificationTool() {
			if !established.VerificationSession() || !resolved.VerificationSession() || !session.IsVerificationSession() ||
				(c.FullPath() != agentapi.Prefix+"/environment/tools/:tool" && c.FullPath() != agentapi.Prefix+"/environment/tools") {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			ctx, cancel := context.WithDeadline(c.Request.Context(), established.ExpiresAt)
			defer cancel()
			c.Request = c.Request.WithContext(ctx)
		}
		if established.HasDeliveryTool() || resolved.HasDeliveryTool() {
			route := c.FullPath()
			if !session.IsDeliveryObserver() || !established.DeliveryObserver() || !resolved.DeliveryObserver() ||
				(route != agentapi.Delivery() && route != agentapi.Delivery()+"/:tool") {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			// A live session edit cannot make an existing token more powerful.
			var effective []appv1.ToolName
			for _, name := range session.Spec.Tools {
				tool, ok := mcp.Lookup(string(name))
				if ok && established.Authorize(tool) == nil {
					effective = append(effective, name)
				}
			}
			session.Spec.Tools = effective
			ctx, cancel := context.WithDeadline(c.Request.Context(), established.ExpiresAt)
			defer cancel()
			c.Request = c.Request.WithContext(ctx)
		}

		// Seed the audit chain with the acting identity as soon as the session
		// is resolved, so a call refused before (or without) an authorization
		// decision still records which session, owner and group acted.
		auditutils.SetChain(c, auditutils.Chain{
			Owner:            resolved.Owner,
			SessionUID:       resolved.UID,
			GroupUID:         resolved.GroupUID,
			SessionName:      resolved.SessionName,
			SessionNamespace: resolved.SessionNamespace,
			GroupName:        session.Spec.GroupRef.Name,
			GroupNamespace:   session.Spec.GroupRef.Namespace,
			Cluster:          facts.Scope.Ref.Cluster,
		})

		// The membership a baseline is judged against is the group's full
		// membership — declared members and the closure behind them — read from
		// the same walk the agent's list and the human member list use. One
		// source is what keeps a person, a session and a decision from being
		// told three different things about one group; the label-only default
		// listed what the group held while refusing to read half of it.
		resolver, err := (permission.Loader{Objects: objects, Group: groups, Facts: FactsOf}).Resolve(c.Request.Context(), session)
		if err != nil {
			// The authorizations could not be read. Refusing is the only safe
			// answer: an empty set would look like "nothing was granted", which
			// hides an outage behind a decision.
			response.FailReturn(c, errcode.ServerErr)
			c.Abort()
			return
		}

		c.Request = c.Request.WithContext(permission.WithResolver(c.Request.Context(), resolver))

		c.Set(constants.UserName, resolved.Owner)
		c.Set(ContextAgentOwner, resolved.Owner)
		c.Set(ContextAgentSession, *session)
		c.Set(ContextAgentSessionUID, resolved.UID)
		c.Set(ContextAgentGroupUID, resolved.GroupUID)
		c.Set(ContextAgentSessionNS, resolved.SessionNamespace)
		c.Set(ContextAgentSessionName, resolved.SessionName)
		c.Set(ContextAgentMode, string(resolved.Mode))
		c.Set(ContextAgentSandboxNS, session.Status.SandboxNamespace)
		c.Set(ContextAgentSandboxNSUID, resolved.SandboxNamespaceUID)
		c.Set(ContextAgentSessionCluster, facts.Scope.Ref.Cluster)
		c.Set(ContextAgentSessionTools, resolved.Tools)

		c.Next()
	}
}

func refuse(c *gin.Context) {
	response.FailReturn(c, errcode.AuthenticateError)
	c.Abort()
}
