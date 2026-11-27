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

// Package agent authenticates the agent surface's requests.
//
// It is a middleware of its own rather than a case inside the console's auth
// because the two credentials are different on purpose: a console token carries
// a logged-in person and is verified against the console's signing key, and a
// session token carries an agent session scoped to one group. Accepting either
// on the other's surface would undo the separation the design asks for.
package agent

import (
	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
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
// Every failure is an authentication failure: an unreadable token, a session
// the platform does not have, a token that is no longer the session's current
// one, and a session that is not ready are all answered the same way, because
// the caller has no way to act on the difference and an answer that named it
// would tell an attacker which half of the credential was wrong.
func AgentAuth() gin.HandlerFunc {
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

		resolved, err := mcp.Resolve(session, established)
		if err != nil {
			refuse(c)
			return
		}

		resolver, err := (permission.Loader{}).Resolve(c.Request.Context(), session)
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
		c.Set(ContextAgentSessionCluster, session.Spec.GroupRef.Cluster)
		c.Set(ContextAgentSessionTools, resolved.Tools)

		c.Next()
	}
}

func refuse(c *gin.Context) {
	response.FailReturn(c, errcode.AuthenticateError)
	c.Abort()
}
