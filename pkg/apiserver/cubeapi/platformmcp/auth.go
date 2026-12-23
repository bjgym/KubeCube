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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt"
	"k8s.io/api/authentication/v1beta1"

	authjwt "github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/token"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

const identityContextKey = "kubecube.platformmcp.identity"

// IdentityFrom reads the identity the middleware established. A handler that
// does not find one refuses rather than acting anonymously.
func IdentityFrom(c *gin.Context) (Identity, bool) {
	if c == nil {
		return Identity{}, false
	}
	value, exists := c.Get(identityContextKey)
	if !exists {
		return Identity{}, false
	}
	identity, ok := value.(Identity)
	if !ok || identity.User == "" {
		return Identity{}, false
	}
	return identity, true
}

// Auth authenticates one platform MCP request.
//
// The credential decides the mode. A console token is the logged-in person and
// therefore an assistant call; it receives the supplied page context. A grant
// token is an external call and never receives page context, even if the
// request sends the headers. A resource MCP session token (aud=mcp) is refused
// explicitly: accepting it here would let an AgentSession spend its resource
// scope on the platform surface.
func (h *Handler) Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw, err := token.GetTokenFromReq(c.Request)
		if err != nil || raw == "" {
			refuse(c)
			return
		}

		if strings.HasPrefix(raw, TokenPrefix) {
			identity, ok := h.identityFromGrant(c.Request, raw)
			if !ok {
				refuse(c)
				return
			}
			attachIdentity(c, identity)
			c.Next()
			return
		}

		if isResourceSessionToken(raw) {
			refuse(c)
			return
		}

		user, err := verifyConsoleToken(raw)
		if err != nil || user == nil || strings.TrimSpace(user.Username) == "" {
			refuse(c)
			return
		}

		page, err := pageContextFromRequest(c.Request)
		if err != nil {
			response.FailReturn(c, errcode.BadRequest(err))
			c.Abort()
			return
		}

		identity := Identity{
			User: user.Username,
			Mode: ModeAssistant,
			Page: page,
		}
		attachIdentity(c, identity)
		c.Next()
	}
}

func (h *Handler) identityFromGrant(r *http.Request, raw string) (Identity, bool) {
	if h.Grants == nil {
		return Identity{}, false
	}
	id, _, err := ParseGrantToken(raw)
	if err != nil {
		return Identity{}, false
	}
	grant, err := h.Grants.GetByID(r.Context(), id)
	if err != nil {
		return Identity{}, false
	}
	if err := verifyGrantToken(grant, raw); err != nil {
		return Identity{}, false
	}
	if !grant.Usable(h.now()) {
		return Identity{}, false
	}
	if grant.Owner == "" {
		return Identity{}, false
	}
	return Identity{
		User:        grant.Owner,
		Mode:        ModeExternal,
		GrantID:     grant.ID,
		GrantClient: grant.Client,
		Tools:       append([]string(nil), grant.Tools...),
		ExpiresAt:   grant.ExpiresAt,
	}, true
}

func attachIdentity(c *gin.Context, identity Identity) {
	c.Set(identityContextKey, identity)
	c.Set(constants.UserName, identity.User)

	details := map[string]interface{}{
		"mode": identity.Mode,
	}
	if identity.GrantID != "" {
		details["grantID"] = identity.GrantID
		details["grantClient"] = identity.GrantClient
	}
	auditutils.SetChain(c, auditutils.Chain{
		Owner:   identity.User,
		Details: details,
	})
}

func refuse(c *gin.Context) {
	response.FailReturn(c, errcode.AuthenticateError)
	c.Abort()
}

// verifyConsoleToken checks a console JWT without the console authenticator's
// error path, which logs the token and the signing secret when a token does not
// parse. This surface receives tokens from external clients, so a malformed
// token must not be able to put the platform secret in a log line.
func verifyConsoleToken(raw string) (*v1beta1.UserInfo, error) {
	impl := authjwt.GetAuthJwtImpl()
	if impl == nil || impl.JwtSecret == "" {
		return nil, fmt.Errorf("the console token secret is not configured")
	}
	claims := &authjwt.Claims{}
	parsed, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (interface{}, error) {
		if token.Method == nil || token.Method.Alg() != "HS256" {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return []byte(impl.JwtSecret), nil
	})
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("the console token is not valid")
	}
	if strings.TrimSpace(claims.UserInfo.Username) == "" {
		return nil, fmt.Errorf("the console token names no user")
	}
	return &claims.UserInfo, nil
}

// isResourceSessionToken reports whether a signed token is a resource MCP
// session token. It parses without verification because the purpose is to
// refuse a token the other surface issued, and a token that only claims that
// shape is refused rather than trusted.
func isResourceSessionToken(raw string) bool {
	claims := jwt.MapClaims{}
	if _, _, err := (&jwt.Parser{}).ParseUnverified(raw, claims); err != nil {
		return false
	}
	if sessionUID, ok := claims["sessionUID"].(string); ok && sessionUID != "" {
		return true
	}
	if sessionName, ok := claims["sessionName"].(string); ok && sessionName != "" {
		return true
	}
	switch aud := claims["aud"].(type) {
	case string:
		return aud == "mcp"
	case []interface{}:
		for _, value := range aud {
			if s, ok := value.(string); ok && s == "mcp" {
				return true
			}
		}
	}
	return false
}

func pageContextFromRequest(r *http.Request) (PageContext, error) {
	var page PageContext
	if encoded := strings.TrimSpace(r.Header.Get(HeaderPageContext)); encoded != "" {
		if err := json.Unmarshal([]byte(encoded), &page); err != nil {
			return PageContext{}, err
		}
	}
	fill := func(target *string, header string) {
		if *target == "" {
			*target = strings.TrimSpace(r.Header.Get(header))
		}
	}
	fill(&page.Route, HeaderPageRoute)
	fill(&page.Cluster, HeaderCluster)
	fill(&page.Tenant, HeaderTenant)
	fill(&page.Project, HeaderProject)
	fill(&page.Namespace, HeaderNamespace)
	fill(&page.Resource, HeaderResource)
	return page, nil
}

// now returns the handler's clock, defaulting to the wall clock.
func (h *Handler) now() time.Time {
	if h != nil && h.Now != nil {
		return h.Now()
	}
	return time.Now()
}
