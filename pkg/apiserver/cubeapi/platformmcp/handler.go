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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/recovery"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// AuthorizeFunc is the platform RBAC boundary. Production uses
// access.CheckAuthorize, whose fail-closed behavior is what the surface relies
// on; tests inject a decision function.
type AuthorizeFunc func(ctx context.Context, cluster, user string, attrs authorizer.Attributes) error

// Handler serves the platform MCP endpoint and its personal-centre API.
type Handler struct {
	handoffClient client.Client
	// Grants persists external authorizations. A nil store refuses external
	// calls and grant management rather than inventing an in-memory store in a
	// deployment where revocations would not survive a restart.
	Grants GrantStore

	// Pivot reads the platform objects the tools answer about.
	Pivot Pivot

	// Grain resolves a namespace-grain workspace to its derived pivot storage
	// address and answers the platform-administrator boundary. A nil one uses
	// the runtime cluster manager.
	Grain Grain

	// AuditQuerier searches the audit service as the authenticated user. A nil
	// one uses the internal audit service URL.
	AuditQuerier AuditQuerier

	// Authorize is the live platform RBAC check.
	Authorize AuthorizeFunc

	// Now is the clock used for grant lifetime checks.
	Now func() time.Time

	// Tools overrides the default tool catalogue. Tests use it to isolate the
	// protocol from a cluster.
	Tools []Tool

	// ServerName and Version are reported by initialize.
	ServerName string
	Version    string
}

// Options is the explicit-construction form of Handler. It exists for tests and
// for a deployment that wants to wire its own dependencies.
type Options struct {
	Grants       GrantStore
	Pivot        Pivot
	Grain        Grain
	AuditQuerier AuditQuerier
	Authorize    AuthorizeFunc
	Now          func() time.Time
	Tools        []Tool
	ServerName   string
	Version      string
}

// NewHandler returns a handler wired to the cube's own cluster and RBAC.
func NewHandler() *Handler {
	return NewHandlerWithOptions(Options{})
}

// NewHandlerWithOptions builds a handler, filling unset dependencies with the
// production ones.
func NewHandlerWithOptions(opts Options) *Handler {
	h := &Handler{
		Grants:       opts.Grants,
		Pivot:        opts.Pivot,
		Grain:        opts.Grain,
		AuditQuerier: opts.AuditQuerier,
		Authorize:    opts.Authorize,
		Now:          opts.Now,
		Tools:        opts.Tools,
		ServerName:   opts.ServerName,
		Version:      opts.Version,
	}
	if h.Grants == nil {
		h.Grants = NewSecretGrantStore()
	}
	if h.Pivot == nil {
		h.Pivot = newRealPivot()
	}
	if h.Grain == nil {
		h.Grain = newRealGrain()
	}
	if h.AuditQuerier == nil {
		h.AuditQuerier = newAuditQuerier()
	}
	if h.Authorize == nil {
		h.Authorize = access.CheckAuthorize
	}
	if h.Now == nil {
		h.Now = time.Now
	}
	if h.ServerName == "" {
		h.ServerName = "kubecube-platform-mcp"
	}
	if h.Version == "" {
		h.Version = "dev"
	}
	return h
}

// AddPlatformMCPTo mounts /mcp/platform on the cube router. It must be called
// outside the console middleware chain: this surface accepts a platform grant
// token that the console's authenticator does not know, and it must refuse the
// resource MCP's session token rather than have the console accept it as a
// nameless user.
func (h *Handler) AddPlatformMCPTo(root *gin.Engine, auditHandlers ...*audit.Handler) {
	var auditHandler *audit.Handler
	if len(auditHandlers) > 0 {
		auditHandler = auditHandlers[0]
	}
	middlewares := []gin.HandlerFunc{
		recovery.Recovery(),
		Audit(auditHandler),
		h.Auth(),
	}
	root.Any(Prefix, append(middlewares, h.serveMCP)...)
}

// AddApisTo mounts the personal-centre API under the cube API root. It must be
// called after the console middlewares so the owner is an authenticated person.
//
// The canonical path is /api/v1/cube/platformmcp. The same routes are mounted
// under /api/v1/cube/mcp/platform as a compatibility alias, so a console that
// groups the external authorization next to the MCP endpoint does not need a
// second client implementation.
func (h *Handler) AddApisTo(root *gin.Engine) {
	for _, base := range []string{"/platformmcp", "/mcp/platform"} {
		r := root.Group(constants.ApiPathRoot + base)
		r.GET("/grants", h.listGrants)
		r.POST("/grants", h.createGrant)
		r.GET("/grants/:id", h.getGrant)
		r.DELETE("/grants/:id", h.revokeGrant)
		r.POST("/grants/:id/revoke", h.revokeGrant)
		r.GET("/capabilities", h.listCapabilities)
		if base == "/platformmcp" {
			r.POST("/handoffs/consume", h.consumeHandoff)
		}
		r.GET("/me", h.me)
	}
}

func callerOf(c *gin.Context) (string, bool) {
	user := c.GetString(constants.UserName)
	if strings.TrimSpace(user) == "" {
		response.FailReturn(c, errcode.AuthenticateError)
		return "", false
	}
	return user, true
}

type createGrantRequest struct {
	Client           string   `json:"client"`
	Description      string   `json:"description"`
	Tools            []string `json:"tools"`
	ExpiresInSeconds int64    `json:"expiresInSeconds"`
	TTLSeconds       int64    `json:"ttlSeconds"`
	TTL              string   `json:"ttl"`
}

func (h *Handler) createGrant(c *gin.Context) {
	owner, ok := callerOf(c)
	if !ok {
		return
	}
	req := &createGrantRequest{}
	if err := c.ShouldBindJSON(req); err != nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}
	req.Client = strings.TrimSpace(req.Client)
	if req.Client == "" {
		response.FailReturn(c, errcode.ParamsMissing("client"))
		return
	}

	tools, err := h.validateGrantTools(req.Tools)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	ttl := DefaultGrantTTL
	if req.ExpiresInSeconds < 0 || req.TTLSeconds < 0 {
		response.FailReturn(c, errcode.BadRequest(fmt.Errorf("grant lifetime must be positive")))
		return
	}
	switch {
	case req.ExpiresInSeconds > 0:
		ttl = time.Duration(req.ExpiresInSeconds) * time.Second
	case req.TTLSeconds > 0:
		ttl = time.Duration(req.TTLSeconds) * time.Second
	case strings.TrimSpace(req.TTL) != "":
		parsed, parseErr := time.ParseDuration(strings.TrimSpace(req.TTL))
		if parseErr != nil {
			response.FailReturn(c, errcode.BadRequest(parseErr))
			return
		}
		ttl = parsed
	}
	if ttl <= 0 {
		response.FailReturn(c, errcode.BadRequest(fmt.Errorf("grant lifetime must be positive")))
		return
	}
	if ttl > MaxGrantTTL {
		response.FailReturn(c, errcode.BadRequest(fmt.Errorf("grant lifetime must not exceed %s", MaxGrantTTL)))
		return
	}

	grant, token, err := IssueGrant(h.now(), owner, req.Client, strings.TrimSpace(req.Description), tools, ttl)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	if h.Grants == nil {
		response.FailReturn(c, errcode.ServerErr)
		return
	}
	if err := h.Grants.Create(c.Request.Context(), grant); err != nil {
		response.FailReturn(c, errcode.ServerErr)
		return
	}

	public := grant.Public()
	auditutils.SetAuditInfo(c, &auditutils.EventInfo{
		EventName:    EventNameGrantCreate,
		Description:  EventNameGrantCreate,
		ResourceType: "platformmcpgrant",
	}, grant.ID, public)
	auditutils.SetChain(c, auditutils.Chain{
		Owner:   owner,
		Details: map[string]interface{}{"grantID": grant.ID, "client": grant.Client},
	})
	// The generic console audit middleware records a POST response body. The
	// one-time token must not enter that record, so replace the captured body
	// with the console-safe grant view.
	redacted := `{"grant":{}}`
	if encoded, err := json.Marshal(gin.H{"grant": public}); err == nil {
		redacted = string(encoded)
	}
	c.Set(constants.EventRespBody, redacted)

	response.SuccessReturn(c, gin.H{"grant": public, "token": token})
}

func (h *Handler) validateGrantTools(tools []string) ([]string, error) {
	if len(tools) == 0 {
		return nil, nil
	}
	known := make(map[string]Tool)
	for _, tool := range h.toolCatalogue() {
		known[tool.Name] = tool
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(tools))
	for _, name := range tools {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		tool, ok := known[name]
		if !ok {
			return nil, &Refusal{Status: http.StatusBadRequest, Message: "unknown platform tool: " + name}
		}
		if tool.AssistantOnly {
			return nil, &Refusal{Status: http.StatusBadRequest, Message: "the tool " + name + " is assistant-only and cannot be granted to an external client"}
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out, nil
}

func (h *Handler) listGrants(c *gin.Context) {
	owner, ok := callerOf(c)
	if !ok {
		return
	}
	if h.Grants == nil {
		response.FailReturn(c, errcode.ServerErr)
		return
	}
	grants, err := h.Grants.ListByOwner(c.Request.Context(), owner)
	if err != nil {
		response.FailReturn(c, errcode.ServerErr)
		return
	}
	items := make([]PublicGrant, 0, len(grants))
	for _, grant := range grants {
		items = append(items, grant.Public())
	}
	response.SuccessReturn(c, gin.H{"total": len(items), "items": items})
}

func (h *Handler) getGrant(c *gin.Context) {
	owner, ok := callerOf(c)
	if !ok {
		return
	}
	if h.Grants == nil {
		response.FailReturn(c, errcode.ServerErr)
		return
	}
	grant, err := h.Grants.GetByID(c.Request.Context(), c.Param("id"))
	if err != nil || grant.Owner != owner {
		response.FailReturn(c, errcode.CustomReturn(http.StatusNotFound, "grant not found"))
		return
	}
	response.SuccessReturn(c, gin.H{"grant": grant.Public()})
}

func (h *Handler) revokeGrant(c *gin.Context) {
	owner, ok := callerOf(c)
	if !ok {
		return
	}
	if h.Grants == nil {
		response.FailReturn(c, errcode.ServerErr)
		return
	}
	grant, err := h.Grants.GetByID(c.Request.Context(), c.Param("id"))
	if err != nil || grant.Owner != owner {
		response.FailReturn(c, errcode.CustomReturn(http.StatusNotFound, "grant not found"))
		return
	}
	if !grant.Revoked {
		now := h.now()
		grant.Revoked = true
		grant.RevokedAt = &now
		if err := h.Grants.Update(c.Request.Context(), grant); err != nil {
			response.FailReturn(c, errcode.ServerErr)
			return
		}
	}
	public := grant.Public()
	auditutils.SetAuditInfo(c, &auditutils.EventInfo{
		EventName:    EventNameGrantRevoke,
		Description:  EventNameGrantRevoke,
		ResourceType: "platformmcpgrant",
	}, grant.ID, public)
	auditutils.SetChain(c, auditutils.Chain{
		Owner:   owner,
		Details: map[string]interface{}{"grantID": grant.ID, "client": grant.Client},
	})
	response.SuccessReturn(c, gin.H{"grant": public})
}

func (h *Handler) listCapabilities(c *gin.Context) {
	if _, ok := callerOf(c); !ok {
		return
	}
	items := make([]gin.H, 0)
	for _, tool := range h.toolCatalogue() {
		items = append(items, gin.H{
			"name":          tool.Name,
			"title":         tool.Title,
			"description":   tool.Description,
			"inputSchema":   tool.InputSchema,
			"readOnly":      tool.ReadOnly,
			"assistantOnly": tool.AssistantOnly,
			"grantable":     !tool.AssistantOnly,
		})
	}
	response.SuccessReturn(c, gin.H{"total": len(items), "items": items})
}

func (h *Handler) me(c *gin.Context) {
	owner, ok := callerOf(c)
	if !ok {
		return
	}
	response.SuccessReturn(c, gin.H{"user": owner})
}

// Catalogue returns the platform tools this handler serves, in order. It is
// the same list tools/list advertises before credential filtering.
func (h *Handler) Catalogue() []Tool {
	return append([]Tool(nil), h.toolCatalogue()...)
}

// toolCatalogue returns the configured or default tool set.
func (h *Handler) toolCatalogue() []Tool {
	if h.Tools != nil {
		return h.Tools
	}
	return defaultTools(h)
}
