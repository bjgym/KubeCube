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

// Package platformmcp serves the user-scoped platform MCP surface at
// /mcp/platform and the personal-centre API that manages its external
// authorizations.
//
// It is deliberately separate from pkg/mcp and pkg/apiserver/cubeapi/agent.
// The resource MCP authenticates an AgentSession and authorizes against that
// session's scope; the platform MCP authenticates a person (a console token or
// a revocable external grant) and authorizes every call against that person's
// live platform RBAC. A resource session token is therefore never accepted
// here, and a platform grant is never accepted by the resource MCP.
package platformmcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const (
	// Prefix is the platform MCP endpoint. It is registered on the cube API
	// server, outside the console middleware chain, because its two credentials
	// are not the console's.
	Prefix = "/mcp/platform"

	// ProtocolVersion is the Model Context Protocol revision this server
	// speaks.
	ProtocolVersion = "2025-06-18"

	// ModeAssistant is a call made with a logged-in person's console token,
	// normally by the KubeCube assistant. The assistant receives page context
	// and automatic navigation metadata.
	ModeAssistant = "assistant"

	// ModeExternal is a call made with a revocable platform MCP grant. It has
	// no page context and never receives navigation metadata.
	ModeExternal = "external"

	// TokenPrefix begins every external platform MCP grant token.
	TokenPrefix = "kcpmcp_"

	// HeaderPageContext carries the assistant's current page context as a JSON
	// object. It is ignored for external grants.
	HeaderPageContext = "X-KubeCube-Page-Context"

	// HeaderPageRoute, HeaderCluster, HeaderTenant, HeaderProject,
	// HeaderNamespace and HeaderResource are the flat alternative to
	// HeaderPageContext. A caller may send either form; the JSON header wins
	// when both are present.
	HeaderPageRoute = "X-KubeCube-Page-Route"
	HeaderCluster   = "X-KubeCube-Cluster"
	HeaderTenant    = "X-KubeCube-Tenant"
	HeaderProject   = "X-KubeCube-Project"
	HeaderNamespace = "X-KubeCube-Namespace"
	HeaderResource  = "X-KubeCube-Resource"

	// HeaderMode is accepted only as a diagnostic echo. The credential decides
	// the mode: a console token is always assistant and a grant token is
	// always external.
	HeaderMode = "X-KubeCube-MCP-Mode"

	// EventNameToolCall is the audit event name of one platform MCP tool call.
	EventNameToolCall = "PlatformMCP.ToolCall"

	// EventTypeToolCall marks an audit record produced by a platform MCP tool
	// call. It is intentionally distinct from the resource agent's "agentcall"
	// so an audit reader can tell the two surfaces apart.
	EventTypeToolCall = "platformmcpcall"

	// EventNameGrantCreate and EventNameGrantRevoke are the audit event names of
	// the personal-centre grant lifecycle.
	EventNameGrantCreate = "PlatformMCP.GrantCreate"
	EventNameGrantRevoke = "PlatformMCP.GrantRevoke"

	// DefaultGrantTTL is used when a grant creation request omits a lifetime.
	DefaultGrantTTL = 24 * time.Hour

	// MaxGrantTTL bounds one external grant. A grant is a credential, so it is
	// not allowed to outlive a month without being rotated.
	MaxGrantTTL = 30 * 24 * time.Hour
)

// Identity is the authenticated principal of one platform MCP request.
type Identity struct {
	// User is the platform user the call acts as. It is the only identity
	// platform RBAC is asked about.
	User string `json:"user"`

	// Mode is ModeAssistant or ModeExternal.
	Mode string `json:"mode"`

	// GrantID is the external grant's id. It is empty for an assistant call.
	GrantID string `json:"grantId,omitempty"`

	// GrantClient is the external client's display name.
	GrantClient string `json:"grantClient,omitempty"`

	// Tools is the external grant's allowlist. An empty list means every
	// platform tool; the live RBAC check still applies to each call.
	Tools []string `json:"tools,omitempty"`

	// ExpiresAt is the external grant's expiry. A zero time means the console
	// token's own expiry applies and is checked by the JWT verifier.
	ExpiresAt time.Time `json:"expiresAt,omitempty"`

	// Page is the assistant's current console context. It is empty for an
	// external call.
	Page PageContext `json:"page,omitempty"`
}

// Assistant reports whether this identity is a console assistant call.
func (i Identity) Assistant() bool { return i.Mode == ModeAssistant }

// External reports whether this identity is an external grant call.
func (i Identity) External() bool { return i.Mode == ModeExternal }

// AllowsTool reports whether the credential's own allowlist permits a tool. It
// is only a narrowing: the platform RBAC check is still performed by the tool.
func (i Identity) AllowsTool(name string) bool {
	if i.Mode != ModeExternal {
		return true
	}
	if len(i.Tools) == 0 {
		return true
	}
	for _, tool := range i.Tools {
		if tool == name {
			return true
		}
	}
	return false
}

// PageContext is the console context the assistant may supply. It is not an
// authorization input: every tool still checks the user's RBAC and the target
// object's own scope.
type PageContext struct {
	Route     string `json:"route,omitempty"`
	Cluster   string `json:"cluster,omitempty"`
	Tenant    string `json:"tenant,omitempty"`
	Project   string `json:"project,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Resource  string `json:"resource,omitempty"`
}

// Navigation is the page a platform tool is associated with. The assistant
// receives it automatically in the tool result; an external client never does.
type Navigation struct {
	// Path is a console History-API path, always beginning with a single "/".
	Path string `json:"path"`

	// Label is a short human-readable description of the destination.
	Label string `json:"label,omitempty"`

	// Resource names the object the page shows, when the tool resolved one.
	Resource *NavigationResource `json:"resource,omitempty"`

	// Prefill is an optional form prefill the assistant may present on the
	// destination page. Values are plain JSON scalars or arrays; a form owner
	// must still validate them against the API it submits to.
	Prefill map[string]interface{} `json:"prefill,omitempty"`
}

// NavigationResource identifies the platform object a navigation points at.
type NavigationResource struct {
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	Cluster   string `json:"cluster,omitempty"`
}

// Confirmation describes an action the platform MCP will not perform itself.
// A sensitive write returns this object and the console path the human must
// open; the human completes the existing RBAC-protected form. The assistant
// also receives it as navigation, while an external client receives the data
// without navigation metadata.
type Confirmation struct {
	Required    bool                   `json:"required"`
	Action      string                 `json:"action,omitempty"`
	Summary     string                 `json:"summary,omitempty"`
	ConsolePath string                 `json:"consolePath"`
	Prefill     map[string]interface{} `json:"prefill,omitempty"`
	Note        string                 `json:"note,omitempty"`
}

// Tool is one platform tool. Its Handler runs with the authenticated identity
// and must perform its own live RBAC check before reading or writing anything.
type Tool struct {
	Name        string                 `json:"name"`
	Title       string                 `json:"title,omitempty"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`

	// ReadOnly is advertised as an MCP annotation hint. It does not replace the
	// RBAC check.
	ReadOnly bool `json:"readOnly,omitempty"`

	// AssistantOnly refuses the tool for external grants even if a grant lists
	// it. Navigation and page-context tools use this.
	AssistantOnly bool `json:"assistantOnly,omitempty"`

	// Handler executes the tool. A nil Handler answers a refusal rather than
	// pretending the tool did nothing.
	Handler func(ctx context.Context, call *Call) (interface{}, error)

	// Navigation builds the page the assistant should associate with the
	// result. It is called only for assistant calls and may return nil.
	Navigation func(call *Call, result interface{}) *Navigation
}

// Call is one tool invocation.
type Call struct {
	Identity  Identity
	Tool      Tool
	Arguments json.RawMessage
}

// Decode unmarshals the call's arguments into out. Empty arguments decode as a
// zero value, which is what a tool with no parameters expects.
func (c *Call) Decode(out interface{}) error {
	if len(c.Arguments) == 0 || string(c.Arguments) == "null" {
		return nil
	}
	if err := json.Unmarshal(c.Arguments, out); err != nil {
		return &Refusal{Status: http.StatusBadRequest, Message: fmt.Sprintf("arguments are not valid JSON: %v", err)}
	}
	return nil
}

// Refusal is a deliberate platform refusal. The MCP transport answers it as a
// tool result with isError, not as a protocol error, so the model can read the
// reason.
type Refusal struct {
	Status  int                    `json:"code"`
	Message string                 `json:"message"`
	Data    map[string]interface{} `json:"data,omitempty"`
}

func (r *Refusal) Error() string { return r.Message }

// Grant is one external platform MCP authorization. The token itself is never
// stored; only its SHA-256 digest is.
type Grant struct {
	ID          string     `json:"id"`
	Owner       string     `json:"owner"`
	Client      string     `json:"client"`
	Description string     `json:"description,omitempty"`
	Tools       []string   `json:"tools,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	Revoked     bool       `json:"revoked"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	TokenHash   string     `json:"tokenHash,omitempty"`
}

// PublicGrant is the grant shape returned to the console. It never carries the
// token or its digest.
type PublicGrant struct {
	ID          string     `json:"id"`
	Owner       string     `json:"owner"`
	Client      string     `json:"client"`
	Description string     `json:"description,omitempty"`
	Tools       []string   `json:"tools,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	Revoked     bool       `json:"revoked"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
}

// Public returns the console-safe view of a grant.
func (g Grant) Public() PublicGrant {
	return PublicGrant{
		ID:          g.ID,
		Owner:       g.Owner,
		Client:      g.Client,
		Description: g.Description,
		Tools:       append([]string(nil), g.Tools...),
		CreatedAt:   g.CreatedAt,
		ExpiresAt:   g.ExpiresAt,
		Revoked:     g.Revoked,
		RevokedAt:   g.RevokedAt,
	}
}

// Expired reports whether the grant's lifetime has ended.
func (g Grant) Expired(now time.Time) bool {
	return !g.ExpiresAt.IsZero() && !now.Before(g.ExpiresAt)
}

// Usable reports whether the grant may authenticate a request now.
func (g Grant) Usable(now time.Time) bool {
	return !g.Revoked && !g.Expired(now)
}
