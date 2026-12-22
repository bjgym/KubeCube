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

// Package platformmcp serves the user-level MCP surface for operating KubeCube
// itself. It is separate from the resource-group AgentSession MCP: its tokens
// carry a user and client mode, never a group, and its tools authorize against
// the user's live platform RBAC.
package platformmcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

const (
	// TokenPath is the console-authenticated endpoint that mints one
	// short-lived platform MCP token for the signed-in user.
	TokenPath = "/assistant/platform-mcp-token"
	// MCPPath is the platform MCP HTTP endpoint.
	MCPPath = "/mcp/platform"

	defaultTokenTTL = 5 * time.Minute
	maxTokenTTL     = 15 * time.Minute

	// AssistantEventURLEnv and AssistantEventSecretEnv configure the signed
	// internal callback that carries UI actions from the platform MCP to the
	// agentenv assistant stream. An empty URL leaves the action in the tool
	// result only and sends no callback.
	AssistantEventURLEnv    = "AGENTENV_ASSISTANT_EVENT_URL"
	AssistantEventSecretEnv = "AGENTENV_ASSISTANT_EVENT_SECRET"
)

// Handler owns the console-facing token endpoint. The MCP endpoint itself is
// registered without the console auth middleware because it verifies its own
// platform token.
type Handler struct {
	// Emit is the UI-action sink. Tests set it to capture actions; production
	// uses the signed agentenv callback configured by environment.
	Emit func(session mcp.Session, action UIAction) error
}

// NewHandler returns the token endpoint handler.
func NewHandler() *Handler { return &Handler{} }

// AddApisTo registers the human-authenticated token endpoint under the
// platform API root. It must be registered after the console auth middleware.
func (h *Handler) AddApisTo(root *gin.Engine) {
	r := root.Group(constants.ApiPathRoot)
	r.POST(TokenPath, h.issueToken)
}

type tokenRequest struct {
	ConversationID string `json:"conversation_id"`
	TurnID         string `json:"turn_id"`
	TTLSeconds     int64  `json:"ttl_seconds,omitempty"`
}

// issueToken mints an assistant-mode platform MCP token for the authenticated
// console user. The user comes from the console credential, never from the
// body; the token kind and client mode are fixed here and cannot be widened.
func (h *Handler) issueToken(c *gin.Context) {
	user := c.GetString(constants.UserName)
	if strings.TrimSpace(user) == "" {
		response.FailReturn(c, errcode.AuthenticateError)
		return
	}
	secret := strings.TrimSpace(env.MCPTokenSecret())
	if secret == "" {
		response.FailReturn(c, errcode.CustomReturn(http.StatusServiceUnavailable, "the platform MCP signing secret is not configured"))
		return
	}

	var request tokenRequest
	if err := json.NewDecoder(c.Request.Body).Decode(&request); err != nil {
		response.FailReturn(c, errcode.ParamsInvalid(err))
		return
	}
	request.ConversationID = strings.TrimSpace(request.ConversationID)
	request.TurnID = strings.TrimSpace(request.TurnID)
	if request.ConversationID == "" || request.TurnID == "" {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "conversation_id and turn_id are required"))
		return
	}
	ttl := defaultTokenTTL
	if request.TTLSeconds > 0 {
		ttl = time.Duration(request.TTLSeconds) * time.Second
	}
	if ttl > maxTokenTTL {
		ttl = maxTokenTTL
	}

	jti, err := mcp.NewJTI()
	if err != nil {
		response.FailReturn(c, errcode.ServerErr)
		return
	}
	now := time.Now().UTC()
	tools := mcp.PlatformToolsFor(mcp.Session{Platform: true, ClientKind: mcp.ClientKindAssistant})
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	token, err := mcp.SignPlatform(secret, mcp.PlatformClaims{
		Kind:           mcp.PlatformTokenKind,
		ClientKind:     mcp.ClientKindAssistant,
		ConversationID: request.ConversationID,
		TurnID:         request.TurnID,
		Tools:          names,
		StandardClaims: jwt.StandardClaims{
			Audience:  mcp.Audience,
			Subject:   user,
			Id:        jti,
			IssuedAt:  now.Unix(),
			ExpiresAt: now.Add(ttl).Unix(),
		},
	})
	if err != nil {
		clog.Error("minting platform MCP token: %v", err)
		response.FailReturn(c, errcode.ServerErr)
		return
	}

	c.Header("Cache-Control", "no-store")
	response.SuccessReturn(c, map[string]interface{}{
		"token":        token,
		"expires_at":   now.Add(ttl).Format(time.RFC3339),
		"mcp_endpoint": MCPPath,
		"client_kind":  mcp.ClientKindAssistant,
		"tool_names":   names,
	})
}

// UIAction is one structured page action emitted by a platform tool in
// console-assistant mode.
type UIAction struct {
	Type   string            `json:"type"`
	Route  string            `json:"route"`
	Params map[string]string `json:"params,omitempty"`
}

// eventEnvelope is what the internal callback carries.
type eventEnvelope struct {
	ConversationID string   `json:"conversation_id"`
	TurnID         string   `json:"turn_id"`
	OwnerUser      string   `json:"owner_user"`
	ActionID       string   `json:"action_id"`
	Action         UIAction `json:"action"`
	ExpiresAt      string   `json:"expires_at"`
}

// emitAction sends one UI action to agentenv over the signed internal callback.
// A missing URL is a no-op (the action remains in the tool result); a failed
// delivery is logged and returned as an error so the tool result says the page
// did not open.
func (h *Handler) emitAction(session mcp.Session, action UIAction) error {
	if session.ClientKind != mcp.ClientKindAssistant {
		return nil
	}
	if h.Emit != nil {
		return h.Emit(session, action)
	}
	target := strings.TrimSpace(os.Getenv(AssistantEventURLEnv))
	if target == "" {
		return nil
	}
	secret := os.Getenv(AssistantEventSecretEnv)
	if secret == "" {
		return fmt.Errorf("assistant UI action callback has no signing secret")
	}
	id, err := mcp.NewJTI()
	if err != nil {
		return fmt.Errorf("minting UI action id: %w", err)
	}
	now := time.Now().UTC()
	payload, err := json.Marshal(eventEnvelope{
		ConversationID: session.ConversationID,
		TurnID:         session.TurnID,
		OwnerUser:      session.Owner,
		ActionID:       id,
		Action:         action,
		ExpiresAt:      now.Add(time.Minute).Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("encoding UI action: %w", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	signature := hex.EncodeToString(mac.Sum(nil))
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(string(payload)))
	if err != nil {
		return fmt.Errorf("building UI action callback: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-KubeCube-Signature", signature)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("sending UI action callback: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("assistant UI action callback answered %d", resp.StatusCode)
	}
	return nil
}
