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

package platformmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt"

	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

func TestIssuePlatformTokenBindsUserAndConversation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "platform-test-secret"
	t.Setenv("MCP_TOKEN_SECRET", secret)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(constants.UserName, "alice")
		c.Next()
	})
	NewHandler().AddApisTo(router)

	body := `{"conversation_id":"conv-1","turn_id":"turn-1","ttl_seconds":120}`
	req := httptest.NewRequest(http.MethodPost, constants.ApiPathRoot+TokenPath, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var answer struct {
		Token       string `json:"token"`
		MCPEndpoint string `json:"mcp_endpoint"`
		ClientKind  string `json:"client_kind"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decode answer: %v", err)
	}
	if answer.MCPEndpoint != MCPPath || answer.ClientKind != mcp.ClientKindAssistant {
		t.Fatalf("answer = %+v", answer)
	}
	session, err := (mcp.Verifier{Secret: env.MCPTokenSecret()}).VerifyPlatform(answer.Token)
	if err != nil {
		t.Fatalf("VerifyPlatform: %v", err)
	}
	if session.Owner != "alice" || session.ConversationID != "conv-1" || session.TurnID != "turn-1" {
		t.Fatalf("session = %+v, want alice bound to conv-1/turn-1", session)
	}
}

func TestIssuePlatformTokenRejectsMissingTurn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("MCP_TOKEN_SECRET", "platform-test-secret")
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(constants.UserName, "alice")
		c.Next()
	})
	NewHandler().AddApisTo(router)
	req := httptest.NewRequest(http.MethodPost, constants.ApiPathRoot+TokenPath, bytes.NewBufferString(`{"conversation_id":"conv-1"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestOpenPageEmitsStructuredAssistantAction(t *testing.T) {
	var got UIAction
	h := &handler{h: &Handler{Emit: func(session mcp.Session, action UIAction) error {
		if session.Owner != "alice" || session.ConversationID != "conv-1" {
			t.Fatalf("session = %+v", session)
		}
		got = action
		return nil
	}}}
	session := mcp.Session{Platform: true, Owner: "alice", ClientKind: mcp.ClientKindAssistant, ConversationID: "conv-1", TurnID: "turn-1"}
	tool, ok := mcp.LookupPlatformTool(session, "open_page")
	if !ok {
		t.Fatal("open_page is not in the assistant catalogue")
	}
	result, err := h.Call(context.Background(), session, tool, json.RawMessage(`{"route":"resource-group-detail","params":{"cluster":"c1","namespace":"ns","name":"g"}}`))
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if got.Type != "navigate" || got.Route != "resource-group-detail" || got.Params["name"] != "g" {
		t.Fatalf("action = %+v", got)
	}
	if result == nil {
		t.Fatal("Call returned no result")
	}
}

func TestOpenPageRefusesUnknownRouteAndExternalMode(t *testing.T) {
	h := &handler{h: NewHandler()}
	session := mcp.Session{Platform: true, Owner: "alice", ClientKind: mcp.ClientKindAssistant, ConversationID: "conv-1", TurnID: "turn-1"}
	tool, _ := mcp.LookupPlatformTool(session, "open_page")
	if _, err := h.Call(context.Background(), session, tool, json.RawMessage(`{"route":"https://evil.test"}`)); err == nil {
		t.Fatal("unknown route was accepted")
	}
	external := mcp.Session{Platform: true, Owner: "alice", ClientKind: mcp.ClientKindExternal}
	if _, ok := mcp.LookupPlatformTool(external, "open_page"); ok {
		t.Fatal("external session sees open_page")
	}
}

func TestPlatformMCPEndpointServesToolCall(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "platform-http-secret"
	t.Setenv("MCP_TOKEN_SECRET", secret)
	now := time.Now().UTC()
	token, err := mcp.SignPlatform(secret, mcp.PlatformClaims{
		Kind:           mcp.PlatformTokenKind,
		ClientKind:     mcp.ClientKindAssistant,
		ConversationID: "conv-1",
		TurnID:         "turn-1",
		Tools:          []string{"get_current_user"},
		StandardClaims: jwt.StandardClaims{
			Audience: mcp.Audience, Subject: "alice", Id: "jti-1",
			IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
		},
	})
	if err != nil {
		t.Fatalf("SignPlatform: %v", err)
	}
	router := gin.New()
	AddMCPTo(router, &Handler{Emit: func(mcp.Session, UIAction) error { return nil }})
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_current_user","arguments":{}}}`
	req := httptest.NewRequest(http.MethodPost, MCPPath, bytes.NewBufferString(call))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("alice")) || !bytes.Contains(rec.Body.Bytes(), []byte("assistant")) {
		t.Fatalf("answer = %s", rec.Body.String())
	}
}
