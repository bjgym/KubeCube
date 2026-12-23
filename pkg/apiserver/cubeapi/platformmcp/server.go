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
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

const maxMessageBytes = 1 << 20

const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func (h *Handler) serveMCP(c *gin.Context) {
	if c.Request.Method != http.MethodPost {
		c.Header("Allow", http.MethodPost)
		c.String(http.StatusMethodNotAllowed, "this endpoint takes POST")
		return
	}
	identity, ok := IdentityFrom(c)
	if !ok {
		refuse(c)
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxMessageBytes))
	if err != nil {
		c.String(http.StatusBadRequest, "the request body could not be read")
		return
	}
	reply := h.handle(c.Request.Context(), c, identity, body)
	if reply == nil {
		c.Status(http.StatusAccepted)
		return
	}
	c.Data(http.StatusOK, "application/json", reply)
}

func (h *Handler) handle(ctx context.Context, c *gin.Context, identity Identity, body []byte) []byte {
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return marshalRPC(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: codeParseError, Message: "the message is not JSON"}})
	}
	if req.Method == "" {
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: codeInvalidRequest, Message: "the message has no method"}})
	}
	if len(req.ID) == 0 {
		return nil
	}

	switch req.Method {
	case "initialize":
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]interface{}{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"serverInfo":      map[string]interface{}{"name": h.ServerName, "version": h.Version},
		}})
	case "ping":
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]interface{}{}})
	case "tools/list":
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]interface{}{"tools": h.advertisedTools(identity)}})
	case "tools/call":
		return h.callTool(ctx, c, identity, req)
	default:
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{
			Code:    codeMethodNotFound,
			Message: fmt.Sprintf("this server does not serve %s", req.Method),
		}})
	}
}

func (h *Handler) advertisedTools(identity Identity) []map[string]interface{} {
	tools := h.toolCatalogue()
	out := make([]map[string]interface{}, 0, len(tools))
	for _, tool := range tools {
		if identity.External() && tool.AssistantOnly {
			continue
		}
		if !identity.AllowsTool(tool.Name) {
			continue
		}
		item := map[string]interface{}{
			"name":        tool.Name,
			"description": tool.Description,
			"inputSchema": tool.InputSchema,
		}
		if tool.Title != "" {
			item["title"] = tool.Title
		}
		item["annotations"] = map[string]interface{}{
			"readOnlyHint":    tool.ReadOnly,
			"destructiveHint": false,
			"idempotentHint":  tool.ReadOnly,
			"openWorldHint":   false,
		}
		out = append(out, item)
	}
	return out
}

func (h *Handler) callTool(ctx context.Context, c *gin.Context, identity Identity, req rpcRequest) []byte {
	var params callParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{
			Code:    codeInvalidParams,
			Message: "tools/call needs a tool name",
		}})
	}
	tool, ok := h.lookupTool(params.Name)
	if !ok {
		auditutils.SetChain(c, auditutils.Chain{Tool: params.Name, Decision: "error", Result: "unknown tool"})
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{
			Code:    codeInvalidParams,
			Message: fmt.Sprintf("this server does not serve the tool %s", params.Name),
		}})
	}
	auditutils.SetChain(c, auditutils.Chain{Tool: tool.Name})

	if identity.External() && tool.AssistantOnly {
		refusal := &Refusal{Status: http.StatusForbidden, Message: "the tool " + tool.Name + " is only available to the console assistant"}
		setDecision(c, refusal)
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: errorToolResult(refusal)})
	}
	if !identity.AllowsTool(tool.Name) {
		refusal := &Refusal{Status: http.StatusForbidden, Message: "the platform MCP grant does not allow the tool " + tool.Name}
		setDecision(c, refusal)
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: errorToolResult(refusal)})
	}
	if tool.Handler == nil {
		refusal := &Refusal{Status: http.StatusInternalServerError, Message: "the tool " + tool.Name + " has no handler"}
		setDecision(c, refusal)
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: errorToolResult(refusal)})
	}

	call := &Call{Identity: identity, Tool: tool, Arguments: params.Arguments}
	result, err := safeCall(ctx, tool, call)
	if err != nil {
		setDecision(c, err)
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: errorToolResult(err)})
	}

	structured := map[string]interface{}{"result": result}
	if identity.Assistant() && tool.Navigation != nil {
		if navigation := tool.Navigation(call, result); navigation != nil {
			structured["navigation"] = navigation
		}
	}
	text, err := json.Marshal(structured)
	if err != nil {
		refusal := &Refusal{Status: http.StatusInternalServerError, Message: "the tool result could not be encoded"}
		setDecision(c, refusal)
		return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: errorToolResult(refusal)})
	}

	mcpResult := map[string]interface{}{
		"content":           []map[string]interface{}{{"type": "text", "text": string(text)}},
		"isError":           false,
		"structuredContent": structured,
		"_meta": map[string]interface{}{
			"kubecube.io/mode": identity.Mode,
		},
	}
	if navigation, ok := structured["navigation"]; ok {
		mcpResult["_meta"].(map[string]interface{})["kubecube.io/navigation"] = navigation
	}
	auditutils.SetChain(c, auditutils.Chain{Decision: "allow", Result: "ok"})
	return marshalRPC(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: mcpResult})
}

func safeCall(ctx context.Context, tool Tool, call *Call) (result interface{}, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = &Refusal{Status: http.StatusInternalServerError, Message: fmt.Sprintf("the tool %s panicked: %v", tool.Name, recovered)}
		}
	}()
	return tool.Handler(ctx, call)
}

func (h *Handler) lookupTool(name string) (Tool, bool) {
	for _, tool := range h.toolCatalogue() {
		if tool.Name == name {
			return tool, true
		}
	}
	return Tool{}, false
}

func setDecision(c *gin.Context, err error) {
	decision := "error"
	result := "error"
	var refusal *Refusal
	if errors.As(err, &refusal) {
		result = refusal.Message
		if refusal.Status == http.StatusForbidden || refusal.Status == http.StatusUnauthorized {
			decision = "deny"
		}
	}
	auditutils.SetChain(c, auditutils.Chain{Decision: decision, Result: truncateResult(result)})
}

func truncateResult(result string) string {
	if len(result) <= 512 {
		return result
	}
	return result[:512]
}

func errorToolResult(err error) map[string]interface{} {
	status := http.StatusInternalServerError
	message := err.Error()
	var data map[string]interface{}
	var refusal *Refusal
	if errors.As(err, &refusal) {
		status = refusal.Status
		message = refusal.Message
		data = refusal.Data
	}
	payload := map[string]interface{}{"code": status, "message": message}
	if data != nil {
		payload["data"] = data
	}
	encoded, encodeErr := json.Marshal(payload)
	if encodeErr != nil {
		encoded = []byte(message)
	}
	return map[string]interface{}{
		"content": []map[string]interface{}{{"type": "text", "text": string(encoded)}},
		"isError": true,
	}
}

func marshalRPC(v interface{}) []byte {
	out, err := json.Marshal(v)
	if err != nil {
		return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","error":{"code":%d,"message":"the reply could not be encoded"}}`, codeInternalError))
	}
	return out
}
