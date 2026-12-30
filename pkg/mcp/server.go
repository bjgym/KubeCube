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

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// ProtocolVersion is the revision of the Model Context Protocol this server
// speaks.
const ProtocolVersion = "2025-06-18"

// maxMessageBytes bounds one request, so a client cannot make the server hold
// an unbounded body.
const maxMessageBytes = 4 << 20

// codeSessionUnauthorized is the server-side JSON-RPC error code for "the
// platform no longer accepts this session". It is in the implementation-defined
// range, because the transport's own status carries the meaning and the body
// only has to be parseable.
const codeSessionUnauthorized = -32001

// Handler serves one tool call. The platform API implements it, and the server
// holds no cluster credential of its own.
type Handler interface {
	Call(ctx context.Context, session Session, tool Tool, arguments json.RawMessage) (any, error)
}

// Server dispatches JSON-RPC messages from an MCP client.
type Server struct {
	// Session is the scope every call is checked against when SessionFrom is
	// not set.
	Session Session

	// SessionFrom resolves the session of one request from the bearer token it
	// presented, which is where a token is verified. A deployment sets it; a
	// test that wants one fixed session leaves it nil, and a deployment must
	// not, because Session alone is the same scope for every caller.
	SessionFrom func(token string) (Session, error)

	// Handler serves the tools.
	Handler Handler

	// Limiter bounds how hard one session may drive the platform. A nil one
	// applies no limit, which is what a unit test wants and a deployment must
	// not leave unset.
	Limiter *RateLimiter

	// Name and Version are what the server reports when a client initializes.
	Name    string
	Version string
}

// refreshSession replaces the mutable grants on the request-local session.
// AgentAuth already verified the token against the live UID, JTI and owner.
func (s *Server) refreshSession(ctx context.Context, session *Session, listing bool) error {
	platform, ok := s.Handler.(environmentPlatform)
	if !ok {
		return fmt.Errorf("session platform unavailable")
	}
	var answer struct {
		Session struct {
			appv1.AgentSessionSpec
			UID, Name, Namespace string
			Owner                string `json:"owner"`
			ExpiresAt            metav1.Time
			Phase                appv1.SessionPhase
			Permissions          json.RawMessage `json:"permissions"`
		}
	}
	if err := platform.Do(ctx, http.MethodGet, agentapi.SessionInfo(), nil, &answer); err != nil {
		return err
	}
	live := &answer.Session
	if live.UID != session.UID || live.Name != session.SessionName || live.Namespace != session.SessionNamespace ||
		live.Owner != session.Owner || live.Phase != appv1.SessionPhaseReady || live.ExpiresAt.IsZero() {
		return fmt.Errorf("invalid live session")
	}
	spec := &live.AgentSessionSpec
	// A missing field (old server) must fail closed. An explicit null is valid.
	if err := json.Unmarshal(live.Permissions, &spec.Permissions); err != nil {
		return err
	}
	facts, err := scope.FactsOf(&appv1.AgentSession{Spec: *spec})
	if err != nil || !facts.Scoped || !session.Scope.Equal(facts.Scope) {
		return fmt.Errorf("live scope differs from token")
	}
	session.ExpiresAt = earlierTime(session.ExpiresAt, live.ExpiresAt.Time)
	session.Capabilities = facts.Capabilities
	session.Permissions = facts.Permissions
	session.EnvironmentCapabilities = spec.EnvironmentCapabilities
	session.Tools = make([]string, len(spec.Tools))
	for i, name := range spec.Tools {
		session.Tools[i] = string(name)
	}
	spec.AgentEnvGateway = session.AgentEnvGateway
	if listing {
		session.business = EffectiveBusinessTools(spec)
	} else {
		session.business = BusinessTools(spec)
	}
	return nil
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// JSON-RPC error codes, from the specification.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// outcome includes the reply and any transport-level denial.
//
// These are separate from a tool result because a platform refusing the
// session is not something the model can retry: the token it holds will not
// start working, so the transport has to say 401 (D2).
type outcome struct {
	reply        []byte
	unauthorized bool
	forbidden    bool
}

// Handle answers one message and returns the reply, or nil for a notification,
// which by definition has none.
//
// A refused call is a result carrying isError rather than a protocol error: the
// call was understood and answered, and the model is meant to read the reason
// and try something else. A malformed request is a protocol error, because
// there is nothing to answer.
func (s *Server) Handle(ctx context.Context, message []byte) []byte {
	return s.handle(ctx, s.Session, message).reply
}

func (s *Server) handle(ctx context.Context, session Session, message []byte) outcome {
	var req request
	if err := json.Unmarshal(message, &req); err != nil {
		return outcome{reply: marshal(response{JSONRPC: "2.0", Error: &rpcError{Code: codeParseError, Message: "the message is not JSON"}})}
	}
	if req.Method == "" {
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: codeInvalidRequest, Message: "the message has no method"}})}
	}

	// A notification carries no id and gets no reply.
	if len(req.ID) == 0 {
		return outcome{}
	}

	if (req.Method == "tools/list" || req.Method == "tools/call") && s.SessionFrom != nil &&
		session.Scoped && !session.HasVerificationTool() && !session.HasDeliveryTool() {
		if err := s.refreshSession(ctx, &session, req.Method == "tools/list"); err != nil {
			var auth *PlatformAuthError
			return outcome{unauthorized: errors.As(err, &auth), forbidden: true, reply: marshal(response{
				JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: codeSessionUnauthorized, Message: "session information unavailable"},
			})}
		}
	}

	switch req.Method {
	case "initialize":
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: map[string]interface{}{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"serverInfo":      map[string]interface{}{"name": s.Name, "version": s.Version},
		}})}

	case "ping":
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: map[string]interface{}{}})}

	case "tools/list":
		if session.HasVerificationTool() {
			if err := s.verificationDiscovery(ctx, session); err != nil {
				var auth *PlatformAuthError
				return outcome{unauthorized: errors.As(err, &auth), forbidden: true, reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: codeSessionUnauthorized, Message: "verification catalogue unavailable"}})}
			}
		}
		if session.HasDeliveryTool() {
			live, err := s.deliveryDiscovery(ctx, session)
			if err != nil {
				var auth *PlatformAuthError
				return outcome{unauthorized: errors.As(err, &auth), forbidden: true, reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: codeSessionUnauthorized, Message: "delivery catalogue unavailable"}})}
			}
			session = live
		}
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: s.discovery(session, req.Params)})}

	case "tools/call":
		return s.call(ctx, session, req)

	default:
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{
			Code:    codeMethodNotFound,
			Message: fmt.Sprintf("this server does not serve %s", req.Method),
		}})}
	}
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func (s *Server) call(ctx context.Context, session Session, req request) outcome {
	var params callParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{
			Code:    codeInvalidParams,
			Message: "tools/call needs a tool name",
		}})}
	}

	tool, ok := session.platformTool(params.Name)
	if !ok {
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{
			Code:    codeInvalidParams,
			Message: fmt.Sprintf("this server does not serve the tool %s", params.Name),
		}})}
	}

	if err := session.Authorize(tool); err != nil {
		if session.VerificationSession() {
			s.invalidateVerification(ctx, tool.Name)
		}
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
	}
	if err := session.authorizeCall(tool, params.Arguments); err != nil {
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
	}

	if params.Name == describeSessionTool && len(params.Arguments) > 0 {
		var args map[string]json.RawMessage
		if err := json.Unmarshal(params.Arguments, &args); err != nil || len(args) != 0 {
			err := &ArgumentError{Reason: "describe_session takes no arguments"}
			return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
		}
	}

	if tool.Name == "destroy_sandbox" {
		var confirmation struct {
			ConfirmSessionUID string `json:"confirmSessionUID"`
			Cancel            bool   `json:"cancel"`
		}
		if err := json.Unmarshal(params.Arguments, &confirmation); err != nil || confirmation.Cancel || confirmation.ConfirmSessionUID != session.UID {
			err := &ArgumentError{Reason: destructionNotice(session) + " No action was taken."}
			return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
		}
	}

	// The limit applies after the scope gate: a refused call costs nothing and
	// must not spend a token the caller still needs for an allowed one.
	if s.Limiter != nil {
		if tool.Name == awaitTool {
			if err := s.Limiter.AcquireWait(session.UID); err != nil {
				return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
			}
			defer s.Limiter.ReleaseWait(session.UID)
		} else if err := s.Limiter.Allow(session.UID); err != nil {
			return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
		}
	}

	if s.Handler == nil {
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: toolResult("this server has no platform to call yet", true)})}
	}

	result, err := s.Handler.Call(ctx, session, tool, params.Arguments)
	if err != nil {
		var denied *PlatformRefusal
		if session.HasDeliveryTool() && errors.As(err, &denied) && (denied.Status == http.StatusForbidden || denied.Status == http.StatusNotFound) {
			return outcome{forbidden: true, reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: toolResult("delivery read denied", true)})}
		}
		var unauthorized *PlatformAuthError
		if errors.As(err, &unauthorized) {
			return outcome{
				reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{
					Code:    codeSessionUnauthorized,
					Message: unauthorized.Error() + ". Reconnect using a fresh session token.",
				}}),
				unauthorized: true,
			}
		}
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
	}

	// AgentEnv already supplies an MCP CallToolResult. Keep native image and
	// text blocks, including their order and metadata, on the wire.
	if tool.Class == classAgentEnvGateway || scope.IsEnvironmentTool(tool.Name) {
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: result})}
	}
	text, err := json.Marshal(result)
	if err == nil && params.Name == describeSessionTool {
		text, err = session.description(text)
	}
	if err != nil {
		return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: errorResult(err)})}
	}

	return outcome{reply: marshal(response{JSONRPC: "2.0", ID: req.ID, Result: guidedResult(session, params, text)})}
}

// Return only public scope information. In particular, never fall back to
// returning the full grants or session record during a rolling upgrade.
func (s Session) description(raw []byte) ([]byte, error) {
	var permissions struct {
		Session struct {
			Scope struct {
				Kind    string `json:"kind"`
				Name    string `json:"name"`
				Cluster string `json:"cluster"`
			} `json:"scope"`
			Mode      string `json:"mode"`
			Selection struct {
				Mode string `json:"mode"`
			} `json:"selection"`
			Capabilities []string `json:"capabilities"`
			Namespaces   []string `json:"namespaces"`
			Baseline     struct {
				Operations []string `json:"operations"`
				Kinds      []string `json:"kinds"`
			} `json:"baseline"`
			Guidance string `json:"guidance"`
		} `json:"session"`
	}
	view := &permissions.Session
	if err := json.Unmarshal(raw, &permissions); err != nil || view.Scope.Kind != string(s.Scope.Kind) ||
		view.Scope.Name != s.Scope.Ref.Name || view.Scope.Cluster != s.Scope.Ref.Cluster {
		return nil, &PlatformFailure{Status: http.StatusServiceUnavailable, Err: errors.New("the platform did not return this session's scope")}
	}
	return json.Marshal(view)
}

// errorResult turns a failed call into the tool result §4.4 describes: a JSON
// document carrying the code, the platform's message and, when the platform
// sent one, the structured data a caller can act on.
//
// The text is always parseable JSON because the model is meant to read the code
// and the hint rather than match a sentence; a bare sentence would be a
// contract that changes with every wording fix.
func errorResult(err error) map[string]interface{} {
	code := http.StatusInternalServerError
	message := err.Error()
	var data map[string]interface{}

	var platformRefusal *PlatformRefusal
	var platformFailure *PlatformFailure
	var rateLimited *RateLimitError
	var refused *Refusal
	var argument *ArgumentError

	switch {
	case errors.As(err, &platformRefusal):
		code, message, data = platformRefusal.Status, platformRefusal.Reason, platformRefusal.Data
	case errors.As(err, &rateLimited):
		code = http.StatusTooManyRequests
		data = map[string]interface{}{"retryAfterSeconds": rateLimited.RetryAfterSeconds}
	case errors.As(err, &refused):
		code = http.StatusForbidden
	case errors.As(err, &argument):
		code = http.StatusBadRequest
	case errors.As(err, &platformFailure):
		if platformFailure.Status != 0 {
			code = platformFailure.Status
		} else {
			code = http.StatusServiceUnavailable
		}
	}

	payload := map[string]interface{}{"code": code, "message": message}
	switch code {
	case http.StatusForbidden:
		payload["nextStep"] = "Check selected tools, scope and capabilities in the session wizard. Check the target operation in session permissions. Pod exec requires a direct execution grant. A request tool submits for policy review."
	case http.StatusTooManyRequests:
		payload["nextStep"] = "Wait retryAfterSeconds when provided, release any concurrent await, then retry with the original idempotency key."
	case http.StatusUnauthorized:
		payload["nextStep"] = "Reconnect using a fresh session token."
	}
	if data != nil {
		payload["data"] = data
	}
	encoded, encodeErr := json.Marshal(payload)
	if encodeErr != nil {
		return toolResult(message, true)
	}
	return toolResult(string(encoded), true)
}

// advertised is the tools/list answer for one session. A session that was
// established sees only the tools its allowlist, mode, scope and capabilities
// allow; the zero session keeps the whole catalogue for the local-only test
// surface, while a deployment always resolves a session before this point.
func (s *Server) advertised(session Session) []map[string]interface{} {
	tools := Catalogue()
	if session.namespaceScope() {
		tools = append(tools, AgentEnvGatewayTools(session.AgentEnvGateway)...)
		tools = append(tools, session.business...)
	}

	out := make([]map[string]interface{}, 0, len(tools))
	for _, tool := range tools {
		if session.UID != "" || session.Scoped {
			if err := session.Authorize(tool); err != nil {
				continue
			}
		}
		if tool.Name == "destroy_sandbox" && session.UID != "" {
			tool.Description = destructionNotice(session)
			tool.InputSchema = destructionSchema(session)
		}
		if tool.Name == "list_permissions" && session.namespaceScope() {
			tool.Description = "List active and absorbed grants, the current session scope and its read baseline. Empty grant lists alone do not determine read access."
			out = append(out, map[string]interface{}{
				"name":        describeSessionTool,
				"description": "Start here to discover the tenant or project, namespaces in scope, selection and read baseline. Access to each object still depends on live RBAC, grants and filters.",
				"inputSchema": tool.InputSchema,
			})
		}
		out = append(out, map[string]interface{}{
			"name":        tool.Name,
			"description": tool.Description,
			"inputSchema": tool.InputSchema,
		})
	}

	return out
}

func toolResult(text string, isError bool) map[string]interface{} {
	return map[string]interface{}{
		"content": []map[string]interface{}{{"type": "text", "text": text}},
		"isError": isError,
	}
}

func marshal(v interface{}) []byte {
	out, err := json.Marshal(v)
	if err != nil {
		// The values marshalled here are built by this package, so a failure
		// means a programming error rather than bad input.
		return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","error":{"code":%d,"message":"the reply could not be encoded"}}`, codeInternalError))
	}
	return out
}

// ServeHTTP serves the streamable HTTP transport: one JSON-RPC message per
// POST, answered with JSON.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "this endpoint takes POST", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxMessageBytes+1))
	if len(body) > maxMessageBytes {
		http.Error(w, "the request exceeds 4 MiB", http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		http.Error(w, "the request body could not be read", http.StatusBadRequest)
		return
	}

	session := s.Session
	ctx := r.Context()
	if s.SessionFrom != nil {
		token, err := BearerToken(r)
		if err != nil {
			http.Error(w, "the request carried no bearer token. Reconnect with a session token.", http.StatusUnauthorized)
			return
		}

		resolved, err := s.SessionFrom(token)
		if err != nil {
			http.Error(w, "the session could not be established. Reconnect with a fresh session token.", http.StatusUnauthorized)
			return
		}
		session = resolved

		// The token travels with the request, so a tool can present it to the
		// platform: this server holds no credential of its own, and the platform
		// authorizes the session rather than trusting the surface.
		ctx = WithToken(ctx, token)
	}

	answered := s.handle(ctx, session, body)
	if answered.unauthorized {
		// The platform no longer accepts the session's token. This is the
		// transport's own 401 rather than a tool result, because no retry with
		// the same token can succeed. The body is still parseable JSON-RPC, so
		// a client that reads it gets a reason.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(answered.reply)
		return
	}
	if answered.forbidden {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(answered.reply)
		return
	}
	if answered.reply == nil {
		// A notification is answered with nothing at all.
		w.WriteHeader(http.StatusAccepted)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(answered.reply)
}
