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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
)

// defaultPlatformTimeout bounds one call to the platform, so a platform that
// stops answering does not hold a tool call open forever.
const defaultPlatformTimeout = 60 * time.Second

// maxPlatformAnswerBytes bounds one answer, so a mistaken endpoint cannot make
// the surface hold an unbounded body.
const maxPlatformAnswerBytes = 4 << 20

// AgentEnv accepts 300-second operations and returns screenshot data inline.
// Bound those calls independently of ordinary resource reads.
const environmentPlatformTimeout = 6 * time.Minute
const maxEnvironmentAnswerBytes = 32 << 20

// tokenKey is the context key a request's token travels under.
type tokenKey struct{}

// WithToken returns a context carrying the token a request was established
// from.
//
// The token travels in the context rather than in Session because it is a
// credential: Session is a value that gets logged, compared and printed in
// test failures, and a bearer token in it would leak into all three.
func WithToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, tokenKey{}, token)
}

// TokenFrom reads the token a request was established from.
func TokenFrom(ctx context.Context) (string, error) {
	token, ok := ctx.Value(tokenKey{}).(string)
	if !ok || token == "" {
		return "", fmt.Errorf("this call carries no session token")
	}
	return token, nil
}

// PlatformRefusal is the platform declining to do something for this session.
//
// It is a distinct type because the model has to be able to tell it from a
// failure: a refusal is an answer, and repeating the call will be refused
// again, while a failure is worth retrying.
type PlatformRefusal struct {
	Status int
	Reason string

	// Data is the structured half of the platform's answer, when it has one: a
	// scope refusal carries the hint that says what to ask for. It is passed
	// through rather than flattened, because the field names are the caller's
	// contract.
	Data map[string]interface{}
}

func (e *PlatformRefusal) Error() string {
	return fmt.Sprintf("the platform refused this call (%d): %s", e.Status, e.Reason)
}

// PlatformAuthError is the platform refusing the session's token: it is no
// longer the session's current one, or the platform no longer knows it.
//
// It is separate from a refusal because the transport answers it with HTTP 401
// (D2): a tool result would tell the model to try again, and no retry with the
// same token can succeed.
type PlatformAuthError struct {
	Reason string
}

func (e *PlatformAuthError) Error() string {
	return fmt.Sprintf("the platform did not accept this session's token: %s", e.Reason)
}

// PlatformFailure is the platform not answering, or answering that it broke.
type PlatformFailure struct {
	Status int
	Err    error
}

func (e *PlatformFailure) Error() string {
	if e.Status == 0 {
		return fmt.Sprintf("the platform could not be reached: %s", e.Err)
	}
	return fmt.Sprintf("the platform failed (%d): %s", e.Status, e.Err)
}

func (e *PlatformFailure) Unwrap() error { return e.Err }

// Route is one endpoint of the platform's API.
type Route struct {
	Method string

	// Path builds the path for one call. It is a function because a path
	// carries identifiers that come out of the arguments.
	Path func(session Session, arguments json.RawMessage) (string, error)
}

// Platform calls the platform's API as the session whose token the request
// carried.
//
// It holds no credential of its own: every call presents the session's token,
// so the platform authorizes the session rather than trusting this surface.
type Platform struct {
	// BaseURL is the platform's API root, without a trailing slash.
	BaseURL string

	// Client is the HTTP client. A nil one is replaced with a client that has a
	// timeout.
	Client *http.Client

	// Routes says where each tool's call goes. It is empty until the platform's
	// API for these tools is defined, and a tool with no route is refused
	// rather than guessed at: an endpoint this surface invented would look like
	// a working one.
	Routes map[string]Route

	// AwaitTimeout bounds one bounded wait. The caller may ask for less; it may
	// not ask for more, because a longer wait outlives the proxy chain in front
	// of the platform. A zero value leaves the request's own timeout in place.
	AwaitTimeout time.Duration
}

// awaitTool is the one tool whose call is a bounded wait.
const awaitTool = "await_request"

// maxAwaitSeconds is the ceiling the design puts on one wait, in seconds. A
// deployment configures something shorter, never longer.
const maxAwaitSeconds = 25

// Call serves one tool call, which is what makes Platform a Handler.
func (p Platform) Call(ctx context.Context, session Session, tool Tool, arguments json.RawMessage) (interface{}, error) {
	route, ok := p.Routes[tool.Name]
	if !ok {
		return nil, fmt.Errorf("the platform's API for %s is not defined yet, so this tool cannot be served", tool.Name)
	}

	path, err := route.Path(session, arguments)
	if err != nil {
		return nil, fmt.Errorf("building the call for %s: %w", tool.Name, err)
	}

	var out interface{}
	if err := p.Do(ctx, route.Method, path, p.bodyFor(tool, route, arguments), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// bodyFor says what one call carries in its body.
//
// A read carries nothing: its identifiers are in the path and its filters in
// the query, and a GET with a body is answered by proxies that never read it.
// A bounded wait is the one call whose timeout the surface owns, so it is
// clamped here rather than trusted from the caller.
func (p Platform) bodyFor(tool Tool, route Route, arguments json.RawMessage) interface{} {
	if len(arguments) == 0 && tool.Name == "release_list" {
		return json.RawMessage("{}")
	}
	switch route.Method {
	case http.MethodGet, http.MethodDelete:
		return nil
	}
	if tool.Name == awaitTool && p.AwaitTimeout > 0 {
		return awaitArguments(arguments, p.AwaitTimeout)
	}
	return arguments
}

// awaitArguments fills in the wait a caller may state but not enlarge.
func awaitArguments(arguments json.RawMessage, maximum time.Duration) json.RawMessage {
	body := map[string]interface{}{}
	if len(arguments) > 0 {
		_ = json.Unmarshal(arguments, &body)
	}

	seconds := int(maximum.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	if seconds > maxAwaitSeconds {
		seconds = maxAwaitSeconds
	}
	if requested, ok := body["timeoutSeconds"].(float64); ok && requested >= 1 && int(requested) < seconds {
		seconds = int(requested)
	}
	body["timeoutSeconds"] = seconds

	encoded, err := json.Marshal(body)
	if err != nil {
		return arguments
	}
	return encoded
}

// Do performs one call to the platform and decodes the answer into out.
//
// A call without the session's token is refused here rather than sent: a
// request that reaches the platform unauthenticated would be answered as an
// anonymous caller, and whatever it returned would be nobody's scope.
func (p Platform) Do(ctx context.Context, method, path string, body, out interface{}) error {
	token, err := TokenFrom(ctx)
	if err != nil {
		return err
	}
	if p.BaseURL == "" {
		return fmt.Errorf("this surface has no platform to call")
	}

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encoding the call: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}

	timeout, limit := defaultPlatformTimeout, maxPlatformAnswerBytes
	if strings.HasPrefix(path, agentapi.Prefix+environmentToolPathPrefix) {
		timeout, limit = environmentPlatformTimeout, maxEnvironmentAnswerBytes
	}
	// Direct calls wait for the decision before starting their execution timeout.
	// Resource apply and delete share the object path with a read, so the method
	// is the only thing that tells a mutation apart from it.
	endpoint, _, _ := strings.Cut(path, "?")
	resourceWrite := (method == http.MethodPost || method == http.MethodDelete) &&
		strings.HasPrefix(endpoint, agentapi.Prefix+"/resources/")
	helmWrite := method == http.MethodPost && strings.HasPrefix(endpoint, agentapi.Prefix+"/helm/releases/") && (strings.HasSuffix(endpoint, "/changes/upgrade") || strings.HasSuffix(endpoint, "/changes/rollback") || strings.HasSuffix(endpoint, "/changes/uninstall"))
	if helmWrite || resourceWrite || (method == http.MethodPost && (strings.HasSuffix(endpoint, "/exec") ||
		modification.IsDirectTool(appv1.ToolName(strings.TrimPrefix(endpoint, agentapi.Prefix+environmentToolPathPrefix))))) {
		timeout = modification.MaxDecisionTimeout + 11*time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	url := strings.TrimSuffix(p.BaseURL, "/") + "/" + strings.TrimPrefix(path, "/")
	request, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return fmt.Errorf("building the call: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}

	response, err := client.Do(request)
	if err != nil {
		return &PlatformFailure{Err: err}
	}
	defer response.Body.Close()

	answer, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return &PlatformFailure{Status: response.StatusCode, Err: err}
	}
	if len(answer) > limit {
		return &PlatformFailure{Status: response.StatusCode, Err: fmt.Errorf("answer exceeds %d MiB after JSON encoding, including metadata and base64 expansion. Request less output or read a smaller portion", limit>>20)}
	}

	if response.StatusCode < 200 || response.StatusCode > 299 {
		return platformError(response.StatusCode, answer)
	}

	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return &PlatformFailure{Status: response.StatusCode, Err: fmt.Errorf("the answer could not be read: %w", err)}
	}

	return nil
}

// platformError turns a status and a body into a refusal or a failure.
//
// The split is the one the model needs: a refusal is a decision about this
// session, and a failure is the platform not deciding at all. The platform's
// own message and structured data are carried through, because they are written
// for a person and this surface has nothing better to add.
func platformError(status int, body []byte) error {
	reason := ""
	var data map[string]interface{}
	info := &errcode.ErrorInfoData{}
	if err := json.Unmarshal(body, info); err == nil {
		// A body that carries data but no error info is possible: the embedded
		// pointer stays nil when the answer has neither code nor message.
		if info.ErrorInfo != nil {
			reason = info.Message
		}
		data = info.Data
	}

	switch {
	case status == http.StatusUnauthorized:
		return &PlatformAuthError{Reason: orDefault(reason, "the platform did not accept this session's token")}

	case status == http.StatusForbidden,
		status == http.StatusNotFound,
		status == http.StatusConflict,
		status == http.StatusUnprocessableEntity:
		return &PlatformRefusal{Status: status, Reason: orDefault(reason, "the platform declined the call"), Data: data}

	case status == http.StatusTooManyRequests:
		return &PlatformFailure{Status: status, Err: errors.New("the platform is rate limiting this surface")}

	case status >= 500:
		return &PlatformFailure{Status: status, Err: errors.New(orDefault(reason, "the platform reported a failure"))}

	default:
		return &PlatformFailure{Status: status, Err: errors.New(orDefault(reason, "the platform rejected the call as malformed"))}
	}
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
