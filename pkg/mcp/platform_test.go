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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kubecube-io/kubecube/pkg/modification"
)

func platformFor(t *testing.T, handler http.HandlerFunc) Platform {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	return Platform{BaseURL: server.URL}
}

func TestDoReportsEncodedAnswerLimit(t *testing.T) {
	ctx := WithToken(context.Background(), "session-token")
	for _, size := range []int{maxPlatformAnswerBytes, maxPlatformAnswerBytes + 1} {
		p := platformFor(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "\""+strings.Repeat("x", size-2)+"\"")
		})
		var out string
		err := p.Do(ctx, http.MethodGet, "/test", nil, &out)
		if size == maxPlatformAnswerBytes {
			if err != nil || len(out) != size-2 {
				t.Fatalf("limit rejected: %v", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "exceeds 4 MiB") {
			t.Fatalf("oversize: %v", err)
		}
	}
}

func TestDoPresentsTheSessionToken(t *testing.T) {
	var presented string
	var contentType string

	platform := platformFor(t, func(w http.ResponseWriter, r *http.Request) {
		presented = r.Header.Get("Authorization")
		contentType = r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"ResourceGroup","metadata":{"name":"shop-web"}}`))
	})

	var out map[string]interface{}
	ctx := WithToken(context.Background(), "session-token")

	err := platform.Do(ctx, http.MethodGet, "/api/v1/cube/resource-groups/demo/shop-web", nil, &out)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}

	if presented != "Bearer session-token" {
		t.Errorf("Authorization = %q, want the session's token", presented)
	}
	if contentType != "" {
		t.Errorf("Content-Type = %q, want none on a call with no body", contentType)
	}
	if out["kind"] != "ResourceGroup" {
		t.Errorf("answer = %v, want the platform's answer decoded", out)
	}
}

func TestDoSendsABody(t *testing.T) {
	var got map[string]interface{}

	platform := platformFor(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("the body could not be read: %v", err)
		}
		_, _ = w.Write([]byte(`{}`))
	})

	ctx := WithToken(context.Background(), "session-token")
	body := map[string]interface{}{"manifests": []string{"a"}}

	if err := platform.Do(ctx, http.MethodPost, "/api/v1/cube/sandbox/apply", body, nil); err != nil {
		t.Fatalf("Do: %v", err)
	}

	if got["manifests"] == nil {
		t.Errorf("body = %v, want the arguments sent", got)
	}
}

// A call that reaches the platform without the session's token would be
// answered as an anonymous caller, and whatever came back would be nobody's
// scope. It is refused here instead of sent.
func TestDoRefusesWithoutAToken(t *testing.T) {
	called := false
	platform := platformFor(t, func(w http.ResponseWriter, _ *http.Request) {
		called = true
		_, _ = w.Write([]byte(`{}`))
	})

	err := platform.Do(context.Background(), http.MethodGet, "/api/v1/cube/resource-groups", nil, nil)
	if err == nil {
		t.Fatal("Do = nil, want a refusal")
	}
	if called {
		t.Error("the platform was called without a token")
	}
}

func TestDoRefusesWithoutAPlatform(t *testing.T) {
	ctx := WithToken(context.Background(), "session-token")

	if err := (Platform{}).Do(ctx, http.MethodGet, "/anything", nil, nil); err == nil {
		t.Fatal("Do = nil, want a refusal")
	}
}

func TestDoSeparatesARefusalFromAFailure(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     string
		refusal  bool
		contains string
	}{
		{
			name: "a call outside the session's scope", status: http.StatusForbidden,
			body: `{"code":403,"message":"the object is not a member of this group"}`, refusal: true,
			contains: "not a member of this group",
		},
		{
			name: "an object the platform does not have", status: http.StatusNotFound,
			body: `{"code":404,"message":"deployment not found."}`, refusal: true,
			contains: "deployment not found.",
		},
		{
			name: "a conflict", status: http.StatusConflict,
			body: `{"code":409,"message":"the group already holds this object"}`, refusal: true,
			contains: "already holds",
		},
		{
			name: "a refusal with no message", status: http.StatusForbidden,
			body: `not json at all`, refusal: true,
			contains: "declined the call",
		},
		{
			name: "the platform breaking", status: http.StatusInternalServerError,
			body: `{"code":500,"message":"internal error"}`, refusal: false,
			contains: "internal error",
		},
		{
			name: "the platform rate limiting", status: http.StatusTooManyRequests,
			body: `{}`, refusal: false,
			contains: "rate limiting",
		},
		{
			name: "a malformed call", status: http.StatusBadRequest,
			body: `{"code":400,"message":"Param name is missing."}`, refusal: false,
			contains: "Param name is missing.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platform := platformFor(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})

			ctx := WithToken(context.Background(), "session-token")
			err := platform.Do(ctx, http.MethodGet, "/anything", nil, nil)
			if err == nil {
				t.Fatal("Do = nil, want an error")
			}

			var refusal *PlatformRefusal
			var failure *PlatformFailure

			if tt.refusal {
				if !errors.As(err, &refusal) {
					t.Fatalf("Do = %v, want a refusal the model can read as an answer", err)
				}
				if errors.As(err, &failure) {
					t.Error("a refusal was also reported as a failure")
				}
			} else {
				if !errors.As(err, &failure) {
					t.Fatalf("Do = %v, want a failure rather than a refusal", err)
				}
				if errors.As(err, &refusal) {
					t.Error("a failure was also reported as a refusal")
				}
			}

			if !strings.Contains(err.Error(), tt.contains) {
				t.Errorf("error = %q, want it to carry %q", err.Error(), tt.contains)
			}
		})
	}
}

func TestDoReportsAnUnreachablePlatform(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Close()

	platform := Platform{BaseURL: server.URL}
	ctx := WithToken(context.Background(), "session-token")

	err := platform.Do(ctx, http.MethodGet, "/anything", nil, nil)

	var failure *PlatformFailure
	if !errors.As(err, &failure) {
		t.Fatalf("Do = %v, want a failure", err)
	}
	if failure.Status != 0 {
		t.Errorf("status = %d, want none for a call that never arrived", failure.Status)
	}
	if !strings.Contains(err.Error(), "could not be reached") {
		t.Errorf("error = %q, want it to say the platform was unreachable", err.Error())
	}
}

func TestDoReportsAnAnswerItCannotRead(t *testing.T) {
	platform := platformFor(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`this is not json`))
	})

	ctx := WithToken(context.Background(), "session-token")
	var out map[string]interface{}

	err := platform.Do(ctx, http.MethodGet, "/anything", nil, &out)

	var failure *PlatformFailure
	if !errors.As(err, &failure) {
		t.Fatalf("Do = %v, want a failure", err)
	}
}

// The routes are the part of the platform's API this surface does not define
// yet. A tool without one must say so rather than invent an endpoint that looks
// like a working one.
func TestCallRefusesAToolWithNoRoute(t *testing.T) {
	platform := Platform{BaseURL: "http://platform.invalid"}
	ctx := WithToken(context.Background(), "session-token")

	_, err := platform.Call(ctx, readySession(), mustTool(t, "describe_group"), nil)
	if err == nil {
		t.Fatal("Call = nil, want a refusal")
	}
	if !strings.Contains(err.Error(), "not defined yet") {
		t.Errorf("error = %q, want it to say the route is not defined", err.Error())
	}
}

func TestCallFollowsARoute(t *testing.T) {
	var path string

	platform := platformFor(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"group":"shop-web"}`))
	})
	platform.Routes = map[string]Route{
		"describe_group": {
			Method: http.MethodGet,
			Path: func(session Session, _ json.RawMessage) (string, error) {
				return "/api/v1/cube/resource-groups/by-uid/" + session.GroupUID, nil
			},
		},
	}

	ctx := WithToken(context.Background(), "session-token")
	result, err := platform.Call(ctx, readySession(), mustTool(t, "describe_group"), nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}

	if path != "/api/v1/cube/resource-groups/by-uid/"+readySession().GroupUID {
		t.Errorf("path = %q, want the route's path", path)
	}
	answer, ok := result.(map[string]interface{})
	if !ok || answer["group"] != "shop-web" {
		t.Fatalf("result = %#v, want the platform's answer", result)
	}
}

func TestCallReportsAPathItCannotBuild(t *testing.T) {
	platform := Platform{BaseURL: "http://platform.invalid"}
	platform.Routes = map[string]Route{
		"describe_group": {
			Method: http.MethodGet,
			Path: func(Session, json.RawMessage) (string, error) {
				return "", errors.New("no group was named")
			},
		},
	}

	ctx := WithToken(context.Background(), "session-token")
	_, err := platform.Call(ctx, readySession(), mustTool(t, "describe_group"), nil)
	if err == nil {
		t.Fatal("Call = nil, want an error")
	}
	if !strings.Contains(err.Error(), "no group was named") {
		t.Errorf("error = %q, want it to carry the reason", err.Error())
	}
}

// A platform 401 is its own type: the transport turns it into HTTP 401, so it
// must not be mistaken for a refusal the model could retry.
func TestDoReportsAnAuthenticationFailure(t *testing.T) {
	platform := platformFor(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":401,"message":"the token was revoked"}`))
	})

	ctx := WithToken(context.Background(), "session-token")
	err := platform.Do(ctx, http.MethodGet, "/anything", nil, nil)

	var auth *PlatformAuthError
	if !errors.As(err, &auth) {
		t.Fatalf("Do = %T, want a PlatformAuthError", err)
	}
	if !strings.Contains(err.Error(), "revoked") {
		t.Errorf("error = %q, want the platform's reason", err.Error())
	}
	var refusal *PlatformRefusal
	var failure *PlatformFailure
	if errors.As(err, &refusal) || errors.As(err, &failure) {
		t.Error("an authentication failure was also reported as a refusal or a failure")
	}
}

// The platform's scope refusals carry a hint, and §4.4 passes it through to the
// caller: a refusal that cannot say what to ask for is a wall rather than an
// answer.
func TestDoCarriesThePlatformsStructuredData(t *testing.T) {
	platform := platformFor(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":403,"message":"the object is outside this session's scope",` +
			`"data":{"hint":{"request_permission":true,"suggested_target":{"namespace":"demo"}}}}`))
	})

	ctx := WithToken(context.Background(), "session-token")
	err := platform.Do(ctx, http.MethodGet, "/anything", nil, nil)

	var refusal *PlatformRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("Do = %T, want a refusal", err)
	}
	if refusal.Status != http.StatusForbidden {
		t.Errorf("status = %d, want 403", refusal.Status)
	}
	hint, ok := refusal.Data["hint"].(map[string]interface{})
	if !ok {
		t.Fatalf("data = %v, want the hint passed through", refusal.Data)
	}
	if hint["request_permission"] != true {
		t.Errorf("hint = %v, want request_permission", hint)
	}
}

// A read carries no body: its identifiers are in the path and its filters in
// the query, and a GET with a body is answered by proxies that never read it.
func TestCallSendsNoBodyOnARead(t *testing.T) {
	var (
		method   string
		body     []byte
		apiVer   string
		rawQuery string
	)
	platform := platformFor(t, func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		rawQuery = r.URL.RawQuery
		apiVer = r.URL.Query().Get("apiVersion")
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{}`))
	})
	platform.Routes = RoutesFor()

	ctx := WithToken(context.Background(), "session-token")
	session := sessionWithTools("get_resource")
	arguments := json.RawMessage(
		`{"namespace":"demo","apiVersion":"apps/v1","kind":"Deployment","name":"web"}`)

	if _, err := platform.Call(ctx, session, mustTool(t, "get_resource"), arguments); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if method != http.MethodGet {
		t.Errorf("method = %q, want GET", method)
	}
	if len(body) != 0 {
		t.Errorf("body = %q, want none on a read", body)
	}
	if apiVer != "apps/v1" {
		t.Errorf("apiVersion = %q, want the caller's version", apiVer)
	}
	if !strings.Contains(rawQuery, "apiVersion=") {
		t.Errorf("query = %q, want the version as a query parameter", rawQuery)
	}
}

// A submission carries its arguments as the body, with the content type the
// platform decodes.
func TestCallSendsABodyOnAPost(t *testing.T) {
	var (
		body        map[string]interface{}
		contentType string
	)
	platform := platformFor(t, func(w http.ResponseWriter, r *http.Request) {
		contentType = r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{}`))
	})
	platform.Routes = RoutesFor()

	ctx := WithToken(context.Background(), "session-token")
	session := sessionWithTools("sandbox_apply")
	arguments := json.RawMessage(`{"manifests":["apiVersion: v1\nkind: ConfigMap\n"]}`)

	if _, err := platform.Call(ctx, session, mustTool(t, "sandbox_apply"), arguments); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if contentType != "application/json" {
		t.Errorf("content type = %q, want application/json", contentType)
	}
	if body["manifests"] == nil {
		t.Errorf("body = %v, want the arguments sent", body)
	}
}

// A bounded wait is the surface's own timeout: a caller may ask for less, and
// may not ask for more than the design allows.
func TestCallClampsTheAwaitTimeout(t *testing.T) {
	tests := []struct {
		name     string
		awake    time.Duration
		argument string
		want     float64
	}{
		{name: "a caller asking for more than the maximum", awake: 30 * time.Second,
			argument: `{"id":"pr-1","timeoutSeconds":60}`, want: 25},
		{name: "a caller asking for less", awake: 25 * time.Second,
			argument: `{"id":"pr-1","timeoutSeconds":5}`, want: 5},
		{name: "a caller naming no timeout", awake: 10 * time.Second,
			argument: `{"id":"pr-1"}`, want: 10},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body map[string]interface{}
			platform := platformFor(t, func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&body)
				_, _ = w.Write([]byte(`{"phase":"Pending"}`))
			})
			platform.Routes = RoutesFor()
			platform.AwaitTimeout = tt.awake

			ctx := WithToken(context.Background(), "session-token")
			session := sessionWithTools("await_request")

			if _, err := platform.Call(ctx, session, mustTool(t, "await_request"), json.RawMessage(tt.argument)); err != nil {
				t.Fatalf("Call: %v", err)
			}
			if got := body["timeoutSeconds"]; got != tt.want {
				t.Errorf("timeoutSeconds = %v, want %v", got, tt.want)
			}
		})
	}
}

// Resource apply and delete share the object path with a read, so they used to
// miss the decision wait that pod exec kept. They now wait like pod exec.
func TestDirectCallsWaitForADecisionLikePodExec(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		direct bool
	}{
		{name: "pod exec", method: http.MethodPost, path: "/api/v1/cube/agent/resources/demo/pods/web/exec?apiVersion=v1", direct: true},
		{name: "resource apply", method: http.MethodPost, path: "/api/v1/cube/agent/resources/demo/deployments/web?apiVersion=apps/v1", direct: true},
		{name: "resource delete", method: http.MethodDelete, path: "/api/v1/cube/agent/resources/demo/deployments/web?apiVersion=apps/v1", direct: true},
		{name: "a read of the same object", method: http.MethodGet, path: "/api/v1/cube/agent/resources/demo/deployments/web?apiVersion=apps/v1"},
		{name: "a role request", method: http.MethodPost, path: "/api/v1/cube/agent/permission-requests"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platform := Platform{BaseURL: "http://platform.invalid", Client: &http.Client{Transport: agentEnvTransport(func(r *http.Request) (*http.Response, error) {
				deadline, ok := r.Context().Deadline()
				if !ok {
					t.Fatal("the call carries no deadline")
				}
				wait := time.Until(deadline)
				if tt.direct && wait < modification.MaxDecisionTimeout {
					t.Errorf("wait = %v, want at least the decision window %v", wait, modification.MaxDecisionTimeout)
				}
				if !tt.direct && wait > time.Minute {
					t.Errorf("wait = %v, want the ordinary call timeout", wait)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			})}}
			ctx := WithToken(context.Background(), "session-token")
			if err := platform.Do(ctx, tt.method, tt.path, nil, nil); err != nil {
				t.Fatalf("Do: %v", err)
			}
		})
	}
}
