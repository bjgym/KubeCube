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

package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	auditdef "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	// maxArgsHashBodyBytes bounds the request body the middleware buffers to
	// restore it for the handler. A larger body is hashed as the handler streams
	// it, so one request cannot make the audit middleware hold an unbounded
	// body in memory.
	maxArgsHashBodyBytes = 1 << 20

	// maxErrorSnippetBytes bounds the slice of a failed response kept to extract
	// its short refusal message. Success responses are never captured: logs,
	// rendered manifests and exec output must not reach the audit record.
	maxErrorSnippetBytes = 1 << 10

	// maxResultMessageBytes bounds the refusal message copied into Result and
	// the request chain.
	maxResultMessageBytes = 512

	// argsHashDomain separates this digest from every other SHA-256 a caller
	// might compare it with.
	argsHashDomain = "kubecube-agent-args-v1"
)

// eventSink records one event. It is a function so a test can observe what the
// middleware would have sent without a running audit service.
type eventSink func(c *gin.Context, event *audit.Event)

// Audit records one event per agent tool call.
//
// The console's audit middleware records what a person did. An agent acts with
// its own credential, so its calls would otherwise be invisible: the record says
// which session acted, which tool it used, whether the decision was to allow or
// refuse, and how long it took. It is attached after AgentAuth, because the
// session is half of what is being recorded.
func Audit(handler *audit.Handler) gin.HandlerFunc {
	return auditWith(func(c *gin.Context, event *audit.Event) {
		handler.SendEvent(c, event, &audit.Options{Translate: false})
	})
}

func auditWith(sink eventSink) gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()

		// Hash the actual request arguments before the handler consumes the
		// body, and restore the body for the handler. A handler that computes
		// its own typed digest overwrites this seed through SetChain; every
		// other call keeps the HTTP argument digest.
		requestHash, finishRequestHash := requestArgsHash(c)
		if auditdef.ChainFrom(c).ArgsHash == "" {
			auditdef.SetChain(c, auditdef.Chain{ArgsHash: requestHash})
		}

		// Wrap the writer so the response is digested while it is produced,
		// without keeping its content. The wrapper embeds gin.ResponseWriter and
		// therefore preserves Flush/Hijack/CloseNotify/Pusher for streamers.
		originalWriter := c.Writer
		w := newAuditResponseWriter(originalWriter)
		c.Writer = w
		defer func() { c.Writer = originalWriter }()
		c.Next()
		c.Writer = originalWriter

		event := buildEvent(c, w, time.Since(started), finishRequestHash())
		if event == nil {
			return
		}
		sink(c, event)
	}
}

// buildEvent turns one finished request into the record of a tool call. It
// answers nil for a path the surface does not serve, so a stray request does
// not become an audit record naming a tool that was never called.
//
// The record carries the session identity, the authorization chain (target,
// matched permission and details), the argument and result digests and the
// short result. Request and response bodies never enter it: a body is
// represented by its digest, and a refusal by its short error message.
func buildEvent(c *gin.Context, w *auditResponseWriter, took time.Duration, requestArgsHash string) *audit.Event {
	tool := ToolOf(c.Request.Method, c.Request.URL.Path)
	if tool == "" {
		return nil
	}

	status := c.Writer.Status()
	decision := decisionOf(status)

	chain := auditdef.ChainFrom(c)
	if chain.ArgsHash == "" {
		chain.ArgsHash = requestArgsHash
	}
	// A handler may pin a domain digest of its own (the modification submission
	// pins the request digest); only when it did not does the computed digest
	// fill the field.
	if chain.ResultDigest == "" {
		chain.ResultDigest = w.resultDigest()
	}
	result := chain.Result
	if result == "" {
		result = resultFor(status, w.snippet.Bytes())
	}
	chain.Result = result
	// The route is the exact tool the surface serves; a stale chain value does
	// not rename it. Decision is the final outcome the HTTP status records, so
	// a later constraint refusal is not reported as the earlier allow.
	chain.Tool = string(tool)
	chain.Decision = decision
	if chain.SessionUID == "" {
		chain.SessionUID = c.GetString(ContextAgentSessionUID)
	}
	if chain.GroupUID == "" {
		chain.GroupUID = c.GetString(ContextAgentGroupUID)
	}
	// Keep the finalized chain on the request too, so anything reading it after
	// the middleware sees the same fields RequestParameters carries.
	auditdef.SetChain(c, chain)

	event := &audit.Event{
		EventName:      auditdef.CallAgentTool.EventName,
		EventType:      constants.EventTypeAgentCall,
		RequestMethod:  c.Request.Method,
		ResponseStatus: status,
		Url:            c.Request.URL.Path,
		Tool:           string(tool),
		Decision:       decision,
		DurationMs:     took.Milliseconds(),
		Result:         result,
		SessionUID:     c.GetString(ContextAgentSessionUID),
		GroupUID:       c.GetString(ContextAgentGroupUID),
		RequestID:      chain.RequestID,
		PermissionUID:  chain.PermissionUID,
		ArgsHash:       chain.ArgsHash,
	}
	if event.SessionUID == "" {
		event.SessionUID = chain.SessionUID
	}
	if event.GroupUID == "" {
		event.GroupUID = chain.GroupUID
	}
	if !chainIsEmpty(chain) {
		event.RequestParameters = chain.ParametersJSON()
	}

	return event
}

// requestArgsHash starts the digest of one call's actual arguments: HTTP
// method, URL path, raw query and request body. When the body fits the buffer
// it returns the finished digest (so the chain can carry it before the handler
// runs); otherwise it returns an empty digest and a function that finishes it
// once the handler has consumed the streamed remainder. Either way the body is
// restored for the handler.
func requestArgsHash(c *gin.Context) (string, func() string) {
	h := sha256.New()
	writeArgsHashPart(h, argsHashDomain)
	writeArgsHashPart(h, c.Request.Method)
	writeArgsHashPart(h, c.Request.URL.Path)
	writeArgsHashPart(h, c.Request.URL.RawQuery)

	if c.Request.Body == nil {
		digest := argsHashOf(h)
		return digest, func() string { return digest }
	}

	body := c.Request.Body
	buffered, _ := io.ReadAll(io.LimitReader(body, maxArgsHashBodyBytes+1))
	_, _ = h.Write(buffered)
	if len(buffered) <= maxArgsHashBodyBytes {
		c.Request.Body = io.NopCloser(bytes.NewReader(buffered))
		digest := argsHashOf(h)
		return digest, func() string { return digest }
	}

	// Larger than the buffer: restore the prefix and hash the remainder as the
	// handler reads it. A handler that refuses before reading the body leaves
	// the digest over the bytes the request presented before refusal.
	rest := io.TeeReader(body, h)
	c.Request.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buffered), rest))
	return "", func() string { return argsHashOf(h) }
}

// writeArgsHashPart writes one length-prefixed part of the argument digest so
// that the method, path and query boundaries are unambiguous.
func writeArgsHashPart(h hash.Hash, value string) {
	_, _ = fmt.Fprintf(h, "%d:%s", len(value), value)
}

func argsHashOf(h hash.Hash) string {
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// auditResponseWriter digests every response byte and keeps at most a short
// prefix of an error response so a refusal reason can be extracted. It embeds
// gin.ResponseWriter, so status, size, flush, hijack, close-notify and push
// keep the underlying writer's behaviour, including for a streaming handler.
type auditResponseWriter struct {
	gin.ResponseWriter
	digest  hash.Hash
	snippet bytes.Buffer
}

func newAuditResponseWriter(w gin.ResponseWriter) *auditResponseWriter {
	return &auditResponseWriter{ResponseWriter: w, digest: sha256.New()}
}

func (w *auditResponseWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.record(b[:n])
	return n, err
}

func (w *auditResponseWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	if n > 0 {
		w.record([]byte(s[:n]))
	}
	return n, err
}

func (w *auditResponseWriter) record(b []byte) {
	if len(b) == 0 {
		return
	}
	_, _ = w.digest.Write(b)
	if w.ResponseWriter.Status() < http.StatusBadRequest {
		return
	}
	if room := maxErrorSnippetBytes - w.snippet.Len(); room > 0 {
		if room > len(b) {
			room = len(b)
		}
		w.snippet.Write(b[:room])
	}
}

func (w *auditResponseWriter) resultDigest() string {
	return "sha256:" + hex.EncodeToString(w.digest.Sum(nil))
}

// resultFor names the outcome in the short form the audit record carries. A
// refusal uses the platform's own error message when the response carries one,
// so the record says why the call was refused rather than only "Forbidden".
func resultFor(status int, body []byte) string {
	if status >= http.StatusBadRequest {
		if message := errorMessageOf(body); message != "" {
			return message
		}
	}
	if text := http.StatusText(status); text != "" {
		return text
	}
	if status >= http.StatusBadRequest {
		return strconv.Itoa(status)
	}
	return "ok"
}

// errorMessageOf reads the short message from the platform's error JSON
// ({"code":403,"message":"..."}, with or without a data object). The captured
// snippet is bounded, so a message longer than the bound may not parse; the
// caller then falls back to the status text.
func errorMessageOf(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var payload struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	message := strings.TrimSpace(payload.Message)
	if message == "" {
		return ""
	}
	return truncateAuditMessage(message, maxResultMessageBytes)
}

func truncateAuditMessage(message string, limit int) string {
	if len(message) <= limit {
		return message
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(message[cut]) {
		cut--
	}
	if cut == 0 {
		return "..."
	}
	return message[:cut] + "..."
}

// chainIsEmpty reports whether the merged chain carries no data at all, in
// which case RequestParameters stays empty as it did before the chain existed.
func chainIsEmpty(chain auditdef.Chain) bool {
	return chain.SessionUID == "" &&
		chain.GroupUID == "" &&
		chain.PermissionUID == "" &&
		chain.RequestID == "" &&
		chain.SessionName == "" &&
		chain.SessionNamespace == "" &&
		chain.GroupName == "" &&
		chain.GroupNamespace == "" &&
		chain.Cluster == "" &&
		chain.Owner == "" &&
		chain.PermissionGrant == "" &&
		chain.Tool == "" &&
		chain.Decision == "" &&
		chain.ArgsHash == "" &&
		chain.Result == "" &&
		chain.ResultDigest == "" &&
		chain.Target == nil &&
		chain.Details == nil
}

// decisionOf names what happened to the call in the vocabulary a person reading
// the audit log expects: a refusal is not an error, and an error is not a
// decision.
func decisionOf(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "allow"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "deny"
	default:
		return "error"
	}
}
