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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	auditdef "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// Audit records one platform MCP tool call. The console's audit middleware
// records a person's API writes; a platform MCP call may act through a grant
// with no console session at all, so it needs its own record. The record names
// the owner, the mode, the tool, the decision and a digest of the arguments,
// never the arguments themselves.
func Audit(handler *audit.Handler) gin.HandlerFunc {
	if handler == nil {
		return func(c *gin.Context) { c.Next() }
	}
	return auditWith(func(c *gin.Context, event *audit.Event) {
		handler.SendEvent(c, event, &audit.Options{Translate: false})
	})
}

func auditWith(sink func(*gin.Context, *audit.Event)) gin.HandlerFunc {
	return func(c *gin.Context) {
		started := time.Now()
		var body []byte
		if c.Request.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(c.Request.Body, maxMessageBytes+1))
			c.Request.Body = io.NopCloser(bytes.NewReader(body))
		}
		argsHash := digestOf(body)
		toolName := toolNameFromBody(body)

		c.Next()

		chain := auditdef.ChainFrom(c)
		if chain.ArgsHash == "" {
			chain.ArgsHash = argsHash
		}
		if chain.Tool == "" {
			chain.Tool = toolName
		}
		if chain.Tool == "" {
			return
		}
		status := c.Writer.Status()
		if chain.Decision == "" {
			chain.Decision = decisionOfStatus(status)
		}
		if chain.Result == "" {
			chain.Result = resultOfStatus(status)
		}
		auditdef.SetChain(c, chain)

		event := &audit.Event{
			EventName:         EventNameToolCall,
			EventType:         EventTypeToolCall,
			RequestMethod:     c.Request.Method,
			ResponseStatus:    status,
			Url:               c.Request.URL.Path,
			Tool:              chain.Tool,
			Decision:          chain.Decision,
			DurationMs:        time.Since(started).Milliseconds(),
			Result:            chain.Result,
			ArgsHash:          chain.ArgsHash,
			RequestParameters: chain.ParametersJSON(),
			UserIdentity:      &audit.UserIdentity{AccountId: c.GetString(constants.UserName)},
		}
		sink(c, event)
	}
}

func digestOf(body []byte) string {
	sum := sha256.Sum256(append([]byte("kubecube-platform-mcp-args-v1\n"), body...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func toolNameFromBody(body []byte) string {
	var request struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return ""
	}
	if request.Method != "tools/call" {
		return ""
	}
	return request.Params.Name
}

func decisionOfStatus(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "allow"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "deny"
	default:
		return "error"
	}
}

func resultOfStatus(status int) string {
	if text := http.StatusText(status); text != "" {
		return text
	}
	return "ok"
}
