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

package agent

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	auditdef "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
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
		c.Next()

		event := buildEvent(c, time.Since(started))
		if event == nil {
			return
		}
		sink(c, event)
	}
}

// buildEvent turns one finished request into the record of a tool call. It
// answers nil for a path the surface does not serve, so a stray request does not
// become an audit record naming a tool that was never called.
func buildEvent(c *gin.Context, took time.Duration) *audit.Event {
	tool := ToolOf(c.Request.Method, c.Request.URL.Path)
	if tool == "" {
		return nil
	}

	status := c.Writer.Status()
	event := &audit.Event{
		EventName:      auditdef.CallAgentTool.EventName,
		EventType:      constants.EventTypeAgentCall,
		RequestMethod:  c.Request.Method,
		ResponseStatus: status,
		Url:            c.Request.URL.Path,
		Tool:           string(tool),
		Decision:       decisionOf(status),
		DurationMs:     took.Milliseconds(),
		Result:         http.StatusText(status),
	}

	event.SessionUID = c.GetString(ContextAgentSessionUID)
	event.GroupUID = c.GetString(ContextAgentGroupUID)

	return event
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
