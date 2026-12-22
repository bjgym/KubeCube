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

package audit

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// agentEventFields is the optional agent/MCP field block of Event. It is the
// contract with kubecube-audit/pkg/backend/v1/event.go: both sides declare the
// same names and types, neither side has json tags, and the package is posted
// to the audit service as JSON, so the wire name of a field is its Go field
// name. kubecube-audit/pkg/backend/v1/event_test.go asserts the same table from
// the decoding side; changing one side alone must fail one of the two tests.
var agentEventFields = map[string]reflect.Type{
	"SessionUID":    reflect.TypeOf(""),
	"GroupUID":      reflect.TypeOf(""),
	"PermissionUID": reflect.TypeOf(""),
	"RequestID":     reflect.TypeOf(""),
	"Tool":          reflect.TypeOf(""),
	"Decision":      reflect.TypeOf(""),
	"DurationMs":    reflect.TypeOf(int64(0)),
	"ArgsHash":      reflect.TypeOf(""),
	"Result":        reflect.TypeOf(""),
}

// TestEventAgentFieldTypes pins the name and type of every agent/MCP field so a
// retype (for example DurationMs to time.Duration) cannot slip through on the
// cube side without the audit side being changed in the same commit.
func TestEventAgentFieldTypes(t *testing.T) {
	eventType := reflect.TypeOf(Event{})

	for name, want := range agentEventFields {
		field, ok := eventType.FieldByName(name)
		if !ok {
			t.Errorf("Event is missing the agent field %q", name)
			continue
		}
		if field.Type != want {
			t.Errorf("Event.%s has type %v, want %v", name, field.Type, want)
		}
		if tag := field.Tag.Get("json"); tag != "" {
			t.Errorf("Event.%s has json tag %q, want no json tag", name, tag)
		}
	}
}

// TestEventAgentFieldsJSONWireNames marshals an Event the same way sendEvent
// does and asserts that each agent field reaches the audit service under its Go
// field name and keeps its value.
func TestEventAgentFieldsJSONWireNames(t *testing.T) {
	e := &Event{
		SessionUID:    "sess-7f3a",
		GroupUID:      "grp-8f2c",
		PermissionUID: "perm-3d91",
		RequestID:     "req-5e77",
		Tool:          "describe_group",
		Decision:      "allow",
		DurationMs:    42,
		ArgsHash:      "sha256:0a1b2c",
		Result:        "Accepted",
	}

	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	var got map[string]interface{}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal marshalled event: %v", err)
	}

	want := map[string]interface{}{
		"SessionUID":    "sess-7f3a",
		"GroupUID":      "grp-8f2c",
		"PermissionUID": "perm-3d91",
		"RequestID":     "req-5e77",
		"Tool":          "describe_group",
		"Decision":      "allow",
		"DurationMs":    float64(42),
		"ArgsHash":      "sha256:0a1b2c",
		"Result":        "Accepted",
	}

	for name, wantValue := range want {
		gotValue, ok := got[name]
		if !ok {
			t.Errorf("marshalled event has no %q key; wire names must be the Go field names", name)
			continue
		}
		if !reflect.DeepEqual(gotValue, wantValue) {
			t.Errorf("marshalled event[%q] = %v, want %v", name, gotValue, wantValue)
		}
	}
}

// TestSendEventPostsAgentFields is the local stand-in for the §7.12 stub: it
// points the audit service at an httptest server and asserts the JSON cube
// actually posts carries the agent fields. Without this, wiring an agent
// handler to SendEvent could still silently drop SessionUID/Tool/Decision
// until an acceptance run with Elasticsearch.
func TestSendEventPostsAgentFields(t *testing.T) {
	bodyCh := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		bodyCh <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	oldAuditSvc := auditSvc
	auditSvc = env.AuditSvcApi{
		URL:    srv.URL,
		Method: http.MethodPost,
		Header: "Content-Type=application/json",
	}
	defer func() { auditSvc = oldAuditSvc }()

	sendEvent(&Event{
		EventName:      "AgentTool.Call",
		RequestMethod:  http.MethodPost,
		ResponseStatus: http.StatusOK,
		Url:            "/api/v1/cube/agent/tools/describe_group",
		SessionUID:     "sess-7f3a",
		GroupUID:       "grp-8f2c",
		PermissionUID:  "perm-3d91",
		RequestID:      "req-5e77",
		Tool:           "describe_group",
		Decision:       "allow",
		DurationMs:     42,
		ArgsHash:       "sha256:0a1b2c",
		Result:         "Accepted",
	})

	var posted []byte
	select {
	case posted = <-bodyCh:
	default:
		t.Fatal("audit service received no event")
	}

	var got map[string]interface{}
	if err := json.Unmarshal(posted, &got); err != nil {
		t.Fatalf("unmarshal posted event %s: %v", posted, err)
	}

	want := map[string]interface{}{
		"EventName":     "AgentTool.Call",
		"SessionUID":    "sess-7f3a",
		"GroupUID":      "grp-8f2c",
		"PermissionUID": "perm-3d91",
		"RequestID":     "req-5e77",
		"Tool":          "describe_group",
		"Decision":      "allow",
		"DurationMs":    float64(42),
		"ArgsHash":      "sha256:0a1b2c",
		"Result":        "Accepted",
	}
	for name, wantValue := range want {
		gotValue, ok := got[name]
		if !ok {
			t.Errorf("posted event has no %q key: %s", name, posted)
			continue
		}
		if !reflect.DeepEqual(gotValue, wantValue) {
			t.Errorf("posted event[%q] = %v, want %v", name, gotValue, wantValue)
		}
	}
}
