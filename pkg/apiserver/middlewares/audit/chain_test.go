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
	stdjson "encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

func TestApplyAuditChainCopiesFilterableFields(t *testing.T) {
	event := &Event{EventName: "ModificationRequest.Execute", Decision: "approve", Result: "Applied"}
	applyAuditChain(event, auditutils.Chain{
		SessionUID:    "sess-1",
		GroupUID:      "grp-1",
		PermissionUID: "perm-1",
		RequestID:     "mr-1",
		Tool:          "request_scale_workload",
		Decision:      "execute",
		ArgsHash:      "sha256:args",
		Result:        "Applied",
	})
	if event.SessionUID != "sess-1" || event.GroupUID != "grp-1" || event.PermissionUID != "perm-1" ||
		event.RequestID != "mr-1" || event.Tool != "request_scale_workload" || event.Decision != "execute" ||
		event.ArgsHash != "sha256:args" || event.Result != "Applied" {
		t.Fatalf("chain fields = %+v", event)
	}

	// An absent chain leaves fields alone; a later partial chain only fills
	// what it names.
	again := &Event{EventName: "ModificationRequest.Consent", Decision: "approve"}
	applyAuditChain(again, auditutils.Chain{})
	if again.SessionUID != "" || again.RequestID != "" || again.Decision != "approve" {
		t.Fatalf("empty chain changed event: %+v", again)
	}
	applyAuditChain(again, auditutils.Chain{RequestID: "mr-2", Result: "pending"})
	if again.RequestID != "mr-2" || again.Result != "pending" || again.Decision != "approve" {
		t.Fatalf("partial chain = %+v", again)
	}
}

func TestSendDetachedPostsStructuredInternalEvent(t *testing.T) {
	received := make(chan Event, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("detached event method = %s", r.Method)
		}
		var event Event
		if err := stdjson.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Errorf("decoding detached event: %v", err)
		}
		received <- event
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	oldSvc := auditSvc
	auditSvc = env.AuditSvcApi{URL: server.URL, Method: http.MethodPost, Header: "Content-Type=application/json"}
	defer func() { auditSvc = oldSvc }()

	SendDetached(&Event{
		EventName:         auditutils.TimeoutModificationRequest.EventName,
		EventType:         constants.EventTypeInternal,
		RequestMethod:     "INTERNAL",
		ResponseStatus:    http.StatusOK,
		Url:               "/internal/modificationrequests/kubecube-system/mr-1",
		RequestID:         "mr-1",
		Tool:              "request_scale_workload",
		Decision:          "timeout",
		ArgsHash:          "sha256:args",
		Result:            "TimedOut",
		RequestParameters: `{"event":"timeout","requestId":"mr-1"}`,
	})

	select {
	case event := <-received:
		if event.EventName != auditutils.TimeoutModificationRequest.EventName || event.EventType != constants.EventTypeInternal {
			t.Fatalf("event name/type = %q/%q", event.EventName, event.EventType)
		}
		if event.RequestId == "" || event.EventVersion != "V1" || event.EventTime == 0 || event.EventSource == "" {
			t.Fatalf("detached event defaults missing: %+v", event)
		}
		if event.RequestID != "mr-1" || event.Decision != "timeout" || event.Result != "TimedOut" ||
			event.RequestParameters != `{"event":"timeout","requestId":"mr-1"}` {
			t.Fatalf("detached event payload = %+v", event)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SendDetached did not post the event")
	}

	// A nil event and an unconfigured service are no-ops.
	SendDetached(nil)
	oldSvc = auditSvc
	auditSvc.URL = ""
	SendDetached(&Event{EventName: "should-not-send"})
	auditSvc = oldSvc
}
