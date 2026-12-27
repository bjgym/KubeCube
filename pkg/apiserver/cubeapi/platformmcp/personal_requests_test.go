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
	"testing"
	"time"
)

func TestPersonalRequestSummariesStayPrivate(t *testing.T) {
	items := []RequestSummary{{Name: "own", Requester: "alice"}, {Name: "private", Requester: "bob"}, {Name: "unknown"}}
	for _, caller := range []string{"", "admin", "alice"} {
		got := ownerRequests(items, caller)
		if caller == "alice" {
			if len(got) != 1 || got[0].Name != "own" {
				t.Fatalf("owner summaries: %+v", got)
			}
		} else if len(got) > 0 {
			t.Fatalf("private requests visible to %q", caller)
		}
	}
}

func TestPlatformRequestQueuesUseTheRightVisibility(t *testing.T) {
	items := []RequestSummary{{Name: "mine", Requester: "alice", Namespace: "scope"}, {Name: "theirs", Requester: "bob", Namespace: "scope"}}
	h, _ := newHandlerFor(time.Now(), allowAuthorization, &fakePivot{permissions: items, modifications: items, changes: items}, nil, nil)
	for _, tc := range []struct {
		name string
		list func(context.Context, *Call) (interface{}, error)
		want int
	}{
		{"permission", h.toolListPermissionRequests, 1},
		{"modification", h.toolListModificationRequests, 1},
		{"change", h.toolListChangeRequests, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := tc.list(context.Background(), &Call{Identity: Identity{User: "alice"}})
			if err != nil {
				t.Fatal(err)
			}
			body := result.(map[string]interface{})
			rows := body["items"].([]RequestSummary)
			if body["total"] != tc.want || len(rows) != tc.want || rows[0].Name != "mine" {
				t.Fatalf("queue: %+v", body)
			}
		})
	}
}
