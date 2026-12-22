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

// Event is the audit event posted to the audit service. The audit service keeps
// its own copy of this struct in kubecube-audit/pkg/backend/v1/event.go; the two
// types must stay identical field by field. Neither type carries json tags, so
// the JSON wire name of every field is its Go field name; adding, renaming or
// retyping a field here without doing the same on the other side silently drops
// the value between cube and Elasticsearch.
//
// The agent/MCP block (SessionUID ... Result) is optional and only set by the
// agent handlers and the agent CRUD/approval handlers on top of the fields the
// generic HTTP audit middleware fills in.
type Event struct {
	EventTime         int64
	EventVersion      string
	EventName         string
	Description       string
	SourceIpAddress   string
	UserAgent         string
	RequestId         string
	RequestMethod     string
	RequestParameters string
	ResponseStatus    int
	ResponseElements  string
	EventType         string
	ResourceReports   []Resource
	ErrorCode         string
	ErrorMessage      string
	Url               string
	UserIdentity      *UserIdentity
	ApiAction         string
	ApiVersion        string
	EventSource       string

	// SessionUID is the UID of the AgentSession the event belongs to.
	SessionUID string
	// GroupUID is the UID of the ResourceGroup the event belongs to.
	GroupUID string
	// PermissionUID is the UID of the AgentPermission the event belongs to.
	PermissionUID string
	// RequestID is the id of the asynchronous receipt (PermissionRequest,
	// ChangeRequest or SmokeTest) the event belongs to. It is not the same
	// thing as RequestId above, which identifies the audit event itself.
	RequestID string
	// Tool is the MCP tool name for an AgentTool.Call event.
	Tool string
	// Decision is the authorization decision of an AgentTool.Call event
	// (allow, deny or error).
	Decision string
	// DurationMs is the wall-clock duration of the audited operation in
	// milliseconds.
	DurationMs int64
	// ArgsHash is a stable hash of the tool arguments. The arguments
	// themselves stay out of the audit log so that secrets do not leak.
	ArgsHash string
	// Result is the short result of the audited operation (for example a
	// receipt kind/phase).
	Result string
}

type UserIdentity struct {
	AccountId string
}

type Resource struct {
	ResourceType string
	ResourceId   string
	ResourceName string
}

type EventList struct {
	Items []Event
}
