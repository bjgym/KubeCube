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
