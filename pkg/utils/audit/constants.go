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
	"encoding/json"
	"github.com/gin-gonic/gin"
	"github.com/kubecube-io/kubecube/pkg/clog"
)

const (
	EventName         = "event"
	EventResourceType = "resourceType"
	EventResourceName = "resourceName"
	EventDescription  = "description"
	EventRequestBody  = "requestBody"
)

type EventInfo struct {
	EventName    string
	Description  string
	ResourceType string
}

func SetAuditInfo(c *gin.Context, eventInfo *EventInfo, resourceName string, RequestBody interface{}) *gin.Context {
	c.Set(EventName, eventInfo.EventName)
	c.Set(EventDescription, eventInfo.Description)
	c.Set(EventResourceType, eventInfo.ResourceType)
	c.Set(EventResourceName, resourceName)

	if RequestBody != nil {
		body, err := json.Marshal(RequestBody)
		if err != nil {
			clog.Warn("json marshal failed for %v: %v", eventInfo.EventName, err)
		} else {
			c.Set(EventRequestBody, string(body))
		}
	}

	return c
}

var (
	CreateUser       = &EventInfo{"createUser", "createUser", "user"}
	UpdateUser       = &EventInfo{"updateUser", "updateUser", "user"}
	DeleteKey        = &EventInfo{"deleteKey", "deleteKey", "key"}
	CreateKey        = &EventInfo{"createKey", "createKey", "key"}
	CreateConfigMap  = &EventInfo{"createConfigMap", "createConfigMap", "configmap"}
	DeleteConfigMap  = &EventInfo{"deleteConfigMap", "deleteConfigMap", "configmap"}
	UpdateConfigMap  = &EventInfo{"updateConfigMap", "updateConfigMap", "configmap"}
	RolloutConfigMap = &EventInfo{"rolloutConfigMap", "rolloutConfigMap", "configmap"}
)

// The agent/MCP events of the agent MCP plan (§4.8). Their EventName is the
// dotted name from the plan's table: it is what the audit query filters on and
// what the console shows, so do not rename one without updating the plan and
// the acceptance script. Agent handlers send the matching Event with
// audit.Handler.SendEvent and fill the SessionUID/GroupUID/PermissionUID/
// RequestID/Tool/Decision/DurationMs/ArgsHash/Result fields of
// pkg/apiserver/middlewares/audit.Event.
var (
	// ResourceGroup events (human API).
	CreateResourceGroup        = &EventInfo{"ResourceGroup.Create", "ResourceGroup.Create", "resourcegroup"}
	UpdateResourceGroup        = &EventInfo{"ResourceGroup.Update", "ResourceGroup.Update", "resourcegroup"}
	DeleteResourceGroup        = &EventInfo{"ResourceGroup.Delete", "ResourceGroup.Delete", "resourcegroup"}
	DeclareResourceGroupMember = &EventInfo{"ResourceGroup.MemberDeclare", "ResourceGroup.MemberDeclare", "resourcegroup"}
	ReleaseResourceGroupMember = &EventInfo{"ResourceGroup.MemberRelease", "ResourceGroup.MemberRelease", "resourcegroup"}

	// AgentSession events (human API and the session controller).
	CreateAgentSession = &EventInfo{"AgentSession.Create", "AgentSession.Create", "agentsession"}
	ReadyAgentSession  = &EventInfo{"AgentSession.Ready", "AgentSession.Ready", "agentsession"}
	RotateAgentSession = &EventInfo{"AgentSession.Rotate", "AgentSession.Rotate", "agentsession"}
	RevokeAgentSession = &EventInfo{"AgentSession.Revoke", "AgentSession.Revoke", "agentsession"}
	// AgentSession modification-approval policy events. A session policy is
	// stored on the AgentSession itself (spec.modificationApproval); these
	// records name the session's namespace, name and UID alongside the spec.
	CreateAgentSessionModificationApproval = &EventInfo{"AgentSession.CreateModificationApproval", "AgentSession.CreateModificationApproval", "agentsession"}
	UpdateAgentSessionModificationApproval = &EventInfo{"AgentSession.UpdateModificationApproval", "AgentSession.UpdateModificationApproval", "agentsession"}
	DeleteAgentSessionModificationApproval = &EventInfo{"AgentSession.DeleteModificationApproval", "AgentSession.DeleteModificationApproval", "agentsession"}
	// RebuildAgentSession records replacing a terminal same-name session with a
	// new session during an explicit rebuild.
	RebuildAgentSession = &EventInfo{"AgentSession.Rebuild", "AgentSession.Rebuild", "agentsession"}

	// AgentPermission events (human API and the permission controller).
	CreateAgentPermission  = &EventInfo{"AgentPermission.Create", "AgentPermission.Create", "agentpermission"}
	RevokeAgentPermission  = &EventInfo{"AgentPermission.Revoke", "AgentPermission.Revoke", "agentpermission"}
	RestoreAgentPermission = &EventInfo{"AgentPermission.Restore", "AgentPermission.Restore", "agentpermission"}
	AbsorbAgentPermission  = &EventInfo{"AgentPermission.Absorb", "AgentPermission.Absorb", "agentpermission"}

	// PermissionRequest events (agent API and human API).
	CreatePermissionRequest  = &EventInfo{"PermissionRequest.Create", "PermissionRequest.Create", "permissionrequest"}
	ApprovePermissionRequest = &EventInfo{"PermissionRequest.Approve", "PermissionRequest.Approve", "permissionrequest"}
	RejectPermissionRequest  = &EventInfo{"PermissionRequest.Reject", "PermissionRequest.Reject", "permissionrequest"}

	// AgentTool.Call is sent by every agent tool handler once the call
	// finishes, either allowed or denied.
	CallAgentTool = &EventInfo{"AgentTool.Call", "AgentTool.Call", "agenttool"}

	// Request events for the agent wait/cancel/completion path.
	AwaitRequest    = &EventInfo{"Request.Awaited", "Request.Awaited", "request"}
	CancelRequest   = &EventInfo{"Request.Cancelled", "Request.Cancelled", "request"}
	CompleteRequest = &EventInfo{"Request.Completed", "Request.Completed", "request"}

	// ChangeRequest events (human API and propose_change).
	ProposeChangeRequest = &EventInfo{"ChangeRequest.Propose", "ChangeRequest.Propose", "changerequest"}
	ApproveChangeRequest = &EventInfo{"ChangeRequest.Approve", "ChangeRequest.Approve", "changerequest"}
	RejectChangeRequest  = &EventInfo{"ChangeRequest.Reject", "ChangeRequest.Reject", "changerequest"}
	LandChangeRequest    = &EventInfo{"ChangeRequest.Land", "ChangeRequest.Land", "changerequest"}
	CancelChangeRequest  = &EventInfo{"ChangeRequest.Cancel", "ChangeRequest.Cancel", "changerequest"}

	// ModificationRequest events (human API and agent submission).
	CreateModificationRequest         = &EventInfo{"ModificationRequest.Create", "ModificationRequest.Create", "modificationrequest"}
	ConsentModificationRequest        = &EventInfo{"ModificationRequest.Consent", "ModificationRequest.Consent", "modificationrequest"}
	DefaultApproveModificationRequest = &EventInfo{"ModificationRequest.DefaultApprove", "ModificationRequest.DefaultApprove", "modificationrequest"}
	ApproveModificationRequest        = &EventInfo{"ModificationRequest.Approve", "ModificationRequest.Approve", "modificationrequest"}
	RejectModificationRequest         = &EventInfo{"ModificationRequest.Reject", "ModificationRequest.Reject", "modificationrequest"}
	ExecuteModificationRequest        = &EventInfo{"ModificationRequest.Execute", "ModificationRequest.Execute", "modificationrequest"}
	CancelModificationRequest         = &EventInfo{"ModificationRequest.Cancel", "ModificationRequest.Cancel", "modificationrequest"}
	// TimeoutModificationRequest is written by the modification controller when
	// the absolute decision deadline passes without the required decisions.
	TimeoutModificationRequest = &EventInfo{"ModificationRequest.Timeout", "ModificationRequest.Timeout", "modificationrequest"}
	// ExpireModificationRequest is written when an Executing claim's lease ends
	// without a recorded result; the request becomes Unknown and is never retried.
	ExpireModificationRequest = &EventInfo{"ModificationRequest.Expire", "ModificationRequest.Expire", "modificationrequest"}
	// DenyModificationRequest records a target/RBAC refusal that never reaches a
	// decision or execution ledger (for example reading technical details).
	DenyModificationRequest = &EventInfo{"ModificationRequest.Deny", "ModificationRequest.Deny", "modificationrequest"}

	// ModificationApprovalPolicy events (human API).
	CreateModificationApprovalPolicy = &EventInfo{"ModificationApprovalPolicy.Create", "ModificationApprovalPolicy.Create", "modificationapprovalpolicy"}
	UpdateModificationApprovalPolicy = &EventInfo{"ModificationApprovalPolicy.Update", "ModificationApprovalPolicy.Update", "modificationapprovalpolicy"}
	DeleteModificationApprovalPolicy = &EventInfo{"ModificationApprovalPolicy.Delete", "ModificationApprovalPolicy.Delete", "modificationapprovalpolicy"}
)
