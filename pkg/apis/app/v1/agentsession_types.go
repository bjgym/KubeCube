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

package v1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SessionMode is what a session may do. There is no mode that writes to a
// production group: an agent writes only inside its sandbox, and a human lands
// the change.
// +kubebuilder:validation:Enum=readonly;sandbox
type SessionMode string

const (
	SessionModeReadOnly SessionMode = "readonly"
	SessionModeSandbox  SessionMode = "sandbox"
)

// SessionPhase is the observed phase of a session.
// +kubebuilder:validation:Enum=Pending;Ready;Expired;Revoked
type SessionPhase string

const (
	SessionPhasePending SessionPhase = "Pending"
	SessionPhaseReady   SessionPhase = "Ready"
	SessionPhaseExpired SessionPhase = "Expired"
	SessionPhaseRevoked SessionPhase = "Revoked"
)

// ToolName is one MCP tool a session may be granted.
//
// The list is the whole catalogue: a tool a session asks for but this enum does
// not carry would be refused by the API server rather than by the code that
// checks it, which is the failure worth avoiding. The names are grouped the way
// the authorization rules read them — session control, group reads, sandbox
// writes, submission — because a session's allowlist is a subset of this one
// list whatever class each name belongs to.
// +kubebuilder:validation:Enum=list_group_resources;list_permissions;describe_group;request_permission;get_request;list_requests;await_request;cancel_request;get_resource;list_resources;get_events;get_logs;render_member;validate_change;list_chart_versions;resource_apply;resource_delete;pod_exec;sandbox_apply;sandbox_rollback;run_smoke_test;destroy_sandbox;propose_change;request_scale_workload;request_set_container_image;request_restart_workload;request_delete_workload;agent_environment
type ToolName string

const (
	// Session control: these act on the session and its own requests, so they
	// never need an object-level authorization.

	ToolListGroupResources ToolName = "list_group_resources"
	ToolListPermissions    ToolName = "list_permissions"
	ToolDescribeGroup      ToolName = "describe_group"
	ToolRequestPermission  ToolName = "request_permission"
	ToolGetRequest         ToolName = "get_request"
	ToolListRequests       ToolName = "list_requests"
	ToolAwaitRequest       ToolName = "await_request"
	ToolCancelRequest      ToolName = "cancel_request"

	// Group reads: these are authorized against a group member.

	ToolGetResource       ToolName = "get_resource"
	ToolListResources     ToolName = "list_resources"
	ToolGetEvents         ToolName = "get_events"
	ToolGetLogs           ToolName = "get_logs"
	ToolRenderMember      ToolName = "render_member"
	ToolValidateChange    ToolName = "validate_change"
	ToolListChartVersions ToolName = "list_chart_versions"

	// Direct operations: each needs an authorization naming the operation and
	// an explicit direct execution mode. They are offered to sandbox sessions
	// (the sessions that already write) and never to namespace-grain sessions.

	ToolResourceApply  ToolName = "resource_apply"
	ToolResourceDelete ToolName = "resource_delete"
	ToolPodExec        ToolName = "pod_exec"

	// Sandbox writes: a session may call these only in sandbox mode, and they
	// are never the subject of an authorization.

	ToolSandboxApply    ToolName = "sandbox_apply"
	ToolSandboxRollback ToolName = "sandbox_rollback"
	ToolRunSmokeTest    ToolName = "run_smoke_test"
	ToolDestroySandbox  ToolName = "destroy_sandbox"

	// Submission: hands something to a person, and writes nothing itself.

	ToolProposeChange ToolName = "propose_change"

	// Modification requests: each creates one atomic ModificationRequest for a
	// human to approve and execute. They are submission tools, not direct
	// operations: the call writes nothing and grants no permission, and only a
	// sandbox session is offered them.

	ToolRequestScaleWorkload     ToolName = "request_scale_workload"
	ToolRequestSetContainerImage ToolName = "request_set_container_image"
	ToolRequestRestartWorkload   ToolName = "request_restart_workload"
	ToolRequestDeleteWorkload    ToolName = "request_delete_workload"

	// Agent environment: operates only inside the group's isolated agent
	// runtime. It is a capability of the session, not an authorization over a
	// group member: the environment is never a member, and the call can never
	// write a production workload.

	ToolAgentEnvironment ToolName = "agent_environment"
)

// ToolNames is the catalogue in the order the enum lists it. Code that counts
// the tools, or checks that a table covers all of them, reads this rather than
// a slice literal of its own.
func ToolNames() []ToolName {
	return []ToolName{
		ToolListGroupResources, ToolListPermissions, ToolDescribeGroup, ToolRequestPermission,
		ToolGetRequest, ToolListRequests, ToolAwaitRequest, ToolCancelRequest,
		ToolGetResource, ToolListResources, ToolGetEvents, ToolGetLogs, ToolRenderMember,
		ToolValidateChange, ToolListChartVersions,
		ToolResourceApply, ToolResourceDelete, ToolPodExec,
		ToolSandboxApply, ToolSandboxRollback, ToolRunSmokeTest, ToolDestroySandbox,
		ToolProposeChange,
		ToolRequestScaleWorkload, ToolRequestSetContainerImage, ToolRequestRestartWorkload, ToolRequestDeleteWorkload,
		ToolAgentEnvironment,
	}
}

// SessionOwner is who authorized the session and which client holds it. Every
// action a session takes traces back to the user recorded here.
type SessionOwner struct {
	// User is the platform user who authorized the session.
	User string `json:"user"`

	// Client is the MCP client the session was issued to.
	// +optional
	Client string `json:"client,omitempty"`
}

// SandboxSpec is the disposable environment a session writes in.
type SandboxSpec struct {
	// TTL is how long the sandbox lives.
	// +optional
	TTL *metav1.Duration `json:"ttl,omitempty"`

	// QuotaCap caps the sandbox on top of the quota its namespace carries.
	// +optional
	QuotaCap corev1.ResourceList `json:"quotaCap,omitempty"`
}

// AgentSessionSpec defines the desired state of AgentSession
type AgentSessionSpec struct {
	Owner SessionOwner `json:"owner"`

	// GroupRef is the group the session is scoped to.
	GroupRef GroupRef `json:"groupRef"`

	// Mode is readonly or sandbox.
	// +optional
	Mode SessionMode `json:"mode,omitempty"`

	// Tools is the allowlist of MCP tools this session may call. A tool absent
	// from the list is refused before it reaches the platform.
	// +optional
	Tools []ToolName `json:"tools,omitempty"`

	// +optional
	Sandbox SandboxSpec `json:"sandbox,omitempty"`

	// ModificationApproval is the owner's standing modification-approval policy
	// for this session. It is part of the session: creating the session may
	// configure it, cloning or rebuilding a session copies it by default, and
	// deleting the session removes it. Only this policy may list
	// default-approved members; administrator guardrails still take precedence.
	// +optional
	ModificationApproval *SessionModificationApproval `json:"modificationApproval,omitempty"`
}

// SmokeTestRecord is one smoke test a session ran in its sandbox. The name is
// the receipt a caller polls with, so a record and a receipt cannot disagree
// about which run they describe.
type SmokeTestRecord struct {
	// Name is the receipt id, st-<hash>.
	Name string `json:"name"`

	// Image is the image the Job ran.
	// +optional
	Image string `json:"image,omitempty"`

	// CommandDigest is the hash of the command, so a receipt names exactly what
	// was run rather than something that was edited afterwards.
	// +optional
	CommandDigest string `json:"commandDigest,omitempty"`

	// JobName is the Job created in the sandbox.
	// +optional
	JobName string `json:"jobName,omitempty"`

	// Phase is Pending, Succeeded, Failed or Cancelled.
	// +kubebuilder:validation:Enum=Pending;Succeeded;Failed;Cancelled
	// +optional
	Phase string `json:"phase,omitempty"`

	// ExitCode is the Job's exit code once it finished.
	// +optional
	ExitCode *int32 `json:"exitCode,omitempty"`

	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`

	// +optional
	FinishedAt *metav1.Time `json:"finishedAt,omitempty"`
}

// AgentSessionStatus defines the observed state of AgentSession
type AgentSessionStatus struct {
	// +optional
	Phase SessionPhase `json:"phase,omitempty"`

	// ExpiresAt is when the session stops being usable. It is written when the
	// session becomes Ready, because a session that has no expiry is one no
	// token can safely be issued for.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`

	// SandboxNamespace is the namespace the session may write in. It is not a
	// space: it carries kubecube.io/namespace-level: sandbox, so the readers
	// that enumerate a project's spaces never see it.
	// +optional
	SandboxNamespace string `json:"sandboxNamespace,omitempty"`

	// SandboxNamespaceUID binds the session token to one namespace object, so
	// deleting the namespace and recreating the same name invalidates the token
	// rather than handing the session a fresh sandbox.
	// +optional
	SandboxNamespaceUID string `json:"sandboxNamespaceUID,omitempty"`

	// TokenJTI is the id of the token currently issued for this session. A
	// token whose jti is not this value is refused. It is empty until a token
	// is issued, and cleared when the session is revoked or its sandbox is
	// replaced.
	// +optional
	TokenJTI string `json:"tokenJTI,omitempty"`

	// SmokeTests are the recent smoke tests, newest last. The list is bounded
	// so the record cannot grow without limit; a receipt older than the bound
	// is answered as not found rather than kept forever.
	// +optional
	SmokeTests []SmokeTestRecord `json:"smokeTests,omitempty"`

	// +optional
	LastUsedAt *metav1.Time `json:"lastUsedAt,omitempty"`

	// +optional
	Actions int64 `json:"actions,omitempty"`

	// +optional
	UsedQuota corev1.ResourceList `json:"usedQuota,omitempty"`

	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:webhook:path=/validate-app-kubecube-io-v1-agentsession,mutating=false,failurePolicy=fail,groups=app.kubecube.io,resources=agentsessions,verbs=create;update,versions=v1,name=vagentsession.kubecube.io,sideEffects=None,admissionReviewVersions=v1
//+kubebuilder:object:root=true
//+kubebuilder:subresource:status

// AgentSession is the Schema for the agentsessions API
// +kubebuilder:resource:categories="kubecube",scope="Namespaced"
// +kubebuilder:printcolumn:name="Group",type=string,JSONPath=`.spec.groupRef.name`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="ExpiresAt",type="date",JSONPath=`.status.expiresAt`
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
type AgentSession struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AgentSessionSpec   `json:"spec,omitempty"`
	Status AgentSessionStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// AgentSessionList contains a list of AgentSession
type AgentSessionList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AgentSession `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AgentSession{}, &AgentSessionList{})
}
