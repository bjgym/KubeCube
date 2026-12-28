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
// +kubebuilder:validation:Enum=list_group_resources;list_permissions;describe_group;request_permission;get_request;list_requests;await_request;cancel_request;get_resource;list_resources;get_events;get_logs;render_member;validate_change;list_chart_versions;resource_apply;resource_delete;pod_exec;sandbox_apply;sandbox_rollback;run_smoke_test;destroy_sandbox;propose_change;request_scale_workload;request_set_container_image;request_restart_workload;request_delete_workload;request_create_deployment;agent_environment;helm_list_releases;helm_get_release;helm_release_history;helm_release_values;helm_render_release;helm_release_diff;helm_install;helm_upgrade;helm_rollback;helm_uninstall;env_describe;env_endpoints;env_reset;env_delete;env_expose;shell_exec;process_start;process_list;process_stop;service_logs;file_list;file_read;file_write;browser_navigate;browser_click;browser_type;browser_snapshot;browser_screenshot;browser_console;browser_network;browser_eval;browser_targets;browser_switch;browser_downloads;browser_cancel_download;browser_upload;middleware_status;middleware_query;middleware_reset_seed;middleware_mount;verification_start;verification_status;verification_cancel;env_verify_summary;release_list;release_get;release_diff;release_checks;release_timeline;release_evidence_get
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
	// operations. Tenant Deployment submissions always require human review.

	ToolRequestScaleWorkload     ToolName = "request_scale_workload"
	ToolRequestSetContainerImage ToolName = "request_set_container_image"
	ToolRequestRestartWorkload   ToolName = "request_restart_workload"
	ToolRequestDeleteWorkload    ToolName = "request_delete_workload"
	ToolRequestCreateDeployment  ToolName = "request_create_deployment"

	// Agent environment: operates only inside the group's isolated agent
	// runtime. It is a capability of the session, not an authorization over a
	// group member: the environment is never a member, and the call can never
	// write a production workload.

	ToolAgentEnvironment ToolName = "agent_environment"

	// Helm releases: reads are authorized against a release explicitly bound
	// to the group; every write is a submission that creates a change request
	// and never writes a member from the MCP surface.

	ToolHelmListReleases   ToolName = "helm_list_releases"
	ToolHelmGetRelease     ToolName = "helm_get_release"
	ToolHelmReleaseHistory ToolName = "helm_release_history"
	ToolHelmReleaseValues  ToolName = "helm_release_values"
	ToolHelmRenderRelease  ToolName = "helm_render_release"
	ToolHelmReleaseDiff    ToolName = "helm_release_diff"
	ToolHelmInstall        ToolName = "helm_install"
	ToolHelmUpgrade        ToolName = "helm_upgrade"
	ToolHelmRollback       ToolName = "helm_rollback"
	ToolHelmUninstall      ToolName = "helm_uninstall"

	// Agent environment tools: each runs only inside a selected environment
	// whose environment capability allows it. The names are the agentenv
	// endpoints exposed through the resource MCP surface so a session keeps one
	// token and one tools/list.

	ToolEnvDescribe         ToolName = "env_describe"
	ToolEnvEndpoints        ToolName = "env_endpoints"
	ToolEnvReset            ToolName = "env_reset"
	ToolEnvDelete           ToolName = "env_delete"
	ToolEnvExpose           ToolName = "env_expose"
	ToolShellExec           ToolName = "shell_exec"
	ToolProcessStart        ToolName = "process_start"
	ToolProcessList         ToolName = "process_list"
	ToolProcessStop         ToolName = "process_stop"
	ToolServiceLogs         ToolName = "service_logs"
	ToolFileList            ToolName = "file_list"
	ToolFileRead            ToolName = "file_read"
	ToolFileWrite           ToolName = "file_write"
	ToolBrowserNavigate     ToolName = "browser_navigate"
	ToolBrowserClick        ToolName = "browser_click"
	ToolBrowserType         ToolName = "browser_type"
	ToolBrowserSnapshot     ToolName = "browser_snapshot"
	ToolBrowserScreenshot   ToolName = "browser_screenshot"
	ToolBrowserConsole      ToolName = "browser_console"
	ToolBrowserNetwork      ToolName = "browser_network"
	ToolBrowserEval         ToolName = "browser_eval"
	ToolMiddlewareStatus    ToolName = "middleware_status"
	ToolMiddlewareQuery     ToolName = "middleware_query"
	ToolMiddlewareResetSeed ToolName = "middleware_reset_seed"
	ToolMiddlewareMount     ToolName = "middleware_mount"

	ToolBrowserTargets        ToolName = "browser_targets"
	ToolBrowserSwitch         ToolName = "browser_switch"
	ToolBrowserDownloads      ToolName = "browser_downloads"
	ToolBrowserCancelDownload ToolName = "browser_cancel_download"
	ToolBrowserUpload         ToolName = "browser_upload"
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
		ToolRequestScaleWorkload, ToolRequestSetContainerImage, ToolRequestRestartWorkload, ToolRequestDeleteWorkload, ToolRequestCreateDeployment,
		ToolAgentEnvironment,
		ToolHelmListReleases, ToolHelmGetRelease, ToolHelmReleaseHistory, ToolHelmReleaseValues,
		ToolHelmRenderRelease, ToolHelmReleaseDiff, ToolHelmInstall, ToolHelmUpgrade,
		ToolHelmRollback, ToolHelmUninstall,
		ToolEnvDescribe, ToolEnvEndpoints, ToolEnvReset, ToolEnvDelete, ToolEnvExpose,
		ToolShellExec, ToolProcessStart, ToolProcessList, ToolProcessStop, ToolServiceLogs,
		ToolFileList, ToolFileRead, ToolFileWrite, ToolBrowserNavigate, ToolBrowserClick,
		ToolBrowserType, ToolBrowserSnapshot, ToolBrowserScreenshot, ToolBrowserConsole,
		ToolBrowserNetwork, ToolBrowserEval, ToolBrowserTargets, ToolBrowserSwitch,
		ToolBrowserDownloads, ToolBrowserCancelDownload, ToolBrowserUpload,
		ToolMiddlewareStatus, ToolMiddlewareQuery,
		ToolMiddlewareResetSeed, ToolMiddlewareMount,
		ToolVerificationStart, ToolVerificationStatus, ToolVerificationCancel,
		ToolEnvVerifySummary, ToolReleaseList, ToolReleaseGet, ToolReleaseDiff, ToolReleaseChecks, ToolReleaseTimeline, ToolReleaseEvidenceGet,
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
//
// The sandbox is a capability of a ResourceGroup-scoped session, not a synonym
// for permission to write: a session may have a sandbox and still hold no
// direct production grant, and a session with a direct grant may have no
// sandbox. Its TTL is independent of the session's own TTL.
type SandboxSpec struct {
	// Enabled asks for a disposable sandbox. When omitted, a session with
	// mode sandbox keeps its old meaning; a readonly session has no sandbox.
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// TTL is how long the sandbox lives. It is independent of spec.ttl and may
	// be shorter; the session stays usable for reads after its sandbox ends.
	// +optional
	TTL *metav1.Duration `json:"ttl,omitempty"`

	// QuotaCap caps the sandbox on top of the quota its namespace carries.
	// +optional
	QuotaCap corev1.ResourceList `json:"quotaCap,omitempty"`
}

// AgentEnvGateway delegates an explicit subset of AgentEnv operations within
// a tenant or project. It never contains an AgentEnv credential.
type AgentEnvGateway struct {
	// Scope selects owner access, administrative CI access or one owned environment.
	// +kubebuilder:validation:Enum=user;ci;env
	Scope string `json:"scope"`

	// EnvironmentID is required only for the single-environment scope.
	// +optional
	EnvironmentID string `json:"environmentID,omitempty"`

	// Tools lists native gateway names. Empty never means unrestricted.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=52
	Tools []string `json:"tools"`
}

// AgentSessionSpec defines the desired state of AgentSession
type AgentSessionSpec struct {
	Owner SessionOwner `json:"owner"`

	// Scope is the tenant, project or resource group the session is scoped to.
	// A session created before the three-level model carries no scope and uses
	// GroupRef instead; the two must agree when both are present. The scope
	// identity (kind and UID) is immutable for the life of the session.
	// +optional
	Scope *SessionScope `json:"scope,omitempty"`

	// GroupRef is the legacy resource-group reference kept for sessions created
	// before Scope existed. New callers write Scope; old sessions continue to
	// resolve through this field. It must not change while the session lives.
	// +optional
	GroupRef GroupRef `json:"groupRef,omitempty"`

	// Mode is readonly or sandbox. It is kept for legacy sessions; a new
	// session may omit it and let sandbox.enabled and capabilities describe
	// what it may do. A session that can write outside a sandbox must say so
	// with an explicit capability and operation rule, never with mode alone.
	// +optional
	Mode SessionMode `json:"mode,omitempty"`

	// Selection is the session's own resource range. It narrows the resources
	// inside the scope and is applied before any baseline, manual or
	// request-derived grant. A nil selection inherits All for a legacy session.
	// +optional
	Selection *SessionSelection `json:"selection,omitempty"`

	// Capabilities are the tool families this session may use. An empty list
	// on a legacy session keeps its old meaning; a new session names the
	// families it needs.
	// +optional
	Capabilities []SessionCapability `json:"capabilities,omitempty"`

	// EnvironmentCapabilities narrows what this session may do inside the
	// selected agent environments. It is further bounded by the group's
	// environmentPolicy; an omitted list leaves environment use governed by
	// the group policy and the capability set.
	// +optional
	EnvironmentCapabilities []EnvironmentCapability `json:"environmentCapabilities,omitempty"`

	// AgentEnvGateway opts a tenant or project session into the AgentEnv gateway.
	// Resource-group sessions use their selected environment anchors instead.
	// +optional
	AgentEnvGateway *AgentEnvGateway `json:"agentEnvGateway,omitempty"`

	// Tools is the allowlist of MCP tools this session may call. A tool absent
	// from the list is refused before it reaches the platform.
	// +optional
	Tools []ToolName `json:"tools,omitempty"`

	// Approval is the session's approval rules. Resolution is fixed by
	// SessionApproval; an omitted approval defaults to Manual, and an explicit
	// Deny is never lowered by a more specific rule.
	// +optional
	Approval *SessionApproval `json:"approval,omitempty"`

	// +optional
	Sandbox SandboxSpec `json:"sandbox,omitempty"`

	// TTL is the session's own lifetime. It is independent of sandbox.ttl: the
	// session can outlive its sandbox. It is bounded by the group's
	// maxSessionTTL when the session is group-scoped.
	// +optional
	TTL *metav1.Duration `json:"ttl,omitempty"`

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

	// SandboxExpiresAt is when the sandbox stops being usable. It is calculated
	// separately from spec.ttl so a sandbox can end while its session remains
	// usable for reads. Empty means the sandbox is bounded by ExpiresAt.
	// +optional
	SandboxExpiresAt *metav1.Time `json:"sandboxExpiresAt,omitempty"`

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
