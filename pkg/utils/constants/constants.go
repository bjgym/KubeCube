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

package constants

const (
	// KubeCube all the begin
	KubeCube = "kubecube"

	// Warden is willing to kubecube
	Warden = "warden"

	// ApiPathRoot the root api route
	ApiPathRoot = "/api/v1/cube"

	ApiK8sProxyPath = "/api/v1/cube/kubernetes"

	// LocalCluster the internal cluster where program stand with
	LocalCluster = "_local_cluster"

	// DefaultPivotCubeClusterIPSvc default pivot cube svc
	DefaultPivotCubeClusterIPSvc = "kubecube:7443"

	DefaultAuditURL = "http://audit:8888/api/v1/cube/audit/cube"
)

// http content
const (
	HttpHeaderContentType        = "Content-type"
	HttpHeaderContentDisposition = "Content-Disposition"
	HttpHeaderContentTypeOctet   = "application/octet-stream"
	HttpHeaderTransferEncoding   = "Transfer-Encoding"
	HttpHeaderChunked            = "chunked"
	HttpHeaderTextHtml           = "text/html"

	ImpersonateUserKey  = "Impersonate-User"
	ImpersonateGroupKey = "Impersonate-Group"
)

// audit and user constant
const (
	EventName          = "event"
	EventTypeUserWrite = "userwrite"

	// EventTypeAgentCall is a tool an agent session called. It is not a person
	// writing, and recording it as one would hide who acted.
	EventTypeAgentCall = "agentcall"

	// EventTypeInternal marks a server- or controller-originated audit record
	// (for example a deadline timeout or an expired execution lease) that has no
	// HTTP caller. It is still a record of a state change, not a user write.
	EventTypeInternal = "internal"
	EventResourceType = "resourceType"
	EventAccountId    = "accountId"
	EventObjectName   = "objectName"
	EventRespBody     = "responseBody"

	AuthorizationHeader        = "Authorization"
	DefaultTokenExpireDuration = 3600 // 1 hour
	UserName                   = "userName"
)

// k8s api resources
const (
	K8sResourceVersion   = "v1"
	K8sResourceNamespace = "namespaces"
	K8sResourcePod       = "pods"

	K8sKindClusterRole    = "ClusterRole"
	K8sKindRole           = "Role"
	K8sKindServiceAccount = "ServiceAccount"

	K8sGroupRBAC = "rbac.authorization.k8s.io"
)

// the agent surface
const (
	// AgentGroupPrefix is the impersonation group an agent request carries in a
	// member cluster. It is a marker rather than a permission: the member's
	// admission webhook reads it, and the RBAC that lets the request through is
	// the owner's own.
	AgentGroupPrefix = "kubecube:agent:"
	// Direct resource writes append this marker and the bound group UID, if any.
	AgentDirectMarker = ":direct:"

	// RequestIDPrefixPermission, RequestIDPrefixChange, RequestIDPrefixSmoke and
	// RequestIDPrefixModification begin the names of the four kinds of request
	// an agent can leave behind. The prefix is part of the name a receipt is
	// addressed by, so a receipt can be checked against the kind it claims to
	// be.
	RequestIDPrefixPermission   = "pr"
	RequestIDPrefixChange       = "cr"
	RequestIDPrefixSmoke        = "st"
	RequestIDPrefixModification = "mr"

	// LabelSessionUID marks the objects that belong to one session. It is how a
	// list of requests is narrowed to the session that made them, without
	// trusting a name a caller supplied.
	LabelSessionUID = "kubecube.io/session-uid"

	// AgentStorageLabel marks a pivot namespace that stores the agent objects of
	// one namespace-grain member's managed namespace. Such a namespace is
	// infrastructure: it is not a space, cannot be adopted into a tenant, and is
	// never inventoried as one.
	AgentStorageLabel = "kubecube.io/agent-storage"

	// AgentClusterAnnotation records the member cluster an agent object or
	// storage namespace belongs to. The human API and UI keep addressing a
	// namespace-grain workspace by cluster and member namespace; this is the
	// durable record of that address on the pivot.
	AgentClusterAnnotation = "kubecube.io/agent-cluster"

	// AgentMemberNamespaceAnnotation records the member namespace an agent
	// object belongs to. The object's metadata.namespace is the pivot storage
	// namespace, which for a namespace-grain member is derived from the cluster
	// identity rather than copied from the member namespace.
	AgentMemberNamespaceAnnotation = "kubecube.io/agent-member-namespace"

	// SandboxLockName is the ConfigMap that serializes the sandbox writes of one
	// session. Creating it is the lock; the API server's uniqueness is what makes
	// the claim atomic across processes.
	SandboxLockName = "kubecube-sandbox-lock"
)

// rbac related constant
const (
	PlatformAdmin = "platform-admin"
	TenantAdmin   = "tenant-admin"
	ProjectAdmin  = "project-admin"
	Reviewer      = "reviewer"

	TenantAdminCluster  = "tenant-admin-cluster"
	ProjectAdminCluster = "project-admin-cluster"
	ReviewerCluster     = "reviewer-cluster"

	AggPlatformAdmin       = "aggregate-to-platform-admin"
	AggReviewer            = "aggregate-to-reviewer"
	AggProjectAdminCluster = "aggregate-to-project-admin-cluster"
	AggTenantAdminCluster  = "aggregate-to-tenant-admin-cluster"
	AggProjectAdmin        = "aggregate-to-project-admin"
	AggTenantAdmin         = "aggregate-to-tenant-admin"

	PlatformAdminAgLabel = "rbac.authorization.k8s.io/aggregate-to-platform-admin"
	TenantAdminAgLabel   = "rbac.authorization.k8s.io/aggregate-to-tenant-admin"
	ProjectAdminAgLabel  = "rbac.authorization.k8s.io/aggregate-to-project-admin"
	ReviewerAgLabel      = "rbac.authorization.k8s.io/aggregate-to-reviewer"
)

const (
	// ClusterLabel indicates the resource which cluster relate with
	ClusterLabel = "kubecube.io/cluster"

	// TenantLabel represent which tenant resource relate with
	TenantLabel = "kubecube.io/tenant"

	// ProjectLabel represent which project resource relate with
	ProjectLabel = "kubecube.io/project"

	// PlatformLabel represent which project resource relate with
	PlatformLabel = "kubecube.io/platform"

	// TenantNsPrefix represent the namespace which relate with tenant
	TenantNsPrefix = "kubecube-tenant-"

	// ProjectNsPrefix represent the namespace which relate with project
	ProjectNsPrefix = "kubecube-project-"

	// The namespace ownership keys. They are namespaced under "namespace-" on
	// purpose: kubecube.io/owner is already the alert configuration's owner
	// identity in this product — the monitoring chart selects AlertmanagerConfigs
	// by it and stamps alert labels with it — so reusing that key for tenancy
	// would give one key two meanings.

	// NamespaceOwnerLabel records the single owner of a namespace, either the
	// tenant or the project it belongs to. It is the authority for namespace
	// ownership; the HNC protocol labels are derived data being retired.
	// Reading and writing it lives in pkg/ownership.
	NamespaceOwnerLabel = "kubecube.io/namespace-owner"

	// NamespaceOwnerTenantLabel records which tenant an owned namespace belongs
	// to. It is derived from NamespaceOwnerLabel and written with it, never read
	// as an authority. It exists because a project namespace's owner names the
	// project, and readers still have to select every namespace under a tenant.
	NamespaceOwnerTenantLabel = "kubecube.io/namespace-tenant"

	// NamespaceOwnerLevelLabel records where an owned namespace sits in the tree:
	// tenant, project or space. It is derived from NamespaceOwnerLabel and
	// written with it. It exists because a reader has to select a project's
	// spaces without matching the project's own namespace, and the name is not a
	// reliable way to tell them apart.
	NamespaceOwnerLevelLabel = "kubecube.io/namespace-level"

	// MaterializedFromLabel marks an object a controller copied out of the
	// namespace named in its value. It is how the copies are found again for
	// update and deletion, without consulting a name convention.
	MaterializedFromLabel = "kubecube.io/materialized-from"

	// EnvironmentLabel records where a place sits — prod, staging or dev — on a
	// cluster, a project namespace or a space namespace. It is a threshold and
	// never a boundary: it can loosen an approval or a quota cap, and it takes
	// no part in deciding what may be written. A place that carries none is
	// treated as production. Reading the chain lives in pkg/resourcegroup.
	EnvironmentLabel = "kubecube.io/environment"

	// CubeQuotaLabel point to CubeResourceQuota
	CubeQuotaLabel = "kubecube.io/quota"

	// RbacLabel indicates the resource of rbac is related with kubecube
	RbacLabel = "kubecube.io/rbac"
	// RoleLabel indicates the role of rbac policy
	RoleLabel = "kubecube.io/role"

	// CrdLabel indicates the crds kubecube need to dispatch
	CrdLabel = "kubecube.io/crds"

	// SyncAnnotation use for sync logic of warden
	SyncAnnotation = "kubecube.io/sync"

	// TenantFinalizer holds a tenant on the pivot until the projects it owns are
	// gone. It is named here, away from the controller that adds it, because the
	// sync manager copies the finalizer to every member with the synced tenant:
	// the pivot's cascade and the member's release have to agree on the string,
	// and a second literal in the member's code is how the two sides drift.
	TenantFinalizer = "tenant.finalizers.kubecube.io"

	// ForceDeleteAnnotation admits a DELETE on a member cluster, and that is all it
	// does. The name promises more than the code delivers: nothing reads it to remove
	// a finalizer or to skip the pivot's cascade, so a tenant or project set to
	// "true" still stays in Terminating until the objects below it are gone. It was
	// read as "force the delete through" by both an operator and, for a while, by
	// this comment.
	ForceDeleteAnnotation = "kubecube.io/force-delete"
)

const (
	// CubeNodeTaint is node taint that managed by KubeCube
	CubeNodeTaint = "node.kubecube.io"

	// CubeCnAnnotation is the annotation of cluster contains cluster cn name
	CubeCnAnnotation = "cluster.kubecube.io/cn-name"

	// CubeOnboardAnnotation records how a cluster came to be one of this
	// platform's: whether the pivot pushed its own resources into the cluster
	// (OnboardByPush, which takes the cluster's administrator kubeconfig) or the
	// cluster's warden registered itself (OnboardByRegister, which takes only a
	// credential that can create a Cluster object).
	//
	// It is an annotation rather than a field on ClusterSpec because it records
	// what already happened, not something anybody chooses afterwards: it is
	// written once, by whichever of the two paths created the object, and it never
	// changes. It is what lets the console say which path a cluster took without
	// inferring it from a credential it must not read, and what lets the API
	// distinguish the two in a list a person is looking at.
	CubeOnboardAnnotation = "cluster.kubecube.io/onboard-mode"
)

const (
	// OnboardByPush is the annotation value for a cluster the pivot installed into.
	OnboardByPush = "push"

	// OnboardByRegister is the annotation value for a cluster whose warden
	// registered it with the pivot.
	OnboardByRegister = "register"
)

// CubeOnboardTokenAnnotation carries the non-secret half of a one-command
// onboarding: the digest of the token, the cluster it may onboard, who asked
// for it, and when it expires and was spent.
//
// It lives on the Cluster object the token is for rather than on a Secret, for
// two reasons. A Secret in the platform's namespace is readable by more
// identities than a token that onboards one cluster should be, and the record
// describes the cluster — an operator reading the cluster list is exactly who
// needs to see that a command was generated and whether it was used.
//
// The value is JSON. It is small and it is read whole; a second annotation per
// field would multiply the writes one command takes.
const CubeOnboardTokenAnnotation = "cluster.kubecube.io/onboard-token"

// hnc related const
const (
	// HncInherited means resource is inherited form upon namespace by hnc
	HncInherited = "hnc.x-k8s.io/inherited-from"

	HncTenantLabel = "kubecube.hnc.x-k8s.io/tenant"

	HncProjectLabel = "kubecube.hnc.x-k8s.io/project"

	HncIncludedNsLabel = "hnc.x-k8s.io/included-namespace"

	/*
		Namespace depth is relative to current namespace depth.
		Example:
		tenant-1
		└── [s] project-1
			   └── [s] ns-1
		ns-1 namespace has three depth label:
		1. ns-1.tree.hnc.x-k8s.io/depth: "0"
		2. project-1.tree.hnc.x-k8s.io/depth: "1"
		3. tenant-1.tree.hnc.x-k8s.io/depth: "2"
	*/
	HncCurrentDepth = "0"
	HncProjectDepth = "1"
	HncTenantDepth  = "2"

	// HncSuffix record depth of namespace in HNC
	HncSuffix = ".tree.hnc.x-k8s.io/depth"

	// HncAnnotation must exist in sub namespace
	HncAnnotation = "hnc.x-k8s.io/subnamespace-of"
)

// rbac role verbs
const (
	// AllVerb all verbs
	AllVerb = "*"
	// CreateVerb create resource
	CreateVerb = "create"
	// GetVerb get resource
	GetVerb = "get"
	// UpdateVerb update resource
	UpdateVerb = "update"
	// DeleteVerb delete resource
	DeleteVerb = "delete"
	// ListVerb list resource
	ListVerb = "list"
	// DeleteCollectionVerb deletecollection resource
	DeleteCollectionVerb = "deletecollection"
	// PatchVerb patch resource
	PatchVerb = "patch"
	// WatchVerb watch resource
	WatchVerb = "watch"
)

// rbac binding subjects
const (
	SubjectUser  = "User"
	SubjectGroup = "Group"
	SubjectSA    = "ServiceAccount"
)

const (
	Writable = "writable"
	Readable = "readable"
)

const (
	FieldManager = "fieldManager"
)

// node labels and values
const (
	LabelNodeTenant = "node.kubecube.io/tenant"
	LabelNodeStatus = "node.kubecube.io/status"
	LabelNodeNs     = "node.kubecube.io/ns"

	ValueNodeShare      = "share"
	ValueNodeAssigned   = "assigned"
	ValueNodeUnassigned = "unassigned"
)

const (
	// AuthMappingCM is the configmap holding the permission catalogue: every
	// grantable item and the levels it may be granted at. There is one of it —
	// the second table, kubecube-auth-platform-mapping, is retired, and an item
	// is visible at a level because its own entry says so.
	AuthMappingCM = "kubecube-auth-mapping"
)

const (
	ClusterRolePlatform = "platform"
	ClusterRoleTenant   = "tenant"
	ClusterRoleProject  = "project"
)

// node gpu keys
const (
	GpuNvidia = "nvidia.com/gpu"
)

const (
	CompletedPodStatus   = "Completed"
	NotReadyPodStatus    = "NotReady"
	UnknownPodStatus     = "Unknown"
	TerminatingPodStatus = "Terminating"
)

const (
	TrueStr  = "true"
	FalseStr = "false"
)

const (
	// LabelRelationship mark a RoleBinding or ClusterRoleBindings belongs
	LabelRelationship = "user.kubecube.io/relationship"
)
