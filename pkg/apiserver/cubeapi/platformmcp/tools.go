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
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type rbacTarget struct {
	cluster     string
	group       string
	version     string
	resource    string
	subresource string
}

var (
	clustersAccess             = rbacTarget{group: "cluster.kubecube.io", version: "v1", resource: "clusters"}
	tenantsAccess              = rbacTarget{group: "tenant.kubecube.io", version: "v1", resource: "tenants"}
	projectsAccess             = rbacTarget{group: "tenant.kubecube.io", version: "v1", resource: "projects"}
	usersAccess                = rbacTarget{group: "user.kubecube.io", version: "v1", resource: "users"}
	namespacesAccess           = rbacTarget{group: "", version: "v1", resource: "namespaces"}
	resourceGroupsAccess       = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "resourcegroups"}
	agentSessionsAccess        = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "agentsessions"}
	permissionRequestsAccess   = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "permissionrequests"}
	modificationRequestsAccess = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "modificationrequests"}
	changeRequestsAccess       = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "changerequests"}
	agentPermissionsAccess     = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "agentpermissions"}
	resourceGroupMembersAccess = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "resourcegroups", subresource: "members"}
	permissionRequestStatus    = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "permissionrequests", subresource: "status"}
	changeRequestStatus        = rbacTarget{group: "app.kubecube.io", version: "v1", resource: "changerequests", subresource: "status"}
	resourceQuotasAccess       = rbacTarget{group: "", version: "v1", resource: "resourcequotas"}
	cubeResourceQuotasAccess   = rbacTarget{group: "quota.kubecube.io", version: "v1", resource: "cuberesourcequotas"}
)

func defaultTools(h *Handler) []Tool {
	return []Tool{
		{
			Name:        "whoami",
			Title:       "当前平台身份",
			Description: "Return the platform user, authentication mode, external grant and page context of this call. It never returns a credential.",
			InputSchema: objectSchema(nil),
			ReadOnly:    true,
			Handler:     h.toolWhoami,
		},
		{
			Name:        "list_clusters",
			Title:       "查询集群",
			Description: "List clusters visible to the current platform user. Requires live RBAC list permission on clusters.",
			InputSchema: objectSchema(nil),
			ReadOnly:    true,
			Handler:     h.toolListClusters,
			Navigation:  navClusters,
		},
		{
			Name:        "get_cluster",
			Title:       "查看集群",
			Description: "Read one cluster by name. Requires live RBAC get permission on the cluster.",
			InputSchema: objectSchema(map[string]interface{}{
				"name": stringProp("Cluster name."),
			}, "name"),
			ReadOnly:   true,
			Handler:    h.toolGetCluster,
			Navigation: navCluster,
		},
		{
			Name:        "list_tenants",
			Title:       "查询租户",
			Description: "List tenants visible to the current platform user. Requires live RBAC list permission on tenants.",
			InputSchema: objectSchema(nil),
			ReadOnly:    true,
			Handler:     h.toolListTenants,
			Navigation:  navTenants,
		},
		{
			Name:        "list_projects",
			Title:       "查询项目",
			Description: "List projects, optionally narrowed to one tenant. Requires live RBAC list permission on projects.",
			InputSchema: objectSchema(map[string]interface{}{
				"tenant": stringProp("Optional tenant name."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListProjects,
			Navigation: navProjects,
		},
		{
			Name:        "list_namespaces",
			Title:       "查询命名空间",
			Description: "List namespaces in one cluster (defaults to the platform's local cluster). Requires live RBAC list permission on namespaces in that cluster.",
			InputSchema: objectSchema(map[string]interface{}{
				"cluster": stringProp("Optional cluster name; defaults to the platform's local cluster."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListNamespaces,
			Navigation: navNamespaces,
		},
		{
			Name:        "list_resource_groups",
			Title:       "查询资源组",
			Description: "List resource groups, optionally narrowed to one cluster. Requires live RBAC list permission on resourcegroups.",
			InputSchema: objectSchema(map[string]interface{}{
				"cluster": stringProp("Optional cluster name."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListResourceGroups,
			Navigation: navResourceGroups,
		},
		{
			Name:        "get_resource_group",
			Title:       "查看资源组",
			Description: "Read one resource group. Requires live RBAC get permission on resourcegroups in its namespace.",
			InputSchema: objectSchema(map[string]interface{}{
				"namespace": stringProp("Namespace of the resource group."),
				"name":      stringProp("Resource group name."),
			}, "namespace", "name"),
			ReadOnly:   true,
			Handler:    h.toolGetResourceGroup,
			Navigation: navResourceGroup,
		},
		{
			Name:        "list_agent_sessions",
			Title:       "查询资源会话",
			Description: "List resource MCP sessions. This is a platform read of session records; it never grants the caller a resource session and never returns a token. Requires live RBAC list permission on agentsessions.",
			InputSchema: objectSchema(map[string]interface{}{
				"namespace": stringProp("Optional namespace."),
				"group":     stringProp("Optional resource group name."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListAgentSessions,
			Navigation: navAgentSessions,
		},
		{
			Name:        "get_agent_session",
			Title:       "查看资源会话",
			Description: "Read one resource MCP session record. It never returns the session token. Requires live RBAC get permission on agentsessions.",
			InputSchema: objectSchema(map[string]interface{}{
				"namespace": stringProp("Namespace of the session."),
				"name":      stringProp("Session name."),
			}, "namespace", "name"),
			ReadOnly:   true,
			Handler:    h.toolGetAgentSession,
			Navigation: navAgentSession,
		},
		{
			Name:        "list_permission_requests",
			Title:       "查询权限申请",
			Description: "List permission requests, optionally filtered by phase. Requires live RBAC list permission on permissionrequests.",
			InputSchema: objectSchema(map[string]interface{}{
				"phase": stringProp("Optional request phase."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListPermissionRequests,
			Navigation: navPermissionRequests,
		},
		{
			Name:        "list_modification_requests",
			Title:       "查询修改申请",
			Description: "List modification requests, optionally filtered by phase. Requires live RBAC list permission on modificationrequests.",
			InputSchema: objectSchema(map[string]interface{}{
				"phase": stringProp("Optional request phase."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListModificationRequests,
			Navigation: navModificationRequests,
		},
		{
			Name:        "list_change_requests",
			Title:       "查询变更申请",
			Description: "List change requests, optionally filtered by phase. Requires live RBAC list permission on changerequests.",
			InputSchema: objectSchema(map[string]interface{}{
				"phase": stringProp("Optional request phase."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListChangeRequests,
			Navigation: navChangeRequests,
		},
		{
			Name:        "list_users",
			Title:       "查询用户",
			Description: "List platform users. Requires live RBAC list permission on users.",
			InputSchema: objectSchema(nil),
			ReadOnly:    true,
			Handler:     h.toolListUsers,
			Navigation:  navUsers,
		},
		{
			Name:        "list_platform_capabilities",
			Title:       "查询平台能力",
			Description: "List the platform tools this credential may be offered. It reports the credential's allowlist and the assistant-only boundary; each call still performs its own live RBAC check.",
			InputSchema: objectSchema(nil),
			ReadOnly:    true,
			Handler:     h.toolListCapabilities,
		},
		{
			Name:        "list_agent_permissions",
			Title:       "查询授权",
			Description: "List agent authorizations (AgentPermission), optionally filtered by namespace, group or effect. Requires live RBAC list permission on agentpermissions. A platform-wide list never exposes a namespace-grain storage namespace.",
			InputSchema: objectSchema(map[string]interface{}{
				"namespace": stringProp("Optional namespace."),
				"group":     stringProp("Optional resource group name."),
				"effect":    stringProp("Optional effect: Allow or Deny."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListAgentPermissions,
			Navigation: navAgentPermissions,
		},
		{
			Name:        "get_agent_permission",
			Title:       "查看授权",
			Description: "Read one agent authorization. Requires live RBAC get permission on agentpermissions in its namespace.",
			InputSchema: objectSchema(map[string]interface{}{
				"namespace": stringProp("Namespace of the authorization."),
				"name":      stringProp("Authorization name."),
			}, "namespace", "name"),
			ReadOnly:   true,
			Handler:    h.toolGetAgentPermission,
			Navigation: navAgentPermission,
		},
		{
			Name:        "list_audit_records",
			Title:       "查询审计记录",
			Description: "Search audit records as the current platform administrator. The audit service enforces its own platform-admin boundary. No audit credential is returned, and an external client receives the records without navigation metadata.",
			InputSchema: objectSchema(map[string]interface{}{
				"userName":       stringProp("Optional user name."),
				"eventName":      stringProp("Optional audit event name."),
				"tool":           stringProp("Optional MCP tool name."),
				"sessionUID":     stringProp("Optional agent session UID."),
				"groupUID":       stringProp("Optional resource group UID."),
				"requestID":      stringProp("Optional request id."),
				"responseStatus": integerProp("Optional HTTP response status."),
				"startTime":      integerProp("Optional start time in epoch milliseconds."),
				"endTime":        integerProp("Optional end time in epoch milliseconds."),
				"page":           integerProp("Optional one-based page."),
				"size":           integerProp("Optional page size."),
				"sortBy":         stringProp("Optional sort field."),
				"sortAsc":        booleanProp("Optional sort direction."),
			}),
			ReadOnly:   true,
			Handler:    h.toolListAuditRecords,
			Navigation: navAudit,
		},
		{
			Name:        "prefill_console_form",
			Title:       "预填控制台表单",
			Description: "Prepare a console form deep link with prefill. It never submits or mutates anything; the human completes the existing RBAC-protected form. Assistant calls receive navigation, external calls receive the structured confirmation only.",
			InputSchema: objectSchema(map[string]interface{}{
				"path":    stringProp("Internal console path beginning with /control/, /platform/ or /settings/."),
				"label":   stringProp("Optional destination label."),
				"prefill": objectProp("Optional form prefill values."),
			}, "path"),
			ReadOnly:   true,
			Handler:    h.toolPrefillConsoleForm,
			Navigation: navConfirmation,
		},
		{
			Name:        "prepare_resource_group",
			Title:       "准备资源组操作",
			Description: "Prepare a resource group create/update form deep link. It validates RBAC and returns a human confirmation object; it never creates or updates the group. The human submits the existing console form.",
			InputSchema: objectSchema(map[string]interface{}{
				"action":      stringProp("create or update."),
				"cluster":     stringProp("Cluster the group belongs to."),
				"namespace":   stringProp("Namespace of the group."),
				"name":        stringProp("Group name; required for update."),
				"displayName": stringProp("Optional display name."),
				"description": stringProp("Optional description."),
			}, "action", "namespace"),
			ReadOnly:   true,
			Handler:    h.toolPrepareResourceGroup,
			Navigation: navConfirmation,
		},
		{
			Name:        "prepare_resource_group_member",
			Title:       "准备资源组成员操作",
			Description: "Prepare a declare/release member form deep link. It validates resourcegroups/members RBAC and returns a human confirmation object; it never labels or unlabels an object.",
			InputSchema: objectSchema(map[string]interface{}{
				"action":     stringProp("declare or release."),
				"cluster":    stringProp("Cluster the group belongs to."),
				"namespace":  stringProp("Namespace of the group."),
				"group":      stringProp("Resource group name."),
				"apiVersion": stringProp("Member apiVersion."),
				"kind":       stringProp("Member kind."),
				"name":       stringProp("Member name."),
			}, "action", "namespace", "group"),
			ReadOnly:   true,
			Handler:    h.toolPrepareResourceGroupMember,
			Navigation: navConfirmation,
		},
		{
			Name:        "prepare_agent_session",
			Title:       "准备资源会话操作",
			Description: "Prepare a create/revoke session form deep link. It validates agentsessions RBAC and returns a human confirmation object; it never creates, revokes or issues a session token.",
			InputSchema: objectSchema(map[string]interface{}{
				"action":    stringProp("create or revoke."),
				"cluster":   stringProp("Cluster of the resource group."),
				"namespace": stringProp("Namespace of the resource group."),
				"group":     stringProp("Resource group name."),
				"session":   stringProp("Optional session name."),
				"mode":      stringProp("Optional session mode."),
				"tools":     stringArrayProp("Optional requested tools."),
				"ttl":       stringProp("Optional lifetime, for example 2h."),
			}, "action", "namespace", "group"),
			ReadOnly:   true,
			Handler:    h.toolPrepareAgentSession,
			Navigation: navConfirmation,
		},
		{
			Name:        "prepare_permission_decision",
			Title:       "准备权限审批操作",
			Description: "Open the approval page for one permission, change or modification request. It validates RBAC but records no decision; a human must approve or reject. The result never pre-selects approve.",
			InputSchema: objectSchema(map[string]interface{}{
				"kind":      stringProp("permission, change or modification."),
				"namespace": stringProp("Namespace of the request."),
				"name":      stringProp("Request name."),
			}, "kind", "namespace", "name"),
			ReadOnly:   true,
			Handler:    h.toolPreparePermissionDecision,
			Navigation: navConfirmation,
		},
		{
			Name:        "prepare_platform_user",
			Title:       "准备平台用户操作",
			Description: "Prepare a platform user or member management form deep link. It validates users update RBAC and returns a human confirmation object; it never changes a user, binding or password.",
			InputSchema: objectSchema(map[string]interface{}{
				"username": stringProp("Optional user name to select."),
				"area":     stringProp("user or member."),
			}),
			ReadOnly:   true,
			Handler:    h.toolPreparePlatformUser,
			Navigation: navConfirmation,
		},
		{
			Name:        "prepare_platform_quota",
			Title:       "准备配额操作",
			Description: "Prepare a tenant/project/namespace quota form deep link. It validates the matching quota RBAC and returns a human confirmation object; it never changes a quota.",
			InputSchema: objectSchema(map[string]interface{}{
				"scope":     stringProp("tenant, project or namespace."),
				"cluster":   stringProp("Cluster for a namespace quota."),
				"namespace": stringProp("Namespace for a namespace quota."),
				"tenant":    stringProp("Tenant for a tenant quota."),
				"project":   stringProp("Project for a project quota."),
			}, "scope"),
			ReadOnly:   true,
			Handler:    h.toolPreparePlatformQuota,
			Navigation: navConfirmation,
		},
		{
			Name:        "prepare_platform_config",
			Title:       "准备平台配置操作",
			Description: "Prepare a platform configuration form deep link. It validates platform configuration RBAC and returns a human confirmation object; it never changes a role, feature or platform setting.",
			InputSchema: objectSchema(map[string]interface{}{
				"area":    stringProp("role, bootstrap, tenant, project, user, member, quota, nsquota or audit."),
				"prefill": objectProp("Optional form prefill values."),
			}, "area"),
			ReadOnly:   true,
			Handler:    h.toolPreparePlatformConfig,
			Navigation: navConfirmation,
		},
		{
			Name:        "navigate",
			Title:       "打开控制台页面",
			Description: "Ask the console assistant to open an internal console page. External clients are refused. The backend also attaches navigation automatically to tools that resolve a page, so this tool is only needed for an explicit page request.",
			InputSchema: objectSchema(map[string]interface{}{
				"path":      stringProp("Internal console path beginning with /control/, /platform/ or /settings/."),
				"label":     stringProp("Optional destination label."),
				"kind":      stringProp("Optional object kind for the destination."),
				"namespace": stringProp("Optional object namespace."),
				"name":      stringProp("Optional object name."),
				"cluster":   stringProp("Optional cluster name."),
				"prefill":   objectProp("Optional form prefill values."),
			}, "path"),
			ReadOnly:      true,
			AssistantOnly: true,
			Handler:       h.toolNavigate,
			Navigation:    navFromArguments,
		},
	}
}

func (h *Handler) authorize(ctx context.Context, identity Identity, target rbacTarget, verb, namespace, name string) error {
	if h.Authorize == nil {
		return &Refusal{Status: http.StatusForbidden, Message: "platform RBAC is not configured, so nothing may be authorized"}
	}
	cluster := target.cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	attrs := &authorizer.AttributesRecord{
		User:            &user.DefaultInfo{Name: identity.User},
		Verb:            verb,
		Namespace:       namespace,
		APIGroup:        target.group,
		APIVersion:      target.version,
		Resource:        target.resource,
		Subresource:     target.subresource,
		Name:            name,
		ResourceRequest: true,
	}
	if err := h.Authorize(ctx, cluster, identity.User, attrs); err != nil {
		return &Refusal{
			Status:  http.StatusForbidden,
			Message: "forbidden: " + err.Error(),
			Data: map[string]interface{}{
				"user":      identity.User,
				"verb":      verb,
				"resource":  target.resource,
				"namespace": namespace,
				"name":      name,
			},
		}
	}
	return nil
}

func (h *Handler) toolWhoami(_ context.Context, call *Call) (interface{}, error) {
	return map[string]interface{}{
		"user":      call.Identity.User,
		"mode":      call.Identity.Mode,
		"grantID":   call.Identity.GrantID,
		"client":    call.Identity.GrantClient,
		"tools":     call.Identity.Tools,
		"page":      call.Identity.Page,
		"assistant": call.Identity.Assistant(),
	}, nil
}

func (h *Handler) toolListClusters(ctx context.Context, call *Call) (interface{}, error) {
	if err := h.authorize(ctx, call.Identity, clustersAccess, "list", "", ""); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListClusters(ctx)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolGetCluster(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Name string `json:"name"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.Name) == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "name is required"}
	}
	if err := h.authorize(ctx, call.Identity, clustersAccess, "get", "", args.Name); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	cluster, err := h.Pivot.GetCluster(ctx, args.Name)
	if err != nil {
		return nil, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
	}
	return cluster, nil
}

func (h *Handler) toolListTenants(ctx context.Context, call *Call) (interface{}, error) {
	if err := h.authorize(ctx, call.Identity, tenantsAccess, "list", "", ""); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListTenants(ctx)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolListProjects(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Tenant string `json:"tenant"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if err := h.authorize(ctx, call.Identity, projectsAccess, "list", "", ""); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListProjects(ctx, strings.TrimSpace(args.Tenant))
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolListNamespaces(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Cluster string `json:"cluster"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	target := namespacesAccess
	target.cluster = strings.TrimSpace(args.Cluster)
	if err := h.authorize(ctx, call.Identity, target, "list", "", ""); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListNamespaces(ctx, strings.TrimSpace(args.Cluster))
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolListResourceGroups(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Cluster string `json:"cluster"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	cluster := strings.TrimSpace(args.Cluster)
	if cluster != "" {
		if _, grain := h.grainManaged(cluster); grain {
			if err := h.requireGrainUser(call.Identity, cluster); err != nil {
				return nil, err
			}
			gp, ok := h.asGrainPivot()
			if !ok {
				return nil, &Refusal{Status: http.StatusInternalServerError, Message: "the platform data source cannot address a namespace-grain workspace"}
			}
			items, err := gp.ListResourceGroupsIn(ctx, cluster)
			if err != nil {
				return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
			}
			return map[string]interface{}{"items": items, "total": len(items)}, nil
		}
	}
	items, err := h.Pivot.ListResourceGroups(ctx, cluster)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	// A grain object is addressed only through its cluster. The base list may
	// still return one from a fake or an older data source; never expose it on
	// the platform-wide path.
	items = nonGrainResourceGroups(items)
	clusterErr := h.authorize(ctx, call.Identity, resourceGroupsAccess, "list", "", "")
	if clusterErr == nil {
		return map[string]interface{}{"items": items, "total": len(items)}, nil
	}
	// A tenant or project administrator holds resourcegroups through a
	// namespaced RoleBinding, so a cluster-scope list is refused for them. In
	// that case answer only the groups in namespaces where the same live RBAC
	// allows a list; if no namespace allows it, the original refusal stands.
	filtered := make([]ResourceGroupSummary, 0, len(items))
	for _, item := range items {
		if err := h.authorize(ctx, call.Identity, resourceGroupsAccess, "list", item.Namespace, ""); err == nil {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil, clusterErr
	}
	return map[string]interface{}{"items": filtered, "total": len(filtered)}, nil
}

func nonGrainResourceGroups(items []ResourceGroupSummary) []ResourceGroupSummary {
	out := make([]ResourceGroupSummary, 0, len(items))
	for _, item := range items {
		if !item.Grain {
			out = append(out, item)
		}
	}
	return out
}

func (h *Handler) toolGetResourceGroup(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Cluster   string `json:"cluster"`
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	namespace, name, cluster := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Name), strings.TrimSpace(args.Cluster)
	if namespace == "" || name == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "namespace and name are required"}
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	if cluster != "" {
		if _, grain := h.grainManaged(cluster); grain {
			if err := h.requireGrainUser(call.Identity, cluster); err != nil {
				return nil, err
			}
			gp, ok := h.asGrainPivot()
			if !ok {
				return nil, &Refusal{Status: http.StatusInternalServerError, Message: "the platform data source cannot address a namespace-grain workspace"}
			}
			group, err := gp.GetResourceGroupIn(ctx, cluster, namespace, name)
			if err != nil {
				return nil, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
			}
			return group, nil
		}
	}
	group, err := h.Pivot.GetResourceGroup(ctx, namespace, name)
	if err != nil {
		return nil, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
	}
	if group.Grain {
		return nil, &Refusal{Status: http.StatusForbidden, Message: "a namespace-grain resource group must be addressed through its cluster"}
	}
	if cluster != "" && group.Cluster != "" && group.Cluster != cluster {
		return nil, &Refusal{Status: http.StatusNotFound, Message: "the resource group does not belong to the named cluster"}
	}
	target := resourceGroupsAccess
	target.cluster = group.Cluster
	if err := h.authorize(ctx, call.Identity, target, "get", namespace, name); err != nil {
		return nil, err
	}
	return group, nil
}

func (h *Handler) toolListAgentSessions(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Cluster   string `json:"cluster"`
		Namespace string `json:"namespace"`
		Group     string `json:"group"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	namespace, group, cluster := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Group), strings.TrimSpace(args.Cluster)
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	if cluster != "" {
		if _, grain := h.grainManaged(cluster); grain {
			if err := h.requireGrainUser(call.Identity, cluster); err != nil {
				return nil, err
			}
			gp, ok := h.asGrainPivot()
			if !ok {
				return nil, &Refusal{Status: http.StatusInternalServerError, Message: "the platform data source cannot address a namespace-grain workspace"}
			}
			items, err := gp.ListAgentSessionsIn(ctx, cluster, namespace, group)
			if err != nil {
				return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
			}
			return map[string]interface{}{"items": items, "total": len(items)}, nil
		}
	}
	if namespace != "" {
		target := agentSessionsAccess
		target.cluster = cluster
		if err := h.authorize(ctx, call.Identity, target, "list", namespace, ""); err != nil {
			return nil, err
		}
		items, err := h.Pivot.ListAgentSessions(ctx, namespace, group)
		if err != nil {
			return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
		}
		items = filterSessions(items, cluster)
		return map[string]interface{}{"items": items, "total": len(items)}, nil
	}
	items, err := h.Pivot.ListAgentSessions(ctx, "", group)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	items = filterSessions(items, cluster)
	clusterErr := h.authorize(ctx, call.Identity, agentSessionsAccess, "list", "", "")
	if clusterErr == nil {
		return map[string]interface{}{"items": items, "total": len(items)}, nil
	}
	filtered := make([]AgentSessionSummary, 0, len(items))
	for _, item := range items {
		if err := h.authorize(ctx, call.Identity, agentSessionsAccess, "list", item.Namespace, ""); err == nil {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil, clusterErr
	}
	return map[string]interface{}{"items": filtered, "total": len(filtered)}, nil
}

func filterSessions(items []AgentSessionSummary, cluster string) []AgentSessionSummary {
	out := make([]AgentSessionSummary, 0, len(items))
	for _, item := range items {
		if item.Grain {
			continue
		}
		if cluster != "" && item.Cluster != "" && item.Cluster != cluster {
			continue
		}
		out = append(out, item)
	}
	return out
}

func (h *Handler) toolGetAgentSession(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Cluster   string `json:"cluster"`
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	namespace, name, cluster := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Name), strings.TrimSpace(args.Cluster)
	if namespace == "" || name == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "namespace and name are required"}
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	if cluster != "" {
		if _, grain := h.grainManaged(cluster); grain {
			if err := h.requireGrainUser(call.Identity, cluster); err != nil {
				return nil, err
			}
			gp, ok := h.asGrainPivot()
			if !ok {
				return nil, &Refusal{Status: http.StatusInternalServerError, Message: "the platform data source cannot address a namespace-grain workspace"}
			}
			session, err := gp.GetAgentSessionIn(ctx, cluster, namespace, name)
			if err != nil {
				return nil, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
			}
			return session, nil
		}
	}
	session, err := h.Pivot.GetAgentSession(ctx, namespace, name)
	if err != nil {
		return nil, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
	}
	if session.Grain {
		return nil, &Refusal{Status: http.StatusForbidden, Message: "a namespace-grain session must be addressed through its cluster"}
	}
	if cluster != "" && session.Cluster != "" && session.Cluster != cluster {
		return nil, &Refusal{Status: http.StatusNotFound, Message: "the session does not belong to the named cluster"}
	}
	target := agentSessionsAccess
	target.cluster = session.Cluster
	if err := h.authorize(ctx, call.Identity, target, "get", namespace, name); err != nil {
		return nil, err
	}
	return session, nil
}

// Platform MCP exposes personal summaries only. The human review queue
// separately resolves explicit escalations against live target authority.
func ownerRequests(items []RequestSummary, owner string) []RequestSummary {
	out := make([]RequestSummary, 0, len(items))
	for _, item := range items {
		if owner != "" && item.Requester == owner {
			out = append(out, item)
		}
	}
	return out
}

func (h *Handler) toolListPermissionRequests(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Phase string `json:"phase"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListPermissionRequests(ctx)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	if clusterErr := h.authorize(ctx, call.Identity, permissionRequestsAccess, "list", "", ""); clusterErr != nil {
		items, err = h.filterRequestsByNamespace(ctx, call.Identity, permissionRequestsAccess, items, clusterErr)
		if err != nil {
			return nil, err
		}
	}
	items = ownerRequests(items, call.Identity.User)
	items = filterRequestsByPhase(items, args.Phase)
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolListModificationRequests(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Phase string `json:"phase"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListModificationRequests(ctx)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	if clusterErr := h.authorize(ctx, call.Identity, modificationRequestsAccess, "list", "", ""); clusterErr != nil {
		items, err = h.filterRequestsByNamespace(ctx, call.Identity, modificationRequestsAccess, items, clusterErr)
		if err != nil {
			return nil, err
		}
	}
	items = ownerRequests(items, call.Identity.User)
	items = filterRequestsByPhase(items, args.Phase)
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolListChangeRequests(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Phase string `json:"phase"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListChangeRequests(ctx)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	if clusterErr := h.authorize(ctx, call.Identity, changeRequestsAccess, "list", "", ""); clusterErr != nil {
		items, err = h.filterRequestsByNamespace(ctx, call.Identity, changeRequestsAccess, items, clusterErr)
		if err != nil {
			return nil, err
		}
	}
	items = filterRequestsByPhase(items, args.Phase)
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func filterRequestsByPhase(items []RequestSummary, phase string) []RequestSummary {
	phase = strings.TrimSpace(phase)
	if phase == "" {
		return items
	}
	out := make([]RequestSummary, 0, len(items))
	for _, item := range items {
		if item.Phase == phase {
			out = append(out, item)
		}
	}
	return out
}

// filterRequestsByNamespace narrows a platform-wide queue to the namespaces
// where the caller's own RBAC allows a list. A tenant/project reviewer holds the
// queue item through a namespaced RoleBinding, so the cluster-scope list above
// is refused for them. If no namespace allows a list, the original refusal is
// returned rather than an empty success.
func (h *Handler) filterRequestsByNamespace(ctx context.Context, identity Identity, target rbacTarget, items []RequestSummary, clusterErr error) ([]RequestSummary, error) {
	filtered := make([]RequestSummary, 0, len(items))
	for _, item := range items {
		if err := h.authorize(ctx, identity, target, "list", item.Namespace, ""); err == nil {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil, clusterErr
	}
	return filtered, nil
}

func (h *Handler) toolListUsers(ctx context.Context, call *Call) (interface{}, error) {
	if err := h.authorize(ctx, call.Identity, usersAccess, "list", "", ""); err != nil {
		return nil, err
	}
	if h.Pivot == nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: "no platform data source is configured"}
	}
	items, err := h.Pivot.ListUsers(ctx)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolListAgentPermissions(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Namespace string `json:"namespace"`
		Group     string `json:"group"`
		Effect    string `json:"effect"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	namespace := strings.TrimSpace(args.Namespace)
	if namespace != "" {
		if err := h.authorize(ctx, call.Identity, agentPermissionsAccess, "list", namespace, ""); err != nil {
			return nil, err
		}
	}
	pp, ok := h.Pivot.(permissionPivot)
	if !ok {
		return nil, &Refusal{Status: http.StatusNotImplemented, Message: "the platform data source cannot read agent authorizations"}
	}
	items, err := pp.ListAgentPermissions(ctx)
	if err != nil {
		return nil, &Refusal{Status: http.StatusInternalServerError, Message: err.Error()}
	}
	items = filterAgentPermissions(items, namespace, strings.TrimSpace(args.Group), strings.TrimSpace(args.Effect))
	if namespace == "" {
		if clusterErr := h.authorize(ctx, call.Identity, agentPermissionsAccess, "list", "", ""); clusterErr != nil {
			items, err = h.filterPermissionsByNamespace(ctx, call.Identity, items, clusterErr)
			if err != nil {
				return nil, err
			}
		}
	}
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func filterAgentPermissions(items []AgentPermissionSummary, namespace, group, effect string) []AgentPermissionSummary {
	out := make([]AgentPermissionSummary, 0, len(items))
	for _, item := range items {
		if item.Grain {
			continue
		}
		if namespace != "" && item.Namespace != namespace {
			continue
		}
		if group != "" && item.GroupName != group {
			continue
		}
		if effect != "" && item.Effect != effect {
			continue
		}
		out = append(out, item)
	}
	return out
}

func (h *Handler) filterPermissionsByNamespace(ctx context.Context, identity Identity, items []AgentPermissionSummary, clusterErr error) ([]AgentPermissionSummary, error) {
	filtered := make([]AgentPermissionSummary, 0, len(items))
	for _, item := range items {
		if err := h.authorize(ctx, identity, agentPermissionsAccess, "list", item.Namespace, ""); err == nil {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		return nil, clusterErr
	}
	return filtered, nil
}

func (h *Handler) toolGetAgentPermission(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	namespace, name := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Name)
	if namespace == "" || name == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "namespace and name are required"}
	}
	pp, ok := h.Pivot.(permissionPivot)
	if !ok {
		return nil, &Refusal{Status: http.StatusNotImplemented, Message: "the platform data source cannot read agent authorizations"}
	}
	item, err := pp.GetAgentPermission(ctx, namespace, name)
	if err != nil {
		return nil, &Refusal{Status: http.StatusNotFound, Message: err.Error()}
	}
	if item.Grain {
		return nil, &Refusal{Status: http.StatusForbidden, Message: "a namespace-grain authorization is not addressable through the platform-wide path"}
	}
	target := agentPermissionsAccess
	target.cluster = item.Cluster
	if err := h.authorize(ctx, call.Identity, target, "get", namespace, name); err != nil {
		return nil, err
	}
	return item, nil
}

func (h *Handler) toolListAuditRecords(ctx context.Context, call *Call) (interface{}, error) {
	var query AuditQuery
	if err := call.Decode(&query); err != nil {
		return nil, err
	}
	if h.AuditQuerier == nil {
		return nil, &Refusal{Status: http.StatusNotImplemented, Message: "no audit query client is configured"}
	}
	records, err := h.AuditQuerier.Search(ctx, call.Identity, query)
	if err != nil {
		if refusal, ok := err.(*Refusal); ok {
			return nil, refusal
		}
		return nil, &Refusal{Status: http.StatusBadGateway, Message: err.Error()}
	}
	return map[string]interface{}{"records": records}, nil
}

func (h *Handler) toolPrefillConsoleForm(_ context.Context, call *Call) (interface{}, error) {
	var args struct {
		Path    string                 `json:"path"`
		Label   string                 `json:"label"`
		Prefill map[string]interface{} `json:"prefill"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if err := validateNavigationPath(args.Path); err != nil {
		return nil, err
	}
	return confirmation("open_form", args.Label, args.Path, args.Prefill,
		"Open the console form and complete it there; this tool does not submit or mutate anything."), nil
}

func (h *Handler) toolPrepareResourceGroup(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Action      string `json:"action"`
		Cluster     string `json:"cluster"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
		Description string `json:"description"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(args.Action))
	namespace, name, cluster := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Name), strings.TrimSpace(args.Cluster)
	if namespace == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "namespace is required"}
	}
	if action != "create" && action != "update" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "action must be create or update"}
	}
	if action == "update" && name == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "name is required for update"}
	}
	target := resourceGroupsAccess
	target.cluster = cluster
	verb := "create"
	path := withClusterQuery("/control/agent/resource-groups", cluster)
	if action == "update" {
		verb = "patch"
		path = groupDetailPath(namespace, name, cluster)
	}
	if err := h.authorizeConsoleAction(ctx, call.Identity, target, verb, namespace, name); err != nil {
		return nil, err
	}
	prefill := map[string]interface{}{
		"action": action, "cluster": cluster, "namespace": namespace, "name": name,
		"displayName": strings.TrimSpace(args.DisplayName), "description": strings.TrimSpace(args.Description),
	}
	return confirmation("resource_group_"+action, "资源组表单", path, prefill,
		"The resource group form is completed by a human; this tool did not create or change it."), nil
}

func (h *Handler) toolPrepareResourceGroupMember(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Action     string `json:"action"`
		Cluster    string `json:"cluster"`
		Namespace  string `json:"namespace"`
		Group      string `json:"group"`
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Name       string `json:"name"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(args.Action))
	namespace, group, cluster := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Group), strings.TrimSpace(args.Cluster)
	kind, name := strings.TrimSpace(args.Kind), strings.TrimSpace(args.Name)
	if namespace == "" || group == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "namespace and group are required"}
	}
	if action != "declare" && action != "release" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "action must be declare or release"}
	}
	if kind == "" || name == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "kind and name identify the member"}
	}
	target := resourceGroupMembersAccess
	target.cluster = cluster
	verb := "create"
	if action == "release" {
		verb = "delete"
	}
	if err := h.authorizeConsoleAction(ctx, call.Identity, target, verb, namespace, group); err != nil {
		return nil, err
	}
	prefill := map[string]interface{}{
		"action": action, "cluster": cluster, "namespace": namespace, "group": group,
		"apiVersion": strings.TrimSpace(args.APIVersion), "kind": kind, "name": name,
	}
	return confirmation("resource_group_member_"+action, "资源组成员表单",
		groupDetailPath(namespace, group, cluster), prefill,
		"The member form is completed by a human; this tool did not label or unlabel any object."), nil
}

func (h *Handler) toolPrepareAgentSession(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Action    string   `json:"action"`
		Cluster   string   `json:"cluster"`
		Namespace string   `json:"namespace"`
		Group     string   `json:"group"`
		Session   string   `json:"session"`
		Mode      string   `json:"mode"`
		Tools     []string `json:"tools"`
		TTL       string   `json:"ttl"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	action := strings.ToLower(strings.TrimSpace(args.Action))
	namespace, group, cluster := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Group), strings.TrimSpace(args.Cluster)
	if namespace == "" || group == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "namespace and group are required"}
	}
	if action != "create" && action != "revoke" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "action must be create or revoke"}
	}
	target := agentSessionsAccess
	target.cluster = cluster
	verb := "create"
	if action == "revoke" {
		verb = "delete"
	}
	if err := h.authorizeConsoleAction(ctx, call.Identity, target, verb, namespace, group); err != nil {
		return nil, err
	}
	note := "The session form is completed by a human; this tool did not create, revoke or issue a session token."
	if _, grain := h.grainManaged(cluster); grain {
		note += " A namespace-grain workspace supports readonly sessions only."
	}
	prefill := map[string]interface{}{
		"action": action, "cluster": cluster, "namespace": namespace, "group": group,
		"session": strings.TrimSpace(args.Session), "mode": strings.TrimSpace(args.Mode),
		"tools": append([]string(nil), args.Tools...), "ttl": strings.TrimSpace(args.TTL),
	}
	return confirmation("agent_session_"+action, "资源会话表单",
		groupDetailPath(namespace, group, cluster), prefill, note), nil
}

func (h *Handler) toolPreparePermissionDecision(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Kind      string `json:"kind"`
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	kind := strings.ToLower(strings.TrimSpace(args.Kind))
	namespace, name := strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Name)
	if namespace == "" || name == "" {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "namespace and name are required"}
	}
	query := url.Values{}
	query.Set("request", namespace+"/"+name)
	switch kind {
	case "permission":
		query.Set("approval", "permission")
		if err := h.authorize(ctx, call.Identity, permissionRequestStatus, "update", namespace, name); err != nil {
			return nil, err
		}
	case "change":
		query.Set("approval", "change")
		if err := h.authorize(ctx, call.Identity, changeRequestStatus, "update", namespace, name); err != nil {
			return nil, err
		}
	case "modification":
		query.Set("approval", "modification")
		// Modification request visibility and authority are computed by the
		// console's own visibility rules, not by a request RBAC item; opening
		// the page is safe and the human's decision is checked there.
	default:
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "kind must be permission, change or modification"}
	}
	prefill := map[string]interface{}{"kind": kind, "namespace": namespace, "name": name}
	return confirmation("permission_decision", "审批页面",
		"/control/agent/approvals?"+query.Encode(), prefill,
		"No decision is recorded here; a human reviews and decides in the console."), nil
}

func (h *Handler) toolPreparePlatformUser(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Username string `json:"username"`
		Area     string `json:"area"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	area := strings.ToLower(strings.TrimSpace(args.Area))
	if area == "" {
		area = "user"
	}
	path := "/platform/user/list"
	switch area {
	case "user":
	case "member":
		path = "/platform/member"
	default:
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "area must be user or member"}
	}
	if err := h.authorizeConsoleAction(ctx, call.Identity, usersAccess, "update", "", ""); err != nil {
		return nil, err
	}
	prefill := map[string]interface{}{"username": strings.TrimSpace(args.Username), "area": area}
	return confirmation("platform_user", "用户管理", path, prefill,
		"User and membership forms are completed by a human; this tool did not change a user, binding or password."), nil
}

func (h *Handler) toolPreparePlatformQuota(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Scope     string `json:"scope"`
		Cluster   string `json:"cluster"`
		Namespace string `json:"namespace"`
		Tenant    string `json:"tenant"`
		Project   string `json:"project"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	scope := strings.ToLower(strings.TrimSpace(args.Scope))
	cluster, namespace := strings.TrimSpace(args.Cluster), strings.TrimSpace(args.Namespace)
	path := "/platform/quota"
	switch scope {
	case "namespace":
		if cluster == "" || namespace == "" {
			return nil, &Refusal{Status: http.StatusBadRequest, Message: "a namespace quota needs cluster and namespace"}
		}
		target := resourceQuotasAccess
		target.cluster = cluster
		if err := h.authorizeConsoleAction(ctx, call.Identity, target, "update", namespace, ""); err != nil {
			return nil, err
		}
		path = "/platform/nsquota"
	case "tenant", "project":
		if err := h.authorizeConsoleAction(ctx, call.Identity, cubeResourceQuotasAccess, "update", "", ""); err != nil {
			return nil, err
		}
	default:
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "scope must be tenant, project or namespace"}
	}
	prefill := map[string]interface{}{
		"scope": scope, "cluster": cluster, "namespace": namespace,
		"tenant": strings.TrimSpace(args.Tenant), "project": strings.TrimSpace(args.Project),
	}
	return confirmation("platform_quota", "配额表单", path, prefill,
		"The quota form is completed by a human; this tool did not change a quota."), nil
}

func (h *Handler) toolPreparePlatformConfig(ctx context.Context, call *Call) (interface{}, error) {
	var args struct {
		Area    string                 `json:"area"`
		Prefill map[string]interface{} `json:"prefill"`
	}
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	area := strings.ToLower(strings.TrimSpace(args.Area))
	paths := map[string]string{
		"role":      "/platform/role/platform",
		"bootstrap": "/platform/bootstrap",
		"tenant":    "/platform/tenant/tenant",
		"project":   "/platform/tenant/project",
		"user":      "/platform/user/list",
		"member":    "/platform/member",
		"quota":     "/platform/quota",
		"nsquota":   "/platform/nsquota",
		"audit":     "/platform/audit",
	}
	path, ok := paths[area]
	if !ok {
		return nil, &Refusal{Status: http.StatusBadRequest, Message: "area must be role, bootstrap, tenant, project, user, member, quota, nsquota or audit"}
	}
	if err := h.authorizeConsoleAction(ctx, call.Identity, usersAccess, "update", "", ""); err != nil {
		return nil, err
	}
	return confirmation("platform_config", "平台配置", path, args.Prefill,
		"The platform form is completed by a human; this tool did not change a role, feature or setting."), nil
}

func (h *Handler) authorizeConsoleAction(ctx context.Context, identity Identity, target rbacTarget, verb, namespace, name string) error {
	if target.cluster != "" {
		if _, grain := h.grainManaged(target.cluster); grain {
			return h.requireGrainUser(identity, target.cluster)
		}
	}
	return h.authorize(ctx, identity, target, verb, namespace, name)
}

func confirmation(action, summary, path string, prefill map[string]interface{}, note string) Confirmation {
	return Confirmation{
		Required:    true,
		Action:      action,
		Summary:     summary,
		ConsolePath: path,
		Prefill:     prefill,
		Note:        note,
	}
}

func withClusterQuery(path, cluster string) string {
	if strings.TrimSpace(cluster) == "" {
		return path
	}
	query := url.Values{}
	query.Set("cluster", cluster)
	return path + "?" + query.Encode()
}

func groupDetailPath(namespace, name, cluster string) string {
	path := "/control/agent/resource-groups/" + url.PathEscape(namespace) + "/" + url.PathEscape(name)
	return withClusterQuery(path, cluster)
}

func (h *Handler) toolListCapabilities(_ context.Context, call *Call) (interface{}, error) {
	items := make([]map[string]interface{}, 0)
	for _, tool := range h.toolCatalogue() {
		allowed := call.Identity.AllowsTool(tool.Name)
		if call.Identity.External() && tool.AssistantOnly {
			allowed = false
		}
		items = append(items, map[string]interface{}{
			"name":          tool.Name,
			"title":         tool.Title,
			"description":   tool.Description,
			"inputSchema":   tool.InputSchema,
			"readOnly":      tool.ReadOnly,
			"assistantOnly": tool.AssistantOnly,
			"grantable":     !tool.AssistantOnly,
			"allowed":       allowed,
		})
	}
	return map[string]interface{}{"items": items, "total": len(items)}, nil
}

func (h *Handler) toolNavigate(_ context.Context, call *Call) (interface{}, error) {
	var args navigateArgs
	if err := call.Decode(&args); err != nil {
		return nil, err
	}
	if err := validateNavigationPath(args.Path); err != nil {
		return nil, err
	}
	if call.Identity.External() {
		return nil, &Refusal{Status: http.StatusForbidden, Message: "external platform MCP clients cannot open console pages"}
	}
	return map[string]interface{}{"path": args.Path, "label": args.Label}, nil
}

type navigateArgs struct {
	Path      string                 `json:"path"`
	Label     string                 `json:"label"`
	Kind      string                 `json:"kind"`
	Namespace string                 `json:"namespace"`
	Name      string                 `json:"name"`
	Cluster   string                 `json:"cluster"`
	Prefill   map[string]interface{} `json:"prefill"`
}

func validateNavigationPath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return &Refusal{Status: http.StatusBadRequest, Message: "path is required"}
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return &Refusal{Status: http.StatusBadRequest, Message: "path must be an internal path beginning with a single slash"}
	}
	if strings.Contains(path, "..") || strings.Contains(path, "\\") {
		return &Refusal{Status: http.StatusBadRequest, Message: "path must not contain traversal segments"}
	}
	for _, prefix := range []string{"/control/", "/platform/", "/settings/"} {
		if strings.HasPrefix(path, prefix) {
			return nil
		}
	}
	return &Refusal{Status: http.StatusBadRequest, Message: "path must begin with /control/, /platform/ or /settings/"}
}

func navFromArguments(call *Call, _ interface{}) *Navigation {
	var args navigateArgs
	if err := call.Decode(&args); err != nil {
		return nil
	}
	if err := validateNavigationPath(args.Path); err != nil {
		return nil
	}
	nav := &Navigation{Path: args.Path, Label: args.Label, Prefill: args.Prefill}
	if args.Kind != "" || args.Name != "" || args.Namespace != "" || args.Cluster != "" {
		nav.Resource = &NavigationResource{
			Kind:      args.Kind,
			Namespace: args.Namespace,
			Name:      args.Name,
			Cluster:   args.Cluster,
		}
	}
	return nav
}

func navClusters(_ *Call, result interface{}) *Navigation {
	return &Navigation{Path: "/platform/cluster/list", Label: "集群列表"}
}

func navCluster(call *Call, _ interface{}) *Navigation {
	var args struct {
		Name string `json:"name"`
	}
	if err := call.Decode(&args); err != nil || args.Name == "" {
		return &Navigation{Path: "/platform/cluster/list", Label: "集群列表"}
	}
	return &Navigation{
		Path:     "/platform/cluster/" + url.PathEscape(args.Name) + "/info",
		Label:    "集群详情",
		Resource: &NavigationResource{Kind: "Cluster", Name: args.Name},
	}
}

func navTenants(_ *Call, _ interface{}) *Navigation {
	return &Navigation{Path: "/platform/tenant/tenant", Label: "租户与项目"}
}

func navProjects(call *Call, _ interface{}) *Navigation {
	var args struct {
		Tenant string `json:"tenant"`
	}
	path := "/platform/tenant/project"
	if err := call.Decode(&args); err == nil && strings.TrimSpace(args.Tenant) != "" {
		query := url.Values{}
		query.Set("tenant", strings.TrimSpace(args.Tenant))
		path += "?" + query.Encode()
	}
	return &Navigation{Path: path, Label: "项目列表"}
}

func navNamespaces(call *Call, _ interface{}) *Navigation {
	var args struct {
		Cluster string `json:"cluster"`
	}
	path := "/platform/nsquota"
	if err := call.Decode(&args); err == nil && strings.TrimSpace(args.Cluster) != "" {
		query := url.Values{}
		query.Set("cluster", strings.TrimSpace(args.Cluster))
		path += "?" + query.Encode()
	}
	return &Navigation{Path: path, Label: "空间管理"}
}

func navResourceGroups(call *Call, _ interface{}) *Navigation {
	var args struct {
		Cluster string `json:"cluster"`
	}
	path := "/control/agent/resource-groups"
	if err := call.Decode(&args); err == nil && strings.TrimSpace(args.Cluster) != "" {
		query := url.Values{}
		query.Set("cluster", strings.TrimSpace(args.Cluster))
		path += "?" + query.Encode()
	}
	return &Navigation{Path: path, Label: "资源组列表"}
}

func navResourceGroup(call *Call, result interface{}) *Navigation {
	var args struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	}
	if err := call.Decode(&args); err != nil || args.Namespace == "" || args.Name == "" {
		return nil
	}
	cluster := ""
	if group, ok := result.(ResourceGroupSummary); ok {
		cluster = group.Cluster
		if group.Grain {
			return &Navigation{
				Path:     groupDetailPath(args.Namespace, args.Name, cluster),
				Label:    "资源组详情",
				Resource: &NavigationResource{Kind: "ResourceGroup", Namespace: args.Namespace, Name: args.Name, Cluster: cluster},
			}
		}
	}
	return groupNavigation(args.Namespace, args.Name, cluster)
}

func navAgentSessions(call *Call, _ interface{}) *Navigation {
	var args struct{ Namespace, Group, Cluster string }
	if err := call.Decode(&args); err != nil {
		return nil
	}
	return sessionNavigation(args.Namespace, args.Group, args.Cluster, "", "")
}

func navAgentSession(call *Call, result interface{}) *Navigation {
	var args struct{ Namespace, Name string }
	if err := call.Decode(&args); err != nil {
		return nil
	}
	session, _ := result.(AgentSessionSummary)
	if session.Grain && session.GroupName != "" {
		path := groupDetailPath(args.Namespace, session.GroupName, session.Cluster)
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return &Navigation{Path: path + sep + "focus=sessions", Label: "资源组只读会话", Resource: &NavigationResource{Kind: "ResourceGroup", Name: session.GroupName, Namespace: args.Namespace, Cluster: session.Cluster}}
	}
	return sessionNavigation(args.Namespace, session.GroupName, session.Cluster, args.Name, session.UID)
}

func sessionNavigation(namespace, group, cluster, name, uid string) *Navigation {
	q := url.Values{}
	for key, val := range map[string]string{"namespace": namespace, "group": group, "cluster": cluster, "session": name, "sessionUID": uid} {
		if strings.TrimSpace(val) != "" {
			q.Set(key, strings.TrimSpace(val))
		}
	}
	path := "/control/agent/sessions"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return &Navigation{Path: path, Label: "会话管理"}
}

func navAgentPermissions(call *Call, _ interface{}) *Navigation {
	var args struct {
		Namespace string `json:"namespace"`
		Group     string `json:"group"`
	}
	if err := call.Decode(&args); err == nil && args.Namespace != "" && args.Group != "" {
		return groupNavigation(args.Namespace, args.Group, "")
	}
	return &Navigation{Path: "/control/agent/resource-groups", Label: "资源组列表"}
}

func navAgentPermission(call *Call, result interface{}) *Navigation {
	var args struct {
		Namespace string `json:"namespace"`
	}
	if err := call.Decode(&args); err != nil || args.Namespace == "" {
		return &Navigation{Path: "/control/agent/resource-groups", Label: "资源组列表"}
	}
	if permission, ok := result.(AgentPermissionSummary); ok && permission.GroupName != "" {
		if permission.Grain {
			return &Navigation{
				Path:     groupDetailPath(args.Namespace, permission.GroupName, permission.Cluster),
				Label:    "资源组详情",
				Resource: &NavigationResource{Kind: "ResourceGroup", Namespace: args.Namespace, Name: permission.GroupName, Cluster: permission.Cluster},
			}
		}
		return groupNavigation(args.Namespace, permission.GroupName, permission.Cluster)
	}
	return &Navigation{Path: "/control/agent/resource-groups", Label: "资源组列表"}
}

func navAudit(call *Call, _ interface{}) *Navigation {
	var args map[string]interface{}
	if err := call.Decode(&args); err != nil {
		return nil
	}
	q := url.Values{}
	for _, k := range []string{"userName", "eventName", "tool", "sessionUID", "groupUID", "requestID", "responseStatus", "startTime", "endTime"} {
		if val, ok := args[k]; ok && val != nil {
			target := k
			if k == "requestID" {
				target = "requestId"
			}
			if s, ok := val.(string); ok && s != "" {
				q.Set(target, s)
			}
			if n, ok := val.(float64); ok {
				q.Set(target, fmt.Sprintf("%.0f", n))
			}
		}
	}
	path := "/platform/audit"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return &Navigation{Path: path, Label: "操作审计"}
}

func navConfirmation(_ *Call, result interface{}) *Navigation {
	confirmation, ok := result.(Confirmation)
	if !ok || confirmation.ConsolePath == "" {
		return nil
	}
	return &Navigation{
		Path:    confirmation.ConsolePath,
		Label:   confirmation.Summary,
		Prefill: confirmation.Prefill,
	}
}

func groupNavigation(namespace, name, cluster string) *Navigation {
	// The detail route carries no cluster segment; the console reads the
	// workspace scope from the query. Naming the group's own cluster keeps the
	// page on that cluster instead of whichever one the caller had selected.
	// An empty cluster stays a bare path, as it did before this was unified.
	return &Navigation{
		Path:     groupDetailPath(namespace, name, cluster),
		Label:    "资源组详情",
		Resource: &NavigationResource{Kind: "ResourceGroup", Namespace: namespace, Name: name, Cluster: cluster},
	}
}

func navPermissionRequests(_ *Call, _ interface{}) *Navigation {
	return &Navigation{Path: "/control/agent/approvals?approval=permission", Label: "权限审批"}
}

func navModificationRequests(_ *Call, _ interface{}) *Navigation {
	return &Navigation{Path: "/control/agent/approvals?approval=modification", Label: "修改审批"}
}

func navChangeRequests(_ *Call, _ interface{}) *Navigation {
	return &Navigation{Path: "/control/agent/approvals?approval=change", Label: "变更审批"}
}

func navUsers(_ *Call, _ interface{}) *Navigation {
	return &Navigation{Path: "/platform/user/list", Label: "用户管理"}
}

func objectSchema(properties map[string]interface{}, required ...string) map[string]interface{} {
	if properties == nil {
		properties = map[string]interface{}{}
	}
	schema := map[string]interface{}{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func stringProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": description}
}

func stringArrayProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":        "array",
		"description": description,
		"items":       map[string]interface{}{"type": "string"},
	}
}

func objectProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":                 "object",
		"description":          description,
		"additionalProperties": true,
	}
}

func integerProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "integer", "description": description}
}

func booleanProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "boolean", "description": description}
}
