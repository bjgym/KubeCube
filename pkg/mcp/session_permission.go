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

package mcp

import (
	"encoding/json"
	"fmt"
	"strings"

	kubeschema "k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// permissionsOf reads the session's operation policy. The facts carry the
// policy when the permission core resolved it; falling back to the session
// object keeps a token issued before the facts carried the field from losing
// an explicit restriction.
func permissionsOf(session *appv1.AgentSession, facts scope.Facts) *appv1.SessionPermissions {
	if facts.Permissions != nil {
		return facts.Permissions
	}
	if session != nil {
		return session.Spec.Permissions
	}
	return nil
}

// permissionCluster is the cluster the session's permission table names. A
// resource-group scope carries it; a legacy group reference is the only
// fallback left.
func permissionCluster(session *appv1.AgentSession, facts scope.Facts, group *appv1.ResourceGroup) string {
	if group != nil && group.Spec.Cluster != "" {
		return group.Spec.Cluster
	}
	if facts.Scope.Ref.Cluster != "" {
		return facts.Scope.Ref.Cluster
	}
	if session != nil {
		if session.Spec.Scope != nil && session.Spec.Scope.Ref.Cluster != "" {
			return session.Spec.Scope.Ref.Cluster
		}
		return session.Spec.GroupRef.Cluster
	}
	return ""
}

// EnvironmentSessionOperation maps one environment tool to the operation key
// the session's permission table and object rules carry. The management verbs
// keep the shared approval spelling; runtime tools are named by their native
// tool so file, shell, process and browser actions stay independent. A coarse
// capability mapping is never used to open a finer tool.
func EnvironmentSessionOperation(_ *appv1.SessionPermissions, tool string) string {
	switch tool {
	case EnvToolReset:
		return string(appv1.ApprovalOperationReset)
	case EnvToolDelete:
		return string(appv1.ApprovalOperationDelete)
	case EnvToolMiddlewareMount:
		return string(appv1.ApprovalOperationMountMiddleware)
	default:
		return tool
	}
}

// businessSessionOperation maps the AgentEnv gateway's business tools to the
// operation vocabulary of their own resource kind. It is separate from the
// runtime environment helper so fine-grained runtime tools keep their native
// names.
func businessSessionOperation(tool string) (string, bool) {
	switch tool {
	case "env_create", "app_env_create", "app_create", "project_create":
		return string(appv1.ApprovalOperationCreate), true
	case "env_get", "env_list", "app_env_get", "app_env_list", "app_get", "app_list",
		"project_get", "project_list", "pipeline_run_get", "pipeline_run_logs",
		"middleware_status", "middleware_query", "middleware_list", "middleware_catalog_list":
		if tool == "env_list" || tool == "app_env_list" || tool == "app_list" || tool == "project_list" ||
			tool == "middleware_list" || tool == "middleware_catalog_list" {
			return string(appv1.ApprovalOperationList), true
		}
		if tool == "pipeline_run_logs" {
			return string(appv1.ApprovalOperationLogs), true
		}
		return string(appv1.ApprovalOperationGet), true
	case "app_env_rebuild", "app_env_runtime_start", "app_env_runtime_stop",
		"app_update", "project_update", "pipeline_run_cancel":
		return string(appv1.ApprovalOperationUpdate), true
	case "app_env_delete", "app_delete", "project_delete", "env_delete":
		return string(appv1.ApprovalOperationDelete), true
	case "env_reset", "middleware_reset_seed":
		return string(appv1.ApprovalOperationReset), true
	case "middleware_create", "middleware_attach", "middleware_detach":
		return string(appv1.ApprovalOperationMountMiddleware), true
	default:
		return "", false
	}
}

// sessionEnvironmentOperation returns the operation key for one runtime or
// gateway environment tool, preferring the runtime helper for native tools.
func sessionEnvironmentOperation(tool string) string {
	if scope.IsEnvironmentTool(tool) {
		return EnvironmentSessionOperation(nil, tool)
	}
	if operation, ok := businessSessionOperation(tool); ok {
		return operation
	}
	return tool
}

// environmentToolTarget names the API group and kind one runtime or gateway
// environment tool acts on. A business kind keeps its own type instead of
// being folded into AgentEnvironment.
func environmentToolTarget(tool string) (group, kind string, ok bool) {
	if scope.IsEnvironmentTool(tool) {
		return appv1.GroupVersion.Group, resourcegroup.AnchorKind, true
	}
	switch {
	case strings.HasPrefix(tool, "app_env_"):
		return "agentenv.kubecube.io", "ApplicationEnvironment", true
	case strings.HasPrefix(tool, "app_"):
		return "agentenv.kubecube.io", "ApplicationBlueprint", true
	case strings.HasPrefix(tool, "project_"):
		return "agentenv.kubecube.io", "ProjectRepo", true
	case strings.HasPrefix(tool, "pipeline_run_"):
		return "agentenv.kubecube.io", "PipelineRun", true
	case strings.HasPrefix(tool, "env_"), strings.HasPrefix(tool, "middleware_"):
		return appv1.GroupVersion.Group, resourcegroup.AnchorKind, true
	default:
		return "", "", false
	}
}

// EnvironmentToolPermission is the permission row used for discovery and preview.
func EnvironmentToolPermission(tool string) (group, kind, operation string) {
	group, kind, _ = environmentToolTarget(tool)
	return group, kind, sessionEnvironmentOperation(tool)
}

// environmentToolPermissionAllows is the discovery half of the environment
// permission check. Object rules cannot be evaluated without a target; the
// execution decision in DecideEnvironmentCall evaluates them with the anchor
// UID.
func environmentToolPermissionAllows(p *appv1.SessionPermissions, cluster, tool string) bool {
	if p == nil {
		return true
	}
	allowed, _ := scope.SessionOperationAllowed(p, cluster, appv1.GroupVersion.Group,
		resourcegroup.AnchorKind, "", "", "", sessionEnvironmentOperation(tool))
	return allowed
}

// sessionToolOperations lists the operation keys one tool can exercise. A
// generic apply is resolved by the platform against the live target, so the
// surface accepts create, update or apply here and leaves the exact choice to
// the execution decision.
func sessionToolOperations(tool string) ([]string, bool) {
	if scope.IsEnvironmentTool(tool) {
		return []string{tool}, true
	}
	if tool == string(appv1.ToolResourceApply) {
		return []string{
			string(appv1.ApprovalOperationApply),
			string(appv1.ApprovalOperationCreate),
			string(appv1.ApprovalOperationUpdate),
		}, true
	}
	operation, ok := modification.ApprovalOperationForTool(appv1.ToolName(tool))
	if !ok {
		return nil, false
	}
	return []string{string(operation)}, true
}

// authorizeToolPermission is the tool-level gate used by discovery and by the
// call path before any arguments are read. It can only use the type table: a
// target rule needs the object's UID and is checked by the execution path.
func (s Session) authorizeToolPermission(tool Tool) error {
	if s.Permissions == nil {
		return nil
	}
	if group, kind, op := EnvironmentToolPermission(tool.Name); kind != "" {
		return s.requirePermission(tool.Name, []string{op}, group, kind, "", "", "")
	}
	switch tool.Name {
	case string(appv1.ToolListChartVersions):
		return s.requirePermission(tool.Name, []string{"chart_versions"}, "helm.sh", "HelmRelease", "", "", "")
	case string(appv1.ToolPodExec):
		return s.requirePermission(tool.Name, []string{string(appv1.ApprovalOperationExec)}, "", "Pod", "", "", "")
	case string(appv1.ToolGetLogs):
		return s.requirePermission(tool.Name, []string{string(appv1.ApprovalOperationLogs)}, "", "Pod", "", "", "")
	}
	operations, ok := sessionToolOperations(tool.Name)
	if !ok {
		return nil
	}
	if !s.permissionAllowsAnyKind(operations) {
		return &Refusal{Tool: tool.Name, Reason: fmt.Sprintf("the session permissions do not allow %s", strings.Join(operations, "/"))}
	}
	return nil
}

func (s Session) permissionAllowsAnyKind(operations []string) bool {
	if s.Permissions == nil || s.Permissions.Operations == nil {
		return true
	}
	for _, entry := range *s.Permissions.Operations {
		for _, operation := range operations {
			allowed, _ := scope.SessionOperationAllowed(s.Permissions, s.Scope.Ref.Cluster,
				entry.Group, entry.Kind, "", "", "", operation)
			if allowed {
				return true
			}
		}
	}
	return false
}

func (s Session) requirePermission(tool string, operations []string, group, kind, namespace, name, uid string) error {
	for _, operation := range operations {
		allowed, _ := scope.SessionOperationAllowed(s.Permissions, s.Scope.Ref.Cluster,
			group, kind, namespace, name, uid, operation)
		if allowed {
			return nil
		}
	}
	return &Refusal{Tool: tool, Reason: fmt.Sprintf("the session permissions do not allow %s on %s %s/%s",
		strings.Join(operations, "/"), kind, namespace, name)}
}

// permissionCallArguments is the subset of tool arguments that names an object.
// A call without one keeps its type-level check and leaves the exact target to
// the platform, which reads the live object and its UID.
type permissionCallArguments struct {
	Namespace  string `json:"namespace"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Pod        string `json:"pod"`
	Member     string `json:"member"`
	Values     struct {
		APIVersion string `json:"apiVersion"`
	} `json:"values"`
}

func apiGroupOf(apiVersion string) (string, bool) {
	if apiVersion == "" {
		return "", false
	}
	gv, err := kubeschema.ParseGroupVersion(apiVersion)
	if err != nil || gv.Version == "" {
		return "", false
	}
	return gv.Group, true
}

// authorizeCall is the argument-aware half of the permission gate. It enforces
// the type switch for the target the call names; exact object rules are
// enforced again where the platform has the live UID. The platform remains the
// authority because a token is a snapshot and a session may be edited later.
func (s Session) authorizeCall(tool Tool, arguments json.RawMessage) error {
	if s.Permissions == nil {
		return nil
	}
	if group, kind, op := EnvironmentToolPermission(tool.Name); kind != "" {
		return s.requirePermission(tool.Name, []string{op}, group, kind, "", "", "")
	}
	if len(arguments) == 0 {
		return nil
	}
	args := permissionCallArguments{}
	if err := json.Unmarshal(arguments, &args); err != nil {
		return nil
	}

	switch tool.Name {
	case string(appv1.ToolResourceApply):
		group, ok := apiGroupOf(args.APIVersion)
		if !ok {
			return nil
		}
		return s.requirePermission(tool.Name, []string{
			string(appv1.ApprovalOperationApply),
			string(appv1.ApprovalOperationCreate),
			string(appv1.ApprovalOperationUpdate),
		}, group, args.Kind, args.Namespace, args.Name, "")
	case string(appv1.ToolGetLogs), string(appv1.ToolPodExec):
		group, _ := apiGroupOf(args.APIVersion)
		operations, ok := sessionToolOperations(tool.Name)
		if !ok {
			return nil
		}
		return s.requirePermission(tool.Name, operations, group, "Pod", args.Namespace, args.Pod, "")
	case string(appv1.ToolRenderMember):
		group, ok := apiGroupOf(args.Values.APIVersion)
		if !ok {
			return nil
		}
		parts := strings.Split(args.Member, "/")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return nil
		}
		return s.requirePermission(tool.Name, []string{string(appv1.ApprovalOperationRender)},
			group, parts[1], parts[0], parts[2], "")
	case string(appv1.ToolGetResource), string(appv1.ToolGetEvents), string(appv1.ToolResourceDelete),
		string(appv1.ToolRequestScaleWorkload), string(appv1.ToolRequestSetContainerImage),
		string(appv1.ToolRequestRestartWorkload), string(appv1.ToolRequestDeleteWorkload),
		string(appv1.ToolRequestCreateDeployment):
		group, ok := apiGroupOf(args.APIVersion)
		if !ok {
			return nil
		}
		operations, ok := sessionToolOperations(tool.Name)
		if !ok {
			return nil
		}
		return s.requirePermission(tool.Name, operations, group, args.Kind, args.Namespace, args.Name, "")
	case string(appv1.ToolListResources):
		group, ok := apiGroupOf(args.APIVersion)
		if !ok {
			return nil
		}
		return s.requirePermission(tool.Name, []string{string(appv1.ApprovalOperationList)},
			group, args.Kind, args.Namespace, "", "")
	case string(appv1.ToolValidateChange), string(appv1.ToolListChartVersions):
		operations, ok := sessionToolOperations(tool.Name)
		if !ok {
			return nil
		}
		if !s.permissionAllowsAnyKind(operations) {
			return &Refusal{Tool: tool.Name, Reason: fmt.Sprintf("the session permissions do not allow %s", strings.Join(operations, "/"))}
		}
	}
	return nil
}
