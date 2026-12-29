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

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const businessAPI = "agentenv.kubecube.io/v1"

// Business objects live in AgentEnv. Use its existing owner-scoped GET for
// authorization and identity checks. No object content goes into the request.
func businessVersion(ctx context.Context, s *appv1.AgentSession, claims mcp.EnvironmentGrantClaims, lookup string, key any) (string, error) {
	fixed := claims.GatewayScope == "env" && lookup == "app_env_get" && claims.EnvironmentID != ""
	if (!fixed && claims.GatewayScope != "user") || s.Status.ExpiresAt == nil || s.Status.TokenJTI == "" {
		return "", fmt.Errorf("an active owner session is required")
	}
	now := time.Now()
	claims.Tool = lookup
	claims.SessionUID = string(s.UID)
	claims.SessionNamespace = s.Namespace
	claims.SessionName = s.Name
	claims.Owner = s.Spec.Owner.User
	claims.SessionPhase = string(s.Status.Phase)
	claims.SessionTokenJTI = s.Status.TokenJTI
	claims.SessionExpiresAt = s.Status.ExpiresAt.Unix()
	claims.IssuedAt = now.Unix()
	claims.ExpiresAt = now.Add(mcp.EnvironmentGrantMaxTTL).Unix()
	if claims.ExpiresAt > claims.SessionExpiresAt {
		claims.ExpiresAt = claims.SessionExpiresAt
	}
	grant, err := mcp.SignEnvironmentGrant(strings.TrimSpace(os.Getenv("KUBECUBE_MCP_ENVIRONMENT_SECRET")), claims)
	if err != nil {
		return "", err
	}
	args, err := json.Marshal(key)
	if err != nil {
		return "", err
	}
	data, status, _ := callEnvironmentExecution(ctx, environmentInternalEndpoint(), grant, lookup, args)
	var res struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if status != 200 || json.Unmarshal(data, &res) != nil || res.Result.IsError || len(res.Result.Content) != 1 || !json.Valid([]byte(res.Result.Content[0].Text)) {
		return "", fmt.Errorf("the AgentEnv object is unavailable to this owner")
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(res.Result.Content[0].Text))), nil
}

func businessImpact(ctx context.Context, s *appv1.AgentSession, claims mcp.EnvironmentGrantClaims, args json.RawMessage) (ModificationImpact, string, error) {
	tool := claims.Tool
	i := ModificationImpact{Tool: appv1.ToolName(tool), Cluster: claims.Cluster, Namespace: s.Namespace, APIVersion: businessAPI, Operation: appv1.ApprovalOperationUpdate, Exists: true}
	var a struct {
		ID              int64
		RunID           string `json:"run_id"`
		EnvID           string `json:"env_id"`
		Name            string
		Tenant, Project string
	}
	var lookup string
	var key any
	switch tool {
	case "project_create", "project_update", "project_delete":
		i.Kind = "ProjectRepo"
		lookup = "project_get"
	case "app_create", "app_update", "app_delete":
		i.Kind = "ApplicationBlueprint"
		lookup = "app_get"
	case "pipeline_run_cancel":
		i.Kind = "PipelineRun"
		lookup = "pipeline_run_get"
	case "env_create", "app_env_create":
		if len(claims.Namespaces) != 1 {
			return i, "", fmt.Errorf("creation requires a single namespace")
		}
		i.Namespace = claims.Namespaces[0]
		i.Kind = "ApplicationEnvironment"
		if tool == "env_create" {
			i.Kind = "AgentEnvironment"
			i.APIVersion = appv1.GroupVersion.String()
		}
	case "app_env_rebuild", "app_env_delete", "app_env_runtime_start", "app_env_runtime_stop":
		i.Kind = "ApplicationEnvironment"
		lookup = "app_env_get"
	default:
		t, err := gatewayTarget(ctx, claims, args)
		if err != nil {
			return i, "", err
		}
		i.Namespace = t.Namespace
		i.Name = t.Name
		i.UID = t.AnchorUID
		i.Kind = "AgentEnvironment"
		i.APIVersion = appv1.GroupVersion.String()
		cap, _ := mcp.EnvironmentCapabilityForTool(tool)
		if op, ok := scope.ApprovalOperationForEnvironmentCapability(cap); ok {
			i.Operation = op
		}
		if tool == "middleware_create" || tool == "middleware_attach" || tool == "middleware_detach" {
			i.Operation = appv1.ApprovalOperationMountMiddleware
		}
		return i, t.ResourceVersion, nil
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return i, "", err
	}
	if strings.HasSuffix(tool, "_create") {
		ns, err := readMemberNamespace(ctx, i.Cluster, i.Namespace)
		if err != nil {
			return i, "", err
		}
		if claims.PlacementVerified {
			actual, err := scopeOfMemberNamespace(ns)
			if err != nil || actual.PlatformOwned || actual.Tenant != claims.Tenant || actual.Project != claims.Project ||
				a.Tenant != "" && a.Tenant != actual.Tenant || a.Project != "" && a.Project != actual.Project {
				return i, "", fmt.Errorf("creation target ownership does not match")
			}
		}
		i.Name = a.Name
		i.UID = modification.CreationNamespacePrefix + string(ns.UID)
		i.Exists = false
		i.Operation = appv1.ApprovalOperationCreate
		return i, modification.CreationResourceVersion, nil
	}
	if lookup == "app_env_get" {
		if claims.GatewayScope == "env" {
			if claims.EnvironmentID == "" || strings.TrimSpace(claims.EnvironmentID) != claims.EnvironmentID {
				return i, "", fmt.Errorf("a verified environment ID is required")
			}
			t, err := gatewayTarget(ctx, claims, args)
			if err != nil {
				return i, "", err
			}
			if err := fixedEnvironmentSelectionMatches(s, t); err != nil {
				return i, "", err
			}
			i.Name = claims.EnvironmentID
			key = map[string]string{}
		} else {
			if a.EnvID == "" || strings.TrimSpace(a.EnvID) != a.EnvID {
				return i, "", fmt.Errorf("an environment ID is required")
			}
			i.Name = a.EnvID
			key = map[string]string{"env_id": a.EnvID}
		}
	} else if tool == "pipeline_run_cancel" {
		i.Name = a.RunID
		key = map[string]string{"run_id": a.RunID}
	} else {
		if a.ID <= 0 {
			return i, "", fmt.Errorf("invalid object ID")
		}
		i.Name = strconv.FormatInt(a.ID, 10)
		key = map[string]int64{"id": a.ID}
	}
	if strings.HasSuffix(tool, "_delete") {
		i.Operation = appv1.ApprovalOperationDelete
	}
	i.UID = i.Kind + "/" + i.Name
	version, err := businessVersion(ctx, s, claims, lookup, key)
	return i, version, err
}

// A fixed environment's approval names the business object, but an explicit
// session selection names its Kubernetes anchor. Require the selected anchor
// to pin that exact live anchor by UID, namespace and environment ID.
func fixedEnvironmentSelectionMatches(s *appv1.AgentSession, t mcp.EnvironmentTarget) error {
	if s == nil || s.Spec.Selection == nil || s.Spec.Selection.Mode != appv1.SessionSelectionModeExplicit {
		return nil
	}
	anchor, ok := mcp.FixedEnvironment(s.Spec.Selection)
	if !ok || anchor.APIVersion != appv1.GroupVersion.String() || anchor.UID == "" || anchor.Namespace == "" ||
		anchor.UID != t.AnchorUID || anchor.Namespace != t.Namespace || anchor.Name != t.EnvironmentID {
		return fmt.Errorf("the selected environment is no longer available")
	}
	return nil
}

func approveBusinessCall(c *gin.Context, s *appv1.AgentSession, claims mcp.EnvironmentGrantClaims, args json.RawMessage) (*appv1.ModificationRequest, bool) {
	if !modification.IsDirectTool(appv1.ToolName(claims.Tool)) {
		return nil, true
	}
	i, version, err := businessImpact(c.Request.Context(), s, claims, args)
	if err != nil {
		refuseDirectWrite(c, "cannot verify the AgentEnv target")
		return nil, false
	}
	req, ok := approveCall(c, s, i, version, args)
	if !ok || req == nil {
		return req, ok
	}
	current, rv, err := businessImpact(c.Request.Context(), s, claims, args)
	if err != nil || current.UID != i.UID || current.Namespace != i.Namespace || current.Name != i.Name || rv != version {
		refuseDirectWrite(c, "the AgentEnv target changed during approval")
		finishCall(c, req)
		return nil, false
	}
	return req, true
}

func businessAccess(ctx context.Context, user, namespace string) (bool, error) {
	attrs := sessionAuthorizerAttributes(user, constants.CreateVerb, namespace, "agentsessions", "")
	err := checkAuthorize(ctx, constants.LocalCluster, user, attrs)
	return err == nil, err
}
