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
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"sort"

	"github.com/gin-gonic/gin"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// CI can act on other owners' resources. Resolve the administrator binding
// against the live tenant/project, never a name supplied as a tool argument.
func checkGatewayOwner(ctx context.Context, user string, gateway *appv1.AgentEnvGateway, target *controlPlaneTarget) error {
	if target.tenant == "" || user == "" {
		return fmt.Errorf("the AgentEnv gateway needs a known tenant and owner")
	}
	if gateway.Scope != "ci" {
		return nil
	}
	cli, err := pivot()
	if err != nil {
		return err
	}
	owner := &userv1.User{}
	if err := cli.Direct().Get(ctx, clientKey("", user), owner); err != nil {
		return fmt.Errorf("reading the CI session owner: %w", err)
	}
	location := modificationTargetScope{Tenant: target.tenant}
	if target.kind == appv1.SessionScopeKindProject {
		location.Project = target.name
	}
	if !userv1.IsPlatformAdmin(owner) && !governsModificationTarget(owner, location) {
		return fmt.Errorf("CI gateway access requires an administrator of this tenant or project")
	}
	return nil
}

// gatewayGrant uses the live namespace set resolved by AgentAuth. AgentEnv
// checks every target against this signed boundary, including lookups by id.
func gatewayGrant(c *gin.Context, session *appv1.AgentSession, tool string, raw json.RawMessage) (mcp.EnvironmentGrantClaims, bool) {
	var claims mcp.EnvironmentGrantClaims
	spec := &session.Spec
	gateway := spec.AgentEnvGateway
	access, fixed := "user", ""
	if gateway != nil {
		if err := mcp.ValidateGatewaySpec(spec); err != nil || !mcp.AgentEnvGatewayAllows(gateway, tool) {
			fail(c, http.StatusForbidden, "this session does not grant the AgentEnv gateway tool %s", tool)
			return claims, false
		}
		access, fixed = gateway.Scope, gateway.EnvironmentID
	} else if !slices.ContainsFunc(mcp.EffectiveBusinessTools(spec), func(t mcp.Tool) bool { return t.Name == tool }) {
		fail(c, http.StatusForbidden, "the session does not grant this operation")
		return claims, false
	}
	ctx := c.Request.Context()
	facts, err := scope.FactsOf(session)
	set, ok := permission.ResolverFrom(ctx).(permission.Set)
	if err != nil || !ok || !set.ControlPlaneScope() || !set.Scope.Equal(facts.Scope) {
		fail(c, http.StatusForbidden, "the AgentEnv session has no live tenant or project boundary")
		return claims, false
	}
	target, ok := resolveControlPlaneTarget(c, spec.Scope)
	if !ok {
		return claims, false
	}
	if target.namespace != session.Namespace || target.uid != spec.Scope.Ref.UID {
		fail(c, http.StatusForbidden, "the AgentEnv session no longer belongs to the selected scope")
		return claims, false
	}
	if !authorizeNow(c, constants.LocalCluster, spec.Owner.User, constants.CreateVerb, target.namespace, "agentsessions", "") {
		return claims, false
	}
	if gateway != nil {
		if err := checkGatewayOwner(ctx, spec.Owner.User, gateway, target); err != nil {
			fail(c, http.StatusForbidden, "%s", err.Error())
			return claims, false
		}
	}
	cluster := spec.Scope.Ref.Cluster
	if _, grain := multicluster.NamespaceGrainOf(cluster); grain {
		fail(c, http.StatusForbidden, "the AgentEnv gateway requires a cluster-grain member")
		return claims, false
	}
	namespaces := set.ScopeNamespaces()
	sort.Strings(namespaces)
	var groupUID string
	claimsProject := ""
	verified := false
	if target.kind == appv1.SessionScopeKindProject {
		claimsProject = target.name
	}
	if tool == "env_create" || tool == "app_env_create" {
		// Only the authorized destination is delegated for provisioning.
		ns, gid, err := gatewayCreationNamespace(ctx, session, tool, raw, namespaces)
		if err != nil {
			fail(c, http.StatusForbidden, "%s", err.Error())
			return claims, false
		}
		namespaces = []string{ns}
		groupUID = gid
		if gateway == nil {
			// AgentEnv cannot read Namespaces in local mode. Verify the real
			// destination ownership here and sign those live values; the old
			// Gateway path keeps its existing behavior.
			actual, err := memberScope(ctx, cluster, ns)
			if err != nil {
				fail(c, http.StatusForbidden, "the creation namespace ownership could not be verified: %s", err.Error())
				return claims, false
			}
			if actual.PlatformOwned || actual.Tenant == "" || actual.Tenant != target.tenant ||
				(target.kind == appv1.SessionScopeKindProject && actual.Project != target.name) {
				fail(c, http.StatusForbidden, "the creation namespace is outside the session's tenant or project")
				return claims, false
			}
			claimsProject, verified = actual.Project, true
		}
	}
	claims = mcp.EnvironmentGrantClaims{
		Tool: tool, Capability: mcp.AgentEnvGatewayCapability, GatewayScope: access,
		EnvironmentID: fixed, GroupUID: groupUID, Tenant: target.tenant, Project: claimsProject, PlacementVerified: verified,
		Cluster: cluster, Namespaces: namespaces,
	}
	if gateway == nil && spec.Selection != nil && spec.Selection.Mode == appv1.SessionSelectionModeExplicit {
		var anchor *appv1.TargetObject
		for j := range spec.Selection.Resources {
			obj := &spec.Selection.Resources[j]
			if obj.Kind != "AgentEnvironment" {
				continue
			}
			if anchor != nil || obj.UID == "" || obj.Namespace == "" || obj.APIVersion != appv1.GroupVersion.String() {
				fail(c, 403, "select one pinned environment")
				return claims, false
			}
			anchor = obj
		}
		if anchor == nil {
			// An explicit selection with only Kubernetes objects and no
			// AgentEnvironment keeps the owner's user tools. It must not
			// reach here for a malformed or ambiguous environment pin: the
			// loop above already refused those instead of degrading them.
			return claims, true
		}
		claims.GatewayScope, claims.EnvironmentID = "env", anchor.Name
		t, err := gatewayTarget(ctx, claims, raw)
		if err != nil || t.AnchorUID != anchor.UID || t.Namespace != anchor.Namespace {
			fail(c, 403, "the selected environment is no longer available")
			return claims, false
		}
		claims.Namespaces = []string{anchor.Namespace}
	}
	return claims, true
}

func gatewayCreationNamespace(ctx context.Context, session *appv1.AgentSession, tool string, raw json.RawMessage, allowed []string) (string, string, error) {
	var args struct {
		Cluster        string `json:"cluster"`
		Namespace      string `json:"namespace"`
		GroupName      string `json:"group_name"`
		GroupNamespace string `json:"group_namespace"`
		GroupUID       string `json:"group_uid"`
	}
	if err := json.Unmarshal(raw, &args); err != nil || args.Cluster != session.Spec.Scope.Ref.Cluster {
		return "", "", fmt.Errorf("creation must target the session cluster")
	}
	owner := session.Spec.Owner.User
	var groupUID string
	if tool == "env_create" && (args.GroupUID != "" || args.GroupName != "" || args.GroupNamespace != "") {
		group, err := resourceGroupOf(ctx, args.GroupNamespace, args.GroupName)
		if err != nil || group == nil || group.Spec.Cluster != args.Cluster || args.GroupUID == "" || string(group.UID) != args.GroupUID {
			return "", "", fmt.Errorf("the requested resource group identity could not be verified")
		}
		ns, err := agentgrain.TargetNamespaceOfGroup(group)
		if err != nil || ns == "" || agentgrain.IsGrainGroup(group) || (args.Namespace != "" && args.Namespace != ns) {
			return "", "", fmt.Errorf("the resource group is outside the requested namespace")
		}
		if err := checkAuthorize(ctx, args.Cluster, owner, sessionAuthorizerAttributes(owner, constants.UpdateVerb, ns, "resourcegroups", "")); err != nil {
			return "", "", fmt.Errorf("the session owner cannot bind a resource group in the requested namespace")
		}
		args.Namespace = ns
		groupUID = string(group.UID)
	}
	i := sort.SearchStrings(allowed, args.Namespace)
	if args.Namespace == "" || i >= len(allowed) || allowed[i] != args.Namespace {
		return "", "", fmt.Errorf("the deployment namespace is outside the session")
	}
	canCreate, err := authorizeModificationRBAC(ctx, args.Cluster, owner, constants.CreateVerb, "apps", "v1", "deployments", "", args.Namespace)
	if err != nil || !canCreate {
		return "", "", fmt.Errorf("the session owner cannot create deployments in this namespace")
	}
	return args.Namespace, groupUID, nil
}

func gatewayStillAllowed(ctx context.Context, previous, live *appv1.AgentSession, tool string) string {
	if !reflect.DeepEqual(previous.Spec, live.Spec) || !(mcp.AgentEnvGatewayAllows(live.Spec.AgentEnvGateway, tool) || businessAllows(&live.Spec, tool)) {
		return "the gateway session permissions changed during execution"
	}
	allowed, err := permissionRequestNamespaces(ctx, live)
	if err != nil {
		return "the gateway session scope is no longer readable"
	}
	set, ok := permission.ResolverFrom(ctx).(permission.Set)
	if !ok {
		return "the gateway session boundary is unavailable"
	}
	for _, namespace := range set.ScopeNamespaces() {
		if !allowed[namespace] {
			return "the gateway session namespace boundary changed during execution"
		}
	}
	return ""
}

// AgentEnv names each anchor after its environment ID. Pin the exact namespace
// and UID before asking for approval. AgentEnv still enforces caller ownership.
func gatewayTarget(ctx context.Context, claims mcp.EnvironmentGrantClaims, raw json.RawMessage) (mcp.EnvironmentTarget, error) {
	var args struct {
		ID string `json:"env_id"`
	}
	var target mcp.EnvironmentTarget
	if err := json.Unmarshal(raw, &args); err != nil {
		return target, err
	}
	if claims.GatewayScope == "env" {
		if args.ID != "" {
			return target, fmt.Errorf("a fixed environment cannot be overridden")
		}
		args.ID = claims.EnvironmentID
	}
	if args.ID == "" {
		return target, fmt.Errorf("an environment ID is required")
	}
	cli, err := platformMemberClient(claims.Cluster)
	if err != nil {
		return target, err
	}
	list := &appv1.AgentEnvironmentList{}
	if err := cli.List(ctx, list, client.MatchingFields{"metadata.name": args.ID}); err != nil {
		return target, err
	}
	for i := range list.Items {
		obj := &list.Items[i]
		if obj.Name != args.ID || obj.Spec.EnvironmentID != args.ID || obj.DeletionTimestamp != nil || obj.UID == "" {
			continue
		}
		idx := sort.SearchStrings(claims.Namespaces, obj.Namespace)
		if idx >= len(claims.Namespaces) || claims.Namespaces[idx] != obj.Namespace {
			continue
		}
		if target.AnchorUID != "" {
			return target, fmt.Errorf("ambiguous environment ID")
		}
		target = mcp.EnvironmentTarget{Name: obj.Name, Namespace: obj.Namespace, AnchorUID: string(obj.UID), ResourceVersion: obj.ResourceVersion, EnvironmentID: args.ID}
	}
	if target.AnchorUID == "" {
		return target, fmt.Errorf("no live environment in the session scope")
	}
	return target, nil
}

func businessAllows(spec *appv1.AgentSessionSpec, name string) bool {
	if spec.AgentEnvGateway != nil || spec.Scope == nil || spec.Scope.Kind == appv1.SessionScopeKindResourceGroup {
		return false
	}
	if sel := spec.Selection; sel != nil && sel.Mode == appv1.SessionSelectionModeDynamic {
		return false
	}
	for _, t := range mcp.BusinessTools(spec) {
		if t.Name == name {
			return true
		}
	}
	return false
}
