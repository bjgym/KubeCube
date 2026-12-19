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

package agent

import (
	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/permission"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

// operationAuditDetails is the extra authorization context recorded in the
// audit chain beside the decision itself. It is small and JSON-safe: it names
// the operation checked and, for a refusal a caller can act on, whether asking
// for more scope is the expected next step.
type operationAuditDetails struct {
	Operation string `json:"operation,omitempty"`
	Hint      bool   `json:"hint,omitempty"`
}

// auditTargetOf converts the authorization target into the audit chain target.
//
// The cluster is the member the session acts in rather than a pivot-side
// storage address. A zero target names nothing and adds no Target rather than
// an object whose every field is empty.
func auditTargetOf(cluster string, target permission.Target) *auditutils.Target {
	out := &auditutils.Target{
		Cluster:         cluster,
		APIVersion:      target.GVK.GroupVersion().String(),
		Kind:            target.GVK.Kind,
		Namespace:       target.Namespace,
		Name:            target.Name,
		UID:             target.UID,
		ResourceVersion: target.ResourceVersion,
	}
	if out.APIVersion == "" && out.Kind == "" && out.Namespace == "" && out.Name == "" && out.UID == "" {
		return nil
	}
	return out
}

// sessionClusterOf reads the member cluster the session acts in. The session
// middleware stores it on the context; a test that only places the session
// object still resolves it from the session's group reference.
func sessionClusterOf(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if cluster := c.GetString(agentmw.ContextAgentSessionCluster); cluster != "" {
		return cluster
	}
	if session, ok := agentSessionOf(c); ok {
		return session.Spec.GroupRef.Cluster
	}
	return ""
}

// attachDecisionAudit records which authorization answered for one operation,
// the grant it matched and the target it was asked about. It runs for allow
// and refusal alike, so the AgentTool.Call record carries the chain even when
// the call is refused.
func attachDecisionAudit(c *gin.Context, tool appv1.ToolName, operation appv1.PermissionOperation, target *auditutils.Target, decision permission.Decision) {
	if c == nil {
		return
	}
	chain := auditutils.Chain{
		Cluster:         sessionClusterOf(c),
		PermissionUID:   decision.GrantUID,
		PermissionGrant: decision.Grant,
		Target:          target,
	}
	if tool != "" {
		chain.Tool = string(tool)
	}
	// A handler that already attached structured details keeps them: the
	// decision's operation and hint are added only when nothing else owns the
	// Details field.
	if auditutils.ChainFrom(c).Details == nil {
		chain.Details = operationAuditDetails{Operation: string(operation), Hint: decision.Hint}
	}
	auditutils.SetChain(c, chain)
}

// attachOperationAudit attaches the chain for one operation decided by
// permission.Set.DecideOperation. The route's tool is the one that carries the
// operation, so a direct apply, delete or exec record is filterable by the tool
// an MCP client actually called.
func attachOperationAudit(c *gin.Context, operation appv1.PermissionOperation, target permission.Target, decision permission.Decision) {
	tool, ok := toolForOperation(operation)
	if !ok {
		return
	}
	attachDecisionAudit(c, tool, operation, auditTargetOf(sessionClusterOf(c), target), decision)
}

// attachListAudit attaches a coarse target for a list operation: the listing
// spans every object of one kind in one namespace, so no single object UID
// describes it. The grant that matched the first reachable object (or the
// first refusal when none was reachable) is still recorded, so a reader can
// tell which authorization filtered the list without object content entering
// the audit record.
func attachListAudit(c *gin.Context, operation appv1.PermissionOperation, namespace string, gvk schema.GroupVersionKind, decision permission.Decision) {
	tool, ok := toolForOperation(operation)
	if !ok {
		return
	}
	attachDecisionAudit(c, tool, operation, &auditutils.Target{
		Cluster:    sessionClusterOf(c),
		APIVersion: gvk.GroupVersion().String(),
		Kind:       gvk.Kind,
		Namespace:  namespace,
	}, decision)
}

// attachRefusalTarget records the exact (or, for a list, kind-level) target a
// refusal named before any authorization decision ran, such as the rule that
// Secret content is never readable or writable through the agent surface.
func attachRefusalTarget(c *gin.Context, gvk schema.GroupVersionKind, namespace, name string) {
	target := auditTargetOf(sessionClusterOf(c), permission.Target{
		Namespace: namespace,
		GVK:       gvk,
		Name:      name,
	})
	if target == nil {
		return
	}
	auditutils.SetChain(c, auditutils.Chain{Target: target})
}
