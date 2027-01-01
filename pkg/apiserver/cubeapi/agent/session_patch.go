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
	"encoding/json"
	"io"
	"net/http"
	"reflect"

	jsonpatch "github.com/evanphx/json-patch"
	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	webhookagent "github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
	permscope "github.com/kubecube-io/kubecube/pkg/permission/scope"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// patchAgentSession edits the parts of a session its owner may change.
//
// The scope identity, the legacy group reference, the owner and the session
// metadata are immutable: changing them would be a new authorization decision
// rather than an edit. The resource range, capabilities, tools, sandbox and
// approval rules may be changed. Ordinary scoped sessions pick up both
// additions and removals on the next discovery or call.
//
// The approval block is an authorization policy: changing it needs the session
// owner's own identity plus the create/patch permission the session surface
// already requires, and a namespace-grain workspace has no modification
// requests to approve at all.
func (h *Handler) patchAgentSession(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	session, addr, found := getSessionObject(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	cluster, err := sessionCluster(session)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	if !authorizeNow(c, cluster, user, constants.PatchVerb, addr.MemberNamespace, "agentsessions", "") {
		return
	}

	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		fail(c, http.StatusBadRequest, "the patch could not be read: %s", err.Error())
		return
	}
	if len(body) == 0 {
		fail(c, http.StatusBadRequest, "the patch is empty")
		return
	}
	patched, err := applySessionMergePatch(session, body)
	if err != nil {
		fail(c, http.StatusBadRequest, "the patch could not be applied: %s", err.Error())
		return
	}

	if session.WantsSandbox() != patched.WantsSandbox() {
		fail(c, http.StatusConflict, "rebuild the session to change sandbox isolation")
		return
	}
	if session.WantsSandbox() && user != session.Spec.Owner.User {
		fail(c, http.StatusForbidden, "only the owner can edit sandbox access")
		return
	}
	if err := mcp.ConfigureSandbox(&patched.Spec); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if err := checkSessionPatchImmutability(session, patched); err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	// Metadata and status are platform-owned; a PATCH must not become a second
	// way to write them.
	patched.ObjectMeta = *session.ObjectMeta.DeepCopy()
	patched.Status = session.Status
	patched.Spec.Owner.User = session.Spec.Owner.User
	patched.Spec.GroupRef = session.Spec.GroupRef
	patched.Spec.Scope = session.Spec.Scope.DeepCopy()
	if !reflect.DeepEqual(session.Spec.TTL, patched.Spec.TTL) {
		delete(patched.Annotations, aiTTLAnnotation)
	}
	// The approval block is an authorization policy: editing it is an owner act
	// on a surface that already requires the create/patch permission, and a
	// namespace-grain workspace has no modification requests to approve. Clearing
	// it is an explicit `approval: null`, which restores the platform default.
	if !reflect.DeepEqual(session.Spec.Permissions, patched.Spec.Permissions) && session.Spec.Owner.User != user {
		fail(c, http.StatusForbidden, "only the session owner may change its permissions")
		return
	}
	approvalChanged := !reflect.DeepEqual(session.Spec.Approval, patched.Spec.Approval)
	if approvalChanged {
		if addr.Grain {
			fail(c, http.StatusForbidden, "namespace-grain workspaces do not support session approval policies")
			return
		}
		if session.Spec.Owner.User != user {
			fail(c, http.StatusForbidden, "only the session owner may change this session's approval policy")
			return
		}
		// A change is audited on the events the create path emits; the outcome
		// follows the response code, so a refusal cannot read as a success.
		defer func() {
			event, action := approvalMutation(session.Spec.Approval, patched.Spec.Approval)
			outcome, reason := "ok", ""
			if c.Writer.Status() >= http.StatusBadRequest {
				outcome, reason = "refused", http.StatusText(c.Writer.Status())
			}
			auditSessionApprovalMutation(c, event, user, action, outcome, reason, session, patched.Spec.Approval)
		}()
	}

	// A merge patch preserves every omitted permission field. An explicit
	// empty additions or restrictions list clears that list, while an explicit
	// empty operations table must stay present: nil means the legacy behavior
	// and [] means deny every operation.
	normalizeSessionPermissions(patched.Spec.Permissions)
	if !validateSessionObjects(c, patched) {
		return
	}

	if err := validateScopedSessionFields(&patched.Spec); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	sandbox := patched.WantsSandbox()
	patched.Spec.Sandbox.Enabled = &sandbox

	effective, _ := patched.EffectiveScope()
	if effective.Kind != appv1.SessionScopeKindResourceGroup &&
		(sandbox || patched.Spec.Sandbox.TTL != nil) {
		fail(c, http.StatusBadRequest, "tenant and project sessions have no sandbox")
		return
	}
	if addr.Grain {
		if sandbox {
			fail(c, http.StatusBadRequest, "namespace-grain workspaces support readonly sessions only")
			return
		}
		if disallowed := agentgrain.GrainDisallowedTools(patched.Spec.Tools); len(disallowed) > 0 {
			fail(c, http.StatusBadRequest, "namespace-grain sessions support readonly tools only")
			return
		}
	}
	if err := validateTools(patched.Spec.Tools); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	var groupMax *metav1.Duration
	if effective.Kind == appv1.SessionScopeKindResourceGroup {
		group, err := GroupOfSession(c.Request.Context(), patched)
		if err != nil {
			fail(c, http.StatusBadGateway, "reading the session's group: %s", err.Error())
			return
		}
		if group != nil {
			groupMax = group.Spec.Agent.MaxSessionTTL
		}
	}
	if err := permission.ValidateSessionTTL(patched.Spec.TTL, groupMax); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if err := permission.ValidateSandboxTTL(patched.Spec.Sandbox.TTL, groupMax); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Update(c.Request.Context(), patched); err != nil {
		if apierrors.IsConflict(err) {
			fail(c, http.StatusConflict, "the session changed concurrently; refresh and retry")
			return
		}
		fail(c, http.StatusInternalServerError, "updating the session: %s", err.Error())
		return
	}
	presentSession(addr, patched)
	succeed(c, gin.H{"session": patched})
}

// normalizeSessionPermissions keeps the two empty-list meanings apart. A nil
// operations pointer keeps the legacy behavior; an explicit empty operations
// table denies every operation and must survive serialization as an empty
// array. Explicit empty additions and restrictions clear those lists.
func normalizeSessionPermissions(permissions *appv1.SessionPermissions) {
	if permissions == nil {
		return
	}
	if permissions.Operations != nil && len(*permissions.Operations) == 0 {
		empty := make([]appv1.SessionKindPermission, 0)
		permissions.Operations = &empty
	}
	if len(permissions.Additions) == 0 {
		permissions.Additions = nil
	}
	if len(permissions.Restrictions) == 0 {
		permissions.Restrictions = nil
	}
}

// approvalMutation names the event and action a PATCH performs on the unified
// approval block, using the create/update/delete vocabulary the create path
// already emits.
func approvalMutation(previous, next *appv1.SessionApproval) (*auditutils.EventInfo, string) {
	switch {
	case next == nil:
		return auditutils.DeleteAgentSessionModificationApproval, "delete"
	case previous == nil:
		return auditutils.CreateAgentSessionModificationApproval, "create"
	default:
		return auditutils.UpdateAgentSessionModificationApproval, "update"
	}
}

// applySessionMergePatch applies a JSON merge patch to one session's stored
// object. The result is decoded back into the typed object before any check, so
// every validation sees the object the API server would receive.
func applySessionMergePatch(session *appv1.AgentSession, body []byte) (*appv1.AgentSession, error) {
	original, err := json.Marshal(session)
	if err != nil {
		return nil, err
	}
	merged, err := jsonpatch.MergePatch(original, body)
	if err != nil {
		return nil, err
	}
	patched := &appv1.AgentSession{}
	if err := json.Unmarshal(merged, patched); err != nil {
		return nil, err
	}
	return patched, nil
}

// checkSessionPatchImmutability refuses an edit that moves the session to
// another scope, owner or group. The UID is the identity; a name reused by a
// new object does not inherit a session.
func checkSessionPatchImmutability(current, patched *appv1.AgentSession) error {
	if current == nil || patched == nil {
		return errString("the session could not be compared with its patch")
	}
	if !reflect.DeepEqual(current.Spec.AgentEnvGateway, patched.Spec.AgentEnvGateway) {
		return errString("rebuild the session to change AgentEnv gateway access")
	}
	oldScope, oldExplicit := current.EffectiveScope()
	newScope, newExplicit := patched.EffectiveScope()
	if err := mcp.ValidateFixedEnvironmentUpdate(current, patched); err != nil {
		return err
	}
	if patched.Spec.Owner.User != current.Spec.Owner.User {
		return errString("a session's owner cannot change; open a new session for another owner")
	}
	if patched.Spec.GroupRef != current.Spec.GroupRef {
		return errString("a session's group reference cannot change")
	}
	if oldExplicit != newExplicit {
		return errString("a session cannot gain or lose an explicit scope")
	}
	if oldScope.Kind != newScope.Kind || oldScope.Ref.UID != newScope.Ref.UID {
		return errString("a session's scope cannot change; open a new session for another scope")
	}
	return nil
}

// Check the live target before persisting or previewing an object rule.
// A restriction needs no grant. An addition also requires delegable access.
func validateSessionObjects(c *gin.Context, s *appv1.AgentSession) bool {
	p := s.Spec.Permissions
	if p == nil {
		return true
	}
	if err := webhookagent.ValidateSessionPermissions(s, p); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return false
	}
	ctx := c.Request.Context()
	scope, _ := s.EffectiveScope()
	for _, rules := range [][]appv1.SessionObjectPermission{p.Additions, p.Restrictions} {
		for _, r := range rules {
			t := r.Target
			boundary, err := memberScope(ctx, r.Cluster, t.Namespace)
			inside := false
			switch scope.Kind {
			case appv1.SessionScopeKindProject:
				inside = boundary.Project == scope.Ref.Name
			case appv1.SessionScopeKindTenant:
				inside = boundary.Tenant == scope.Ref.Name
			case appv1.SessionScopeKindResourceGroup:
				base, e := memberScope(ctx, r.Cluster, scope.Ref.Namespace)
				inside = e == nil && sameModificationBoundary(base, boundary) == nil
			}
			if err != nil || !inside || boundary.PlatformOwned || r.Cluster != scope.Ref.Cluster {
				fail(c, http.StatusForbidden, "object permission outside session scope")
				return false
			}
			access, err := memberAccessForRead(r.Cluster, s.Spec.Owner.User, string(s.UID))
			if err != nil {
				fail(c, http.StatusForbidden, "cannot verify the object permission")
				return false
			}
			gvk, gvr, err := access.resolve(t.APIVersion, t.Kind)
			if err != nil || gvk.Kind != t.Kind {
				fail(c, http.StatusBadRequest, "unknown object permission type")
				return false
			}
			o, err := access.dynamic.Resource(gvr).Namespace(t.Namespace).Get(ctx, t.Name, metav1.GetOptions{})
			if err != nil || string(o.GetUID()) != t.UID {
				fail(c, http.StatusConflict, "the selected object is no longer available or its UID changed")
				return false
			}
			for _, op := range r.Operations {
				_, added := permscope.SessionOperationAllowed(p, r.Cluster, gvk.Group, t.Kind, t.Namespace, t.Name, t.UID, op)
				if added && !permission.CanDelegateSessionObject(ctx, s.Spec.Owner.User, r.Cluster, t.Namespace, gvk, t.Name, op) {
					fail(c, http.StatusForbidden, "the owner may not delegate this operation")
					return false
				}
			}
		}
	}
	return true
}
