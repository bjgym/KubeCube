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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// ModificationApprovalPolicy objects are administrator guardrails only.
// Session-scoped policies live on the AgentSession itself
// (spec.modificationApproval) and never appear in this collection.
func canManageModificationPolicy(user *userv1.User, policy *appv1.ModificationApprovalPolicy) bool {
	if user == nil || policy == nil {
		return false
	}
	switch policy.Spec.Scope {
	case appv1.ModificationPolicyScopeTenant:
		if policy.Spec.Tenant == "" {
			return false
		}
		for _, binding := range user.Spec.ScopeBindings {
			if binding.ScopeType == userv1.TenantScope && binding.ScopeName == policy.Spec.Tenant && binding.Role == constants.TenantAdmin {
				return true
			}
		}
	case appv1.ModificationPolicyScopeProject:
		if policy.Spec.Project == "" {
			return false
		}
		for _, binding := range user.Spec.ScopeBindings {
			if binding.ScopeType == userv1.ProjectScope && binding.ScopeName == policy.Spec.Project && binding.Role == constants.ProjectAdmin {
				return true
			}
		}
	case appv1.ModificationPolicyScopePlatform:
		return user.Status.PlatformAdmin
	}
	return false
}

// auditRefusedModificationPolicy records a guardrail request refused before or
// without a stored policy object (malformed body, duplicate name, immutable
// scope). Spec is included only when the caller supplied a readable one.
func auditRefusedModificationPolicy(c *gin.Context, caller string, event *audit.EventInfo, action, reason string, spec *appv1.ModificationApprovalPolicySpec) {
	policy := &appv1.ModificationApprovalPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: env.CubeNamespace()}}
	if spec != nil {
		policy.Spec = *spec
	}
	auditPolicyMutation(c, event, caller, action, "refused", reason, policy)
}

func (h *Handler) listModificationPolicies(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	user := callerUser(c.Request.Context(), caller)
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	list := &appv1.ModificationApprovalPolicyList{}
	if err := cli.Direct().List(c.Request.Context(), list, client.InNamespace(env.CubeNamespace())); err != nil {
		fail(c, http.StatusInternalServerError, "listing modification approval policies: %s", err.Error())
		return
	}
	items := make([]appv1.ModificationApprovalPolicy, 0, len(list.Items))
	for i := range list.Items {
		if canManageModificationPolicy(user, &list.Items[i]) {
			items = append(items, list.Items[i])
		}
	}
	succeed(c, listResult{Total: len(items), Items: items})
}

func (h *Handler) createModificationPolicy(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	user := callerUser(c.Request.Context(), caller)
	// Decode the policy spec with the same strict JSON discipline as a
	// modification submission: an unknown policy field is a refusal, not a
	// silently dropped restriction.
	body := &struct {
		Spec *appv1.ModificationApprovalPolicySpec `json:"spec"`
	}{}
	if err := decodePolicyBody(c, body); err != nil {
		fail(c, http.StatusBadRequest, "the policy could not be read: %s", err.Error())
		return
	}
	if body.Spec == nil {
		auditRefusedModificationPolicy(c, caller, audit.CreateModificationApprovalPolicy, "create", "the policy body must carry a spec", nil)
		fail(c, http.StatusBadRequest, "the policy body must carry a spec")
		return
	}
	if body.Spec.Scope == "session" {
		auditPolicyMutation(c, audit.CreateModificationApprovalPolicy, caller, "create", "refused",
			"session policies are configured on the AgentSession", &appv1.ModificationApprovalPolicy{Spec: *body.Spec})
		fail(c, http.StatusBadRequest, "session policies are configured on the AgentSession (spec.modificationApproval), not as standalone policies")
		return
	}
	policy := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: env.CubeNamespace()},
		Spec:       *body.Spec,
	}
	if err := modification.ValidatePolicy(policy); err != nil {
		auditPolicyMutation(c, audit.CreateModificationApprovalPolicy, caller, "create", "refused",
			err.Error(), policy)
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if !canManageModificationPolicy(user, policy) {
		auditPolicyMutation(c, audit.CreateModificationApprovalPolicy, caller, "create", "refused",
			"you may not manage a modification approval policy in this scope", policy)
		fail(c, http.StatusForbidden, "you may not manage a modification approval policy in this scope")
		return
	}
	policy.Name = modification.PolicyName(policy.Spec.Scope, modification.PolicyKey(policy))
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Create(c.Request.Context(), policy); err != nil {
		if apierrors.IsAlreadyExists(err) {
			auditPolicyMutation(c, audit.CreateModificationApprovalPolicy, caller, "create", "refused",
				"a policy for this scope already exists", policy)
			fail(c, http.StatusConflict, "a policy for this scope already exists; update it instead")
			return
		}
		fail(c, http.StatusInternalServerError, "creating the modification approval policy: %s", err.Error())
		return
	}
	auditPolicyMutation(c, audit.CreateModificationApprovalPolicy, caller, "create", "ok", "", policy)
	succeed(c, policy)
}

func (h *Handler) updateModificationPolicy(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	user := callerUser(c.Request.Context(), caller)
	name := c.Param("name")
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	existing := &appv1.ModificationApprovalPolicy{}
	if err := cli.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: env.CubeNamespace(), Name: name}, existing); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the modification approval policy was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "reading the modification approval policy: %s", err.Error())
		return
	}
	if existing.Spec.Scope == "session" {
		auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
			"session policies are configured on the AgentSession", existing)
		fail(c, http.StatusBadRequest, "session policies are configured on the AgentSession (spec.modificationApproval), not as standalone policies")
		return
	}
	if !canManageModificationPolicy(user, existing) {
		auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
			"you may not manage this modification approval policy", existing)
		fail(c, http.StatusForbidden, "you may not manage this modification approval policy")
		return
	}
	body := &struct {
		Spec *appv1.ModificationApprovalPolicySpec `json:"spec"`
	}{}
	if err := decodePolicyBody(c, body); err != nil {
		fail(c, http.StatusBadRequest, "the policy could not be read: %s", err.Error())
		return
	}
	if body.Spec == nil {
		auditRefusedModificationPolicy(c, caller, audit.UpdateModificationApprovalPolicy, "update", "the policy body must carry a spec", nil)
		fail(c, http.StatusBadRequest, "the policy body must carry a spec")
		return
	}
	updated := existing.DeepCopy()
	updated.Spec = *body.Spec
	if body.Spec.Scope == "session" {
		auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
			"session policies are configured on the AgentSession", updated)
		fail(c, http.StatusBadRequest, "session policies are configured on the AgentSession (spec.modificationApproval), not as standalone policies")
		return
	}
	if err := modification.ValidatePolicy(updated); err != nil {
		auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
			err.Error(), updated)
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if updated.Spec.Scope != existing.Spec.Scope || modification.PolicyKey(updated) != modification.PolicyKey(existing) {
		auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
			"a policy's scope and scope identity are immutable", updated)
		fail(c, http.StatusBadRequest, "a policy's scope and scope identity are immutable; delete and create another policy instead")
		return
	}
	if !canManageModificationPolicy(user, updated) {
		auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
			"you may not manage a modification approval policy in this scope", updated)
		fail(c, http.StatusForbidden, "you may not manage a modification approval policy in this scope")
		return
	}
	if err := cli.Direct().Update(c.Request.Context(), updated); err != nil {
		if apierrors.IsConflict(err) {
			auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
				"the policy changed concurrently", updated)
			fail(c, http.StatusConflict, "the policy changed concurrently; refresh and try again")
			return
		}
		fail(c, http.StatusInternalServerError, "updating the modification approval policy: %s", err.Error())
		return
	}
	auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "ok", "", updated)
	succeed(c, updated)
}

func (h *Handler) deleteModificationPolicy(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	user := callerUser(c.Request.Context(), caller)
	name := c.Param("name")
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	existing := &appv1.ModificationApprovalPolicy{}
	if err := cli.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: env.CubeNamespace(), Name: name}, existing); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the modification approval policy was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "reading the modification approval policy: %s", err.Error())
		return
	}
	if existing.Spec.Scope == "session" {
		auditPolicyMutation(c, audit.DeleteModificationApprovalPolicy, caller, "delete", "refused",
			"session policies are configured on the AgentSession", existing)
		fail(c, http.StatusBadRequest, "session policies are configured on the AgentSession (spec.modificationApproval), not as standalone policies")
		return
	}
	if !canManageModificationPolicy(user, existing) {
		auditPolicyMutation(c, audit.DeleteModificationApprovalPolicy, caller, "delete", "refused",
			"you may not manage this modification approval policy", existing)
		fail(c, http.StatusForbidden, "you may not manage this modification approval policy")
		return
	}
	if err := cli.Direct().Delete(c.Request.Context(), existing); err != nil {
		fail(c, http.StatusInternalServerError, "deleting the modification approval policy: %s", err.Error())
		return
	}
	auditPolicyMutation(c, audit.DeleteModificationApprovalPolicy, caller, "delete", "ok", "", existing)
	succeed(c, gin.H{"deleted": true, "name": existing.Name})
}

func decodePolicyBody(c *gin.Context, into interface{}) error {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxModificationBodyBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxModificationBodyBytes {
		return fmt.Errorf("the policy body is larger than %d bytes", maxModificationBodyBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("the body carries more than one JSON value")
	}
	return nil
}
