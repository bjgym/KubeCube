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
	"net/http"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

var (
	changeApprovalPolicyCreateEvent = &audit.EventInfo{EventName: "ChangeApprovalPolicy.Create", Description: "ChangeApprovalPolicy.Create", ResourceType: "changeapprovalpolicy"}
	changeApprovalPolicyUpdateEvent = &audit.EventInfo{EventName: "ChangeApprovalPolicy.Update", Description: "ChangeApprovalPolicy.Update", ResourceType: "changeapprovalpolicy"}
	changeApprovalPolicyDeleteEvent = &audit.EventInfo{EventName: "ChangeApprovalPolicy.Delete", Description: "ChangeApprovalPolicy.Delete", ResourceType: "changeapprovalpolicy"}
)

// changeApprovalPolicyAudit is the structured audit record for the platform
// change-order approval singleton. The spec is configuration, not Secret
// content, and is recorded so a later reviewer can reconstruct what changed.
type changeApprovalPolicyAudit struct {
	Event     string                          `json:"event"`
	Actor     string                          `json:"actor,omitempty"`
	Outcome   string                          `json:"outcome,omitempty"`
	Reason    string                          `json:"reason,omitempty"`
	Policy    string                          `json:"policy,omitempty"`
	Namespace string                          `json:"namespace,omitempty"`
	UID       string                          `json:"uid,omitempty"`
	Spec      *appv1.ChangeApprovalPolicySpec `json:"spec,omitempty"`
}

// recordChangeApprovalPolicyAudit records both accepted and refused policy
// mutations. A refusal before a stored object exists still carries the
// requested spec when the caller supplied a readable one.
func recordChangeApprovalPolicyAudit(c *gin.Context, event *audit.EventInfo, caller, action, outcome, reason string, policy *appv1.ChangeApprovalPolicy) {
	if c == nil || event == nil {
		return
	}
	payload := changeApprovalPolicyAudit{Event: action, Actor: caller, Outcome: outcome, Reason: reason}
	name := ""
	if policy != nil {
		name = policy.Name
		payload.Policy = policy.Name
		payload.Namespace = policy.Namespace
		payload.UID = string(policy.UID)
		payload.Spec = policy.Spec.DeepCopy()
	}
	decision, result := "allow", "ok"
	if outcome == "refused" {
		decision, result = "deny", "refused"
	}
	audit.SetAuditInfo(c, event, name, payload)
	audit.SetChain(c, audit.Chain{Decision: decision, Result: result})
}

// changeApprovalPolicyView returns the singleton as stored, or the documented
// defaults when it has not been created yet. The default view keeps the API
// useful before an administrator edits anything.
func changeApprovalPolicyView() *appv1.ChangeApprovalPolicy {
	return &appv1.ChangeApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName},
		Spec: appv1.ChangeApprovalPolicySpec{RequiredApprovers: map[appv1.Environment]int{
			appv1.EnvironmentDev:     appv1.DefaultChangeApprovers(appv1.EnvironmentDev),
			appv1.EnvironmentStaging: appv1.DefaultChangeApprovers(appv1.EnvironmentStaging),
			appv1.EnvironmentProd:    appv1.DefaultChangeApprovers(appv1.EnvironmentProd),
		}},
	}
}

func (h *Handler) listChangeApprovalPolicies(c *gin.Context) {
	if _, ok := requireCaller(c); !ok {
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	policy := &appv1.ChangeApprovalPolicy{}
	if err := cli.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName}, policy); err != nil {
		if apierrors.IsNotFound(err) {
			policy = changeApprovalPolicyView()
			succeed(c, listResult{Total: 1, Items: []appv1.ChangeApprovalPolicy{*policy}})
			return
		}
		fail(c, http.StatusInternalServerError, "reading the change approval policy: %s", err.Error())
		return
	}
	succeed(c, listResult{Total: 1, Items: []appv1.ChangeApprovalPolicy{*policy}})
}

func (h *Handler) getChangeApprovalPolicy(c *gin.Context) {
	if _, ok := requireCaller(c); !ok {
		return
	}
	if name := c.Param("name"); name != "" && name != appv1.ChangeApprovalPolicyName {
		fail(c, http.StatusNotFound, "the change approval policy is a singleton named %q", appv1.ChangeApprovalPolicyName)
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	policy := &appv1.ChangeApprovalPolicy{}
	if err := cli.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName}, policy); err != nil {
		if apierrors.IsNotFound(err) {
			succeed(c, changeApprovalPolicyView())
			return
		}
		fail(c, http.StatusInternalServerError, "reading the change approval policy: %s", err.Error())
		return
	}
	succeed(c, policy)
}

// putChangeApprovalPolicy creates or updates the platform singleton. Only a
// platform administrator may write it; the count governs change requests only
// and never moves a permission or modification request's threshold.
func (h *Handler) putChangeApprovalPolicy(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	user := callerUser(c.Request.Context(), caller)
	if user == nil || !userv1.IsPlatformAdmin(user) {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused",
			"only a platform administrator may configure the change approval policy", nil)
		fail(c, http.StatusForbidden, "only a platform administrator may configure the change approval policy")
		return
	}
	if name := c.Param("name"); name != "" && name != appv1.ChangeApprovalPolicyName {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused",
			"the change approval policy is a singleton", nil)
		fail(c, http.StatusBadRequest, "the change approval policy is a singleton named %q", appv1.ChangeApprovalPolicyName)
		return
	}
	body := &struct {
		Spec *appv1.ChangeApprovalPolicySpec `json:"spec"`
	}{}
	if err := decodePolicyBody(c, body); err != nil {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused",
			"the policy body could not be read: "+err.Error(), nil)
		fail(c, http.StatusBadRequest, "the change approval policy could not be read: %s", err.Error())
		return
	}
	if body.Spec == nil {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused",
			"the policy body must carry a spec", nil)
		fail(c, http.StatusBadRequest, "the change approval policy body must carry a spec")
		return
	}
	candidate := &appv1.ChangeApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName},
		Spec:       *body.Spec,
	}
	if err := resourcegroup.ValidateChangeApprovalPolicy(candidate); err != nil {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused", err.Error(), candidate)
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	cli, err := pivot()
	if err != nil {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused", err.Error(), candidate)
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	existing := &appv1.ChangeApprovalPolicy{}
	key := types.NamespacedName{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName}
	if err := cli.Direct().Get(c.Request.Context(), key, existing); err != nil {
		if !apierrors.IsNotFound(err) {
			recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused", err.Error(), candidate)
			fail(c, http.StatusInternalServerError, "reading the change approval policy: %s", err.Error())
			return
		}
		if err := cli.Direct().Create(c.Request.Context(), candidate); err != nil {
			if apierrors.IsAlreadyExists(err) {
				recordChangeApprovalPolicyAudit(c, changeApprovalPolicyCreateEvent, caller, "create", "refused",
					"the change approval policy changed concurrently", candidate)
				fail(c, http.StatusConflict, "the change approval policy changed concurrently; refresh and try again")
				return
			}
			recordChangeApprovalPolicyAudit(c, changeApprovalPolicyCreateEvent, caller, "create", "refused", err.Error(), candidate)
			fail(c, http.StatusInternalServerError, "creating the change approval policy: %s", err.Error())
			return
		}
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyCreateEvent, caller, "create", "ok", "", candidate)
		succeed(c, candidate)
		return
	}
	existing.Spec = *body.Spec
	if err := resourcegroup.ValidateChangeApprovalPolicy(existing); err != nil {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused", err.Error(), existing)
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if err := cli.Direct().Update(c.Request.Context(), existing); err != nil {
		if apierrors.IsConflict(err) {
			recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused",
				"the change approval policy changed concurrently", existing)
			fail(c, http.StatusConflict, "the change approval policy changed concurrently; refresh and try again")
			return
		}
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "refused", err.Error(), existing)
		fail(c, http.StatusInternalServerError, "updating the change approval policy: %s", err.Error())
		return
	}
	recordChangeApprovalPolicyAudit(c, changeApprovalPolicyUpdateEvent, caller, "update", "ok", "", existing)
	succeed(c, existing)
}

func (h *Handler) deleteChangeApprovalPolicy(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	user := callerUser(c.Request.Context(), caller)
	if user == nil || !userv1.IsPlatformAdmin(user) {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyDeleteEvent, caller, "delete", "refused",
			"only a platform administrator may reset the change approval policy", nil)
		fail(c, http.StatusForbidden, "only a platform administrator may reset the change approval policy")
		return
	}
	if name := c.Param("name"); name != "" && name != appv1.ChangeApprovalPolicyName {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyDeleteEvent, caller, "delete", "refused",
			"the change approval policy is a singleton", nil)
		fail(c, http.StatusBadRequest, "the change approval policy is a singleton named %q", appv1.ChangeApprovalPolicyName)
		return
	}
	cli, err := pivot()
	if err != nil {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyDeleteEvent, caller, "delete", "refused", err.Error(), nil)
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	existing := &appv1.ChangeApprovalPolicy{}
	if err := cli.Direct().Get(c.Request.Context(), types.NamespacedName{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName}, existing); err != nil {
		if apierrors.IsNotFound(err) {
			recordChangeApprovalPolicyAudit(c, changeApprovalPolicyDeleteEvent, caller, "delete", "refused",
				"the change approval policy is not configured", nil)
			fail(c, http.StatusNotFound, "the change approval policy is not configured")
			return
		}
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyDeleteEvent, caller, "delete", "refused", err.Error(), existing)
		fail(c, http.StatusInternalServerError, "reading the change approval policy: %s", err.Error())
		return
	}
	if err := cli.Direct().Delete(c.Request.Context(), existing); err != nil {
		recordChangeApprovalPolicyAudit(c, changeApprovalPolicyDeleteEvent, caller, "delete", "refused", err.Error(), existing)
		fail(c, http.StatusInternalServerError, "deleting the change approval policy: %s", err.Error())
		return
	}
	recordChangeApprovalPolicyAudit(c, changeApprovalPolicyDeleteEvent, caller, "delete", "ok", "", existing)
	succeed(c, gin.H{"deleted": true, "name": existing.Name})
}
