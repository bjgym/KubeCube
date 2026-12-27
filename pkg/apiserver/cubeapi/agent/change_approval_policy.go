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
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// changeApprovalPolicyView is the singleton platform change-order approval
// policy together with what is effective right now. A missing policy keeps the
// platform defaults instead of making every change order unapprovable.
type changeApprovalPolicyView struct {
	Policy    *appv1.ChangeApprovalPolicy `json:"policy,omitempty"`
	Effective appv1.ChangeApprovalCounts  `json:"effective"`
	Editable  bool                        `json:"editable"`
}

func loadChangeApprovalPolicy(ctx context.Context) (*appv1.ChangeApprovalPolicy, appv1.ChangeApprovalCounts, error) {
	effective := resourcegroup.DefaultChangeApprovalCounts()
	cli, err := pivot()
	if err != nil {
		return nil, effective, err
	}
	policy := &appv1.ChangeApprovalPolicy{}
	err = cli.Direct().Get(ctx, types.NamespacedName{
		Namespace: env.CubeNamespace(),
		Name:      resourcegroup.ChangeApprovalPolicyName,
	}, policy)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, effective, nil
		}
		return nil, effective, err
	}
	if err := resourcegroup.ValidateChangeApprovalCounts(policy.Spec.RequiredApprovers); err != nil {
		return policy, effective, nil
	}
	return policy, policy.Spec.RequiredApprovers, nil
}

func changeApprovalCounts(ctx context.Context) (appv1.ChangeApprovalCounts, error) {
	_, effective, err := loadChangeApprovalPolicy(ctx)
	return effective, err
}

// getChangeApprovalPolicy answers the platform change-order threshold. Any
// authenticated caller can read the effective numbers; only a platform
// administrator sees editable=true and may save them.
func (h *Handler) getChangeApprovalPolicy(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	policy, effective, err := loadChangeApprovalPolicy(c.Request.Context())
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the change approval policy: %s", err.Error())
		return
	}
	user := callerUser(c.Request.Context(), caller)
	editable := user != nil && user.Status.PlatformAdmin
	succeed(c, changeApprovalPolicyView{Policy: policy, Effective: effective, Editable: editable})
}

type changeApprovalPolicyAudit struct {
	Event     string                          `json:"event"`
	Actor     string                          `json:"actor,omitempty"`
	Name      string                          `json:"name,omitempty"`
	Namespace string                          `json:"namespace,omitempty"`
	UID       string                          `json:"uid,omitempty"`
	Spec      *appv1.ChangeApprovalPolicySpec `json:"spec,omitempty"`
	Outcome   string                          `json:"outcome,omitempty"`
	Reason    string                          `json:"reason,omitempty"`
}

func auditChangeApprovalPolicyMutation(c *gin.Context, caller, action, outcome, reason string, policy *appv1.ChangeApprovalPolicy, spec *appv1.ChangeApprovalPolicySpec) {
	if c == nil {
		return
	}
	payload := changeApprovalPolicyAudit{Event: action, Actor: caller, Outcome: outcome, Reason: reason}
	name := ""
	if policy != nil {
		name = policy.Name
		payload.Name = policy.Name
		payload.Namespace = policy.Namespace
		payload.UID = string(policy.UID)
		copied := policy.Spec.DeepCopy()
		payload.Spec = copied
	} else if spec != nil {
		payload.Spec = spec.DeepCopy()
	}
	decision, result := "allow", "ok"
	if outcome == "refused" {
		decision, result = "deny", "refused"
	}
	auditutils.SetAuditInfo(c, auditutils.UpdateChangeApprovalPolicy, name, payload)
	auditutils.SetChain(c, auditutils.Chain{Decision: decision, Result: result})
}

// updateChangeApprovalPolicy upserts the platform singleton. Only a platform
// administrator may change it: it is the platform-level approval rule for
// change orders, not a tenant or project setting.
func (h *Handler) updateChangeApprovalPolicy(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	user := callerUser(ctx, caller)
	if user == nil || !user.Status.PlatformAdmin {
		auditChangeApprovalPolicyMutation(c, caller, "update", "refused",
			"only a platform administrator may configure the platform change approval policy", nil, nil)
		fail(c, http.StatusForbidden, "only a platform administrator may configure the platform change approval policy")
		return
	}
	body := &struct {
		Spec *appv1.ChangeApprovalPolicySpec `json:"spec"`
	}{}
	if err := decodePolicyBody(c, body); err != nil {
		fail(c, http.StatusBadRequest, "the change approval policy could not be read: %s", err.Error())
		return
	}
	if body.Spec == nil {
		auditChangeApprovalPolicyMutation(c, caller, "update", "refused", "the policy body must carry a spec", nil, nil)
		fail(c, http.StatusBadRequest, "the policy body must carry a spec")
		return
	}
	if err := resourcegroup.ValidateChangeApprovalCounts(body.Spec.RequiredApprovers); err != nil {
		auditChangeApprovalPolicyMutation(c, caller, "update", "refused", err.Error(), nil, body.Spec)
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	policy := &appv1.ChangeApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: env.CubeNamespace(),
			Name:      resourcegroup.ChangeApprovalPolicyName,
		},
		Spec: *body.Spec,
	}
	existing := &appv1.ChangeApprovalPolicy{}
	err = cli.Direct().Get(ctx, types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}, existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := cli.Direct().Create(ctx, policy); err != nil {
			fail(c, http.StatusInternalServerError, "creating the change approval policy: %s", err.Error())
			return
		}
	case err != nil:
		fail(c, http.StatusInternalServerError, "reading the change approval policy: %s", err.Error())
		return
	default:
		existing.Spec = policy.Spec
		if err := cli.Direct().Update(ctx, existing); err != nil {
			if apierrors.IsConflict(err) {
				auditChangeApprovalPolicyMutation(c, caller, "update", "refused",
					"the policy changed concurrently", existing, body.Spec)
				fail(c, http.StatusConflict, "the policy changed concurrently; refresh and try again")
				return
			}
			fail(c, http.StatusInternalServerError, "updating the change approval policy: %s", err.Error())
			return
		}
		policy = existing
	}
	auditChangeApprovalPolicyMutation(c, caller, "update", "ok", "", policy, nil)
	succeed(c, changeApprovalPolicyView{
		Policy:    policy,
		Effective: policy.Spec.RequiredApprovers,
		Editable:  true,
	})
}
