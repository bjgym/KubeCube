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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

func canManageModificationPolicy(user *userv1.User, policy *appv1.ModificationApprovalPolicy) bool {
	if user == nil || policy == nil {
		return false
	}
	switch policy.Spec.Scope {
	case appv1.ModificationPolicyScopeSession:
		return user.Name == policy.Spec.Owner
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

// loadModificationPolicySession resolves the session a session-scoped policy
// belongs to and confirms its UID, namespace and name all agree.
func loadModificationPolicySession(ctx context.Context, ref *appv1.ObjectRef) (*appv1.AgentSession, error) {
	if ref == nil || ref.Namespace == "" || ref.Name == "" || ref.UID == "" {
		return nil, modFail(http.StatusBadRequest, "a session policy needs the session reference namespace, name and UID")
	}
	cli, err := pivot()
	if err != nil {
		return nil, modFail(http.StatusInternalServerError, "%s", err.Error())
	}
	session := &appv1.AgentSession{}
	if err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, session); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, modFail(http.StatusBadRequest, "the session %s/%s named by the policy was not found", ref.Namespace, ref.Name)
		}
		return nil, modFail(http.StatusInternalServerError, "reading the session named by the policy: %s", err.Error())
	}
	if string(session.UID) != ref.UID {
		return nil, modFail(http.StatusConflict, "the session named by the policy was replaced (UID mismatch); refresh the session and create its policy again")
	}
	return session, nil
}

// prepareSessionPolicy resolves live facts a session policy can only
// be accepted with: the session still has the same owner and group, and each
// default-approved member is a declared member this owner can actually modify
// with each named tool right now. It fills member UIDs the caller left blank so
// the stored policy and the webhook always carry them.
func prepareSessionPolicy(ctx context.Context, policy *appv1.ModificationApprovalPolicy) error {
	spec := &policy.Spec
	if spec.Scope != appv1.ModificationPolicyScopeSession {
		return nil
	}
	if spec.Owner == "" {
		return modFail(http.StatusBadRequest, "a session policy needs the session owner")
	}
	session, err := loadModificationPolicySession(ctx, spec.SessionRef)
	if err != nil {
		return err
	}
	if session.Spec.Owner.User != spec.Owner {
		return modFail(http.StatusForbidden, "a session policy's owner must be the session's owner")
	}
	group := session.Spec.GroupRef
	if group.Cluster == "" || group.UID == "" {
		return modFail(http.StatusBadRequest, "the session names no group cluster and UID")
	}
	for i := range spec.DefaultApprovedMembers {
		member := &spec.DefaultApprovedMembers[i]
		if member.Cluster == "" {
			member.Cluster = group.Cluster
		}
		if member.Cluster != group.Cluster {
			return modFail(http.StatusBadRequest, "default-approved member %s/%s is in cluster %q, but the session's group is in %q", member.Kind, member.Name, member.Cluster, group.Cluster)
		}
		target := appv1.ModificationTarget{
			Cluster:    member.Cluster,
			APIVersion: "apps/v1",
			Kind:       member.Kind,
			Namespace:  member.Namespace,
			Name:       member.Name,
			UID:        member.UID,
		}
		object, err := resolveModificationTarget(ctx, member.Cluster, &target)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return modFail(http.StatusBadRequest, "the default-approved member %s/%s %s/%s was not found", member.Kind, member.Name, member.Cluster, member.Namespace)
			}
			return modFail(http.StatusServiceUnavailable, "reading the default-approved member %s/%s %s/%s: %s", member.Kind, member.Name, member.Cluster, member.Namespace, err.Error())
		}
		uid := string(object.GetUID())
		if uid == "" {
			return modFail(http.StatusConflict, "the default-approved member %s/%s %s/%s has no UID and cannot be pinned", member.Kind, member.Name, member.Cluster, member.Namespace)
		}
		if member.UID != "" && member.UID != uid {
			return modFail(http.StatusConflict, "the default-approved member %s/%s %s/%s was replaced (UID mismatch); remove the old entry and select the member again", member.Kind, member.Name, member.Cluster, member.Namespace)
		}
		member.UID = uid
		if object.GetLabels()[resourcegroup.Label] != group.UID {
			return modFail(http.StatusBadRequest, "%s/%s %s/%s is not a declared member of this session's resource group", member.Kind, member.Name, member.Cluster, member.Namespace)
		}
		for _, tool := range member.Tools {
			if err := modification.ValidateTargetRef(tool, target); err != nil {
				return modFail(http.StatusBadRequest, "%s", err.Error())
			}
			allowed, err := targetRBAC(ctx, member.Cluster, spec.Owner, tool, member.Kind, member.Namespace)
			if err != nil {
				return modFail(http.StatusServiceUnavailable, "checking the session owner's live RBAC for %s on %s/%s %s/%s: %s", tool, member.Cluster, member.Namespace, member.Kind, member.Name, err.Error())
			}
			if !allowed {
				return modFail(http.StatusForbidden, "the session owner %s does not hold live RBAC for %s on %s/%s %s/%s, so it cannot be default-approved", spec.Owner, tool, member.Cluster, member.Namespace, member.Kind, member.Name)
			}
		}
	}
	return nil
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
		fail(c, http.StatusBadRequest, "the policy body must carry a spec")
		return
	}
	policy := &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: env.CubeNamespace()},
		Spec:       *body.Spec,
	}
	if policy.Spec.Scope == appv1.ModificationPolicyScopeSession {
		if !canManageModificationPolicy(user, policy) {
			auditPolicyMutation(c, audit.CreateModificationApprovalPolicy, caller, "create", "refused",
				"a session policy may only be created by its session owner", policy)
			fail(c, http.StatusForbidden, "a session policy may only be created by its session owner")
			return
		}
		if err := prepareSessionPolicy(c.Request.Context(), policy); err != nil {
			auditPolicyMutation(c, audit.CreateModificationApprovalPolicy, caller, "create", "refused",
				modificationFailureReason(err), policy)
			writeModificationError(c, err)
			return
		}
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
		fail(c, http.StatusBadRequest, "the policy body must carry a spec")
		return
	}
	updated := existing.DeepCopy()
	updated.Spec = *body.Spec
	if existing.Spec.Scope == appv1.ModificationPolicyScopeSession {
		if !reflect.DeepEqual(existing.Spec.SessionRef, updated.Spec.SessionRef) {
			fail(c, http.StatusBadRequest, "a session policy's session reference is immutable; delete and create another policy instead")
			return
		}
	}
	if existing.Spec.Scope == appv1.ModificationPolicyScopeSession {
		if err := prepareSessionPolicy(c.Request.Context(), updated); err != nil {
			auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
				modificationFailureReason(err), updated)
			writeModificationError(c, err)
			return
		}
	}
	if err := modification.ValidatePolicy(updated); err != nil {
		auditPolicyMutation(c, audit.UpdateModificationApprovalPolicy, caller, "update", "refused",
			err.Error(), updated)
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if updated.Spec.Scope != existing.Spec.Scope || modification.PolicyKey(updated) != modification.PolicyKey(existing) {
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
