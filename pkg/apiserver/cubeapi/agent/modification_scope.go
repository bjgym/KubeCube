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
	"fmt"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	cubeclients "github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// modificationTargetScope is the live tenancy location of one target
// namespace. Authority is checked against it at the moment of the decision.
type modificationTargetScope struct {
	Tenant        string
	Project       string
	PlatformOwned bool
}

func (s modificationTargetScope) String() string {
	if s.PlatformOwned {
		return "platform-owned"
	}
	if s.Project != "" {
		return s.Tenant + "/" + s.Project
	}
	return s.Tenant
}

// platformMemberClient returns the platform's direct client for one cluster.
// The agent never receives this client or any content it reads.
func platformMemberClient(cluster string) (client.Client, error) {
	if cluster == "" {
		return nil, fmt.Errorf("no cluster was given")
	}
	cli := cubeclients.Interface().Kubernetes(cluster)
	if cli == nil {
		return nil, fmt.Errorf("the cluster %q has no platform client", cluster)
	}
	return cli.Direct(), nil
}

func readMemberNamespace(ctx context.Context, cluster, namespace string) (*corev1.Namespace, error) {
	cli, err := platformMemberClient(cluster)
	if err != nil {
		return nil, err
	}
	ns := &corev1.Namespace{}
	if err := cli.Get(ctx, types.NamespacedName{Name: namespace}, ns); err != nil {
		return nil, err
	}
	return ns, nil
}

func scopeOfMemberNamespace(ns *corev1.Namespace) (modificationTargetScope, error) {
	if ns == nil {
		return modificationTargetScope{}, fmt.Errorf("the target namespace was not read")
	}
	if reason := ownership.Inconsistency(ns.Labels); reason != "" {
		return modificationTargetScope{}, fmt.Errorf("target namespace ownership is inconsistent: %s", reason)
	}
	if !ownership.Managed(ns) {
		return modificationTargetScope{PlatformOwned: true}, nil
	}
	tenant, ok := ownership.TenantOf(ns)
	if !ok || tenant == "" {
		return modificationTargetScope{}, fmt.Errorf("target namespace is owned but names no tenant")
	}
	scope := modificationTargetScope{Tenant: tenant}
	if project, ok := ownership.ProjectOf(ns); ok {
		scope.Project = project
	}
	return scope, nil
}

func memberScope(ctx context.Context, cluster, namespace string) (modificationTargetScope, error) {
	ns, err := readMemberNamespace(ctx, cluster, namespace)
	if err != nil {
		return modificationTargetScope{}, err
	}
	return scopeOfMemberNamespace(ns)
}

// sameModificationBoundary enforces the v1 target boundary: same cluster,
// same tenant or both platform-owned. Cross-project within one tenant is allowed.
func sameModificationBoundary(group, target modificationTargetScope) error {
	if group.PlatformOwned != target.PlatformOwned {
		return fmt.Errorf("the target is not in the same tenancy boundary as the session's group")
	}
	if group.PlatformOwned {
		return nil
	}
	if group.Tenant == "" || target.Tenant == "" || group.Tenant != target.Tenant {
		return fmt.Errorf("the target is outside the session group's tenant")
	}
	return nil
}

func modificationEnvironment(ctx context.Context, cluster, namespace string, nsLabels map[string]string, scope modificationTargetScope) appv1.Environment {
	var projectLabels, clusterLabels map[string]string
	cli, err := pivot()
	if err != nil {
		return resourcegroup.DeriveEnvironment(nsLabels)
	}
	if scope.Project != "" {
		project := &tenantv1.Project{}
		if err := cli.Direct().Get(ctx, types.NamespacedName{Name: scope.Project}, project); err == nil {
			projectLabels = project.Labels
		}
	}
	clusterObj := &clusterv1.Cluster{}
	if err := cli.Direct().Get(ctx, types.NamespacedName{Name: cluster}, clusterObj); err == nil {
		clusterLabels = clusterObj.Labels
	}
	return resourcegroup.DeriveEnvironment(nsLabels, projectLabels, clusterLabels)
}

func resolveModificationTarget(ctx context.Context, cluster string, target *appv1.ModificationTarget) (*unstructured.Unstructured, error) {
	cli, err := platformMemberClient(cluster)
	if err != nil {
		return nil, err
	}
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: target.Kind})
	if err := cli.Get(ctx, types.NamespacedName{Namespace: target.Namespace, Name: target.Name}, obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func loadModificationPolicies(ctx context.Context) ([]appv1.ModificationApprovalPolicy, error) {
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	list := &appv1.ModificationApprovalPolicyList{}
	if err := cli.Direct().List(ctx, list, client.InNamespace(env.CubeNamespace())); err != nil {
		return nil, fmt.Errorf("listing modification approval policies: %w", err)
	}
	return list.Items, nil
}

// The same member access review serves the owner and an explicitly selected
// target administrator. Tests replace only the review, not the verb mapping.
var reviewModificationAction = reviewOwnerAction

var authorizeModificationRBAC = func(ctx context.Context, cluster, user, verb, group, version, resource, subresource, namespace string) (bool, error) {
	return reviewModificationAction(ctx, cluster, user, authorizationv1.ResourceAttributes{
		Namespace: namespace, Verb: verb, Group: group, Version: version, Resource: resource, Subresource: subresource,
	})
}

func targetRBAC(ctx context.Context, cluster, user string, tool appv1.ToolName, kind, namespace string) (bool, error) {
	return namedTargetRBAC(ctx, cluster, user, tool, kind, namespace, "")
}

func namedTargetRBAC(ctx context.Context, cluster, user string, tool appv1.ToolName, kind, namespace, name string) (bool, error) {
	verb, resource, subresource, err := modification.RBACAction(tool, kind)
	if err != nil {
		return false, err
	}
	// Kubernetes authorizes create on the collection. Patch and delete can be
	// restricted by resourceNames, so check the exact pinned object.
	if verb == constants.CreateVerb {
		name = ""
	}
	return reviewModificationAction(ctx, cluster, user, authorizationv1.ResourceAttributes{
		Namespace: namespace, Verb: verb, Group: modificationTargetGroup, Version: modificationTargetVersion,
		Resource: resource, Subresource: subresource, Name: name,
	})
}

// targetReadRBAC is the live member read check for one target kind and
// resource. It is what a reader of the technical snapshot needs: the exact
// object the snapshot describes must be readable by that person, regardless of
// the modification tool's write verb. It is separate from targetRBAC and never
// weakens the operation-verb check.
func targetReadRBAC(ctx context.Context, cluster, user, kind, namespace, name string) (bool, error) {
	gvr, err := modification.ResourceForKind(kind)
	if err != nil {
		return false, err
	}
	return reviewModificationAction(ctx, cluster, user, authorizationv1.ResourceAttributes{
		Namespace: namespace, Verb: constants.GetVerb, Group: gvr.Group, Version: gvr.Version, Resource: gvr.Resource, Name: name,
	})
}

const (
	modificationTargetGroup   = "apps"
	modificationTargetVersion = "v1"
)

// governsModificationTarget reports whether the user holds target governance.
// Platform administrators govern only platform-owned targets; reviewer
// bindings never count as authority for a modification request.
func governsModificationTarget(user *userv1.User, scope modificationTargetScope) bool {
	if user == nil {
		return false
	}
	if scope.PlatformOwned {
		if user.Status.PlatformAdmin {
			return true
		}
		for _, binding := range user.Spec.ScopeBindings {
			if binding.ScopeType == userv1.PlatformScope && binding.Role == constants.PlatformAdmin {
				return true
			}
		}
		return false
	}
	for _, binding := range user.Spec.ScopeBindings {
		switch binding.ScopeType {
		case userv1.TenantScope:
			if scope.Tenant != "" && binding.ScopeName == scope.Tenant && binding.Role == constants.TenantAdmin {
				return true
			}
		case userv1.ProjectScope:
			if scope.Project != "" && binding.ScopeName == scope.Project && binding.Role == constants.ProjectAdmin {
				return true
			}
		}
	}
	return false
}

// authorityForRequest checks both governance and current target RBAC. The owner
// confirms private requests through the consent endpoint, never as an admin.
func authorityForRequest(ctx context.Context, user *userv1.User, request *appv1.ModificationRequest, scope modificationTargetScope) (bool, string) {
	if user == nil {
		return false, "the caller is not a platform user"
	}
	if !governsModificationTarget(user, scope) {
		if scope.PlatformOwned {
			return false, "only a platform administrator may decide a platform-owned target"
		}
		return false, fmt.Sprintf("the target namespace %s belongs to no scope you govern", request.Spec.Target.Namespace)
	}
	allowed, err := requestTargetRBAC(ctx, request, user.Name)
	if err != nil {
		return false, fmt.Sprintf("the target RBAC could not be checked: %v", err)
	}
	if !allowed {
		return false, "you do not hold the live modification RBAC for this exact target and operation"
	}
	return true, ""
}

func requestTargetRBAC(ctx context.Context, request *appv1.ModificationRequest, caller string) (bool, error) {
	t := request.Spec.Target
	if modification.IsHelmWrite(request.Spec.Operation.Tool) {
		for _, entry := range request.Spec.Preview.Changes {
			target, err := modification.HelmImpactTarget(t, entry)
			if err != nil {
				return false, err
			}
			ok, err := authorizeModificationImpactRBAC(ctx, t.Cluster, caller, ModificationImpact{Operation: appv1.ApprovalOperation(entry.To), APIVersion: target.APIVersion, Kind: target.Kind, Namespace: t.Namespace, Name: target.Name}, appv1.ToolResourceApply)
			if !ok || err != nil {
				return false, err
			}
		}
		return len(request.Spec.Preview.Changes) > 0, nil
	}
	if modification.IsDirectTool(request.Spec.Operation.Tool) {
		op := appv1.ApprovalOperationExec
		if request.Spec.Operation.Tool != appv1.ToolPodExec {
			op = appv1.ApprovalOperationUpdate
		}
		// An apply creates only the object it pins as absent; otherwise it
		// patches the live object. A delete is a conditional delete.
		switch {
		case request.Spec.Operation.Tool == appv1.ToolResourceDelete:
			op = appv1.ApprovalOperationDelete
		case request.Spec.Operation.Tool == appv1.ToolResourceApply && t.ResourceVersion == modification.CreationResourceVersion:
			op = appv1.ApprovalOperationCreate
		}
		return authorizeModificationImpactRBAC(ctx, t.Cluster, caller, ModificationImpact{Operation: op, APIVersion: t.APIVersion, Kind: t.Kind, Namespace: t.Namespace, Name: t.Name, Exists: true}, request.Spec.Operation.Tool)
	}
	return namedTargetRBAC(ctx, t.Cluster, caller, request.Spec.Operation.Tool, t.Kind, t.Namespace, t.Name)
}

func targetScopeOfRequest(ctx context.Context, request *appv1.ModificationRequest) (modificationTargetScope, error) {
	return memberScope(ctx, request.Spec.Target.Cluster, request.Spec.Target.Namespace)
}

func userByUIDOrName(ctx context.Context, name string) *userv1.User {
	return callerUser(ctx, name)
}

func decisionDeadlineIsPast(deadline *metav1.Time) bool {
	return deadline != nil && !time.Now().Before(deadline.Time)
}

func modificationNotFoundMessage(name string) string {
	return fmt.Sprintf("modification request %q was not found", name)
}

func isNotFound(err error) bool {
	return apierrors.IsNotFound(err)
}
