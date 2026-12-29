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

package permission

import (
	"context"
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// FactsFunc reads the three-level model from one AgentSession. A handler that
// maps the API's scope, selection and capability fields supplies it; a nil one
// keeps the legacy GroupRef meaning.
type FactsFunc func(ctx context.Context, session *appv1.AgentSession) (scope.Facts, error)

// ScopeResolution is the live boundary of a resolved scope.
type ScopeResolution struct {
	// Namespaces are the namespaces a tenant or project owns. A target outside
	// them is out of scope even when an authorization names it. A resource
	// group leaves this empty because its boundary is its membership.
	Namespaces []string

	// GroupUID is the resource group identity the resolution confirms. For a
	// resource group it must equal the session's immutable scope UID.
	GroupUID string
}

// ScopeResolver resolves a scope against live objects. A nil loader field uses
// the platform's own client; a test supplies a fake so no cluster is needed.
type ScopeResolver func(ctx context.Context, session *appv1.AgentSession, sessionScope scope.Session) (ScopeResolution, error)

// TargetProtection is what the resource group a target belongs to says about
// that target. It is read per decision, so a deny or a removed environment
// takes effect on the next call.
type TargetProtection struct {
	// Kinds is the target group's allowed and denied kinds.
	Kinds KindPolicy

	// EnvironmentOwned marks a target that is an environment anchor or belongs
	// to one. A generic write to it is refused even when an explicit grant
	// names the object: the environment is managed as a whole through its own
	// operations.
	EnvironmentOwned bool

	// Denied is an explicit object deny the target group carries.
	Denied bool

	// Reason explains a Denied answer.
	Reason string

	// ReadPolicy, OperationLimits and EnvironmentPolicy are the target group's
	// live governance. OperationLimits and EnvironmentPolicy are ceilings on
	// every session; ReadPolicy is the group's own default and does not grant a
	// tenant or project session anything.
	ReadPolicy        appv1.ReadPolicy
	OperationLimits   []appv1.OperationLimit
	EnvironmentPolicy appv1.EnvironmentPolicy
}

// TargetProtectionFunc reads the protection of the group one target belongs
// to. A nil loader field leaves the target unprotected, which is what callers
// that predate the three levels get.
type TargetProtectionFunc func(ctx context.Context, target Target) (TargetProtection, error)

// ProtectionOf reads a ResourceGroup's protection into a value a decision can
// apply. The caller adds whether the target is environment-owned, which is a
// property of the object's owner chain rather than the group object alone.
func ProtectionOf(group *appv1.ResourceGroup, environmentOwned bool) TargetProtection {
	if group == nil {
		return TargetProtection{EnvironmentOwned: environmentOwned}
	}
	return TargetProtection{
		Kinds:             KindPolicyOf(group.Spec.Scope),
		EnvironmentOwned:  environmentOwned,
		ReadPolicy:        *group.Spec.ReadPolicy.DeepCopy(),
		OperationLimits:   append([]appv1.OperationLimit(nil), group.Spec.OperationLimits...),
		EnvironmentPolicy: *group.Spec.EnvironmentPolicy.DeepCopy(),
	}
}

// defaultTargetProtection reads the protection of the group a target belongs
// to. A declared target carries the group UID as a label; a derived target can
// carry it on the Target because its owner chain has no label. A label the
// platform cannot resolve to a resource group is treated as an unreadable
// protection, not as no protection. A target outside every group has no group
// policy to read.
func defaultTargetProtection(ctx context.Context, target Target) (TargetProtection, error) {
	groupUID := target.GroupUID
	if groupUID == "" {
		groupUID = target.Labels[resourcegroup.Label]
	}
	if groupUID == "" {
		return TargetProtection{}, nil
	}

	list := &appv1.ResourceGroupList{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().List(ctx, list); err != nil {
		return TargetProtection{}, fmt.Errorf("listing resource groups for the target's group %s: %w", groupUID, err)
	}
	for i := range list.Items {
		group := &list.Items[i]
		if string(group.UID) == groupUID || group.Status.GroupUID == groupUID {
			return ProtectionOf(group, target.Protected), nil
		}
	}
	return TargetProtection{}, fmt.Errorf("the target names group %s, and no resource group has that identity", groupUID)
}

// defaultScopeResolution resolves a scope against the platform's own objects.
// It is called per request, so a deleted or recreated scope object stops the
// session on the next call rather than when a token expires.
func defaultScopeResolution(ctx context.Context, _ *appv1.AgentSession, sessionScope scope.Session) (ScopeResolution, error) {
	if !sessionScope.Valid() {
		return ScopeResolution{}, fmt.Errorf("the session scope %s/%s is not a complete identity", sessionScope.Kind, sessionScope.Ref.Name)
	}

	switch sessionScope.Kind {
	case scope.KindResourceGroup:
		return ScopeResolution{GroupUID: sessionScope.Ref.UID}, nil

	case scope.KindTenant:
		tenant := &tenantv1.Tenant{}
		key := types.NamespacedName{Name: sessionScope.Ref.Name}
		if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(ctx, key, tenant); err != nil {
			return ScopeResolution{}, fmt.Errorf("reading the tenant %s: %w", sessionScope.Ref.Name, err)
		}
		if string(tenant.UID) != sessionScope.Ref.UID {
			return ScopeResolution{}, fmt.Errorf("the tenant %s has been replaced", sessionScope.Ref.Name)
		}

		list := &corev1.NamespaceList{}
		if err := listScopeNamespaces(ctx, sessionScope, list, client.MatchingLabelsSelector{Selector: ownership.TenantSelector(sessionScope.Ref.Name)}); err != nil {
			return ScopeResolution{}, fmt.Errorf("listing the tenant's namespaces: %w", err)
		}
		return ScopeResolution{Namespaces: businessNamespaces(list.Items)}, nil

	case scope.KindProject:
		project := &tenantv1.Project{}
		key := types.NamespacedName{Name: sessionScope.Ref.Name}
		if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(ctx, key, project); err != nil {
			return ScopeResolution{}, fmt.Errorf("reading the project %s: %w", sessionScope.Ref.Name, err)
		}
		if string(project.UID) != sessionScope.Ref.UID {
			return ScopeResolution{}, fmt.Errorf("the project %s has been replaced", sessionScope.Ref.Name)
		}

		list := &corev1.NamespaceList{}
		if err := listScopeNamespaces(ctx, sessionScope, list, client.MatchingLabelsSelector{Selector: ownership.Selector(ownership.KindProject, sessionScope.Ref.Name)}); err != nil {
			return ScopeResolution{}, fmt.Errorf("listing the project's namespaces: %w", err)
		}
		return ScopeResolution{Namespaces: businessNamespaces(list.Items)}, nil

	default:
		return ScopeResolution{}, fmt.Errorf("the session scope kind %q is not supported", sessionScope.Kind)
	}
}

// groupProjectNamespaces reads the namespaces of the project that owns the
// group's member namespace. It is the verifiable delegable boundary an
// addition outside the group may use; a group whose namespace is not owned by
// a project yields no boundary and therefore no outside addition.
func groupProjectNamespaces(ctx context.Context, group *appv1.ResourceGroup) ([]string, error) {
	if group == nil {
		return nil, fmt.Errorf("no resource group was given")
	}
	namespace, err := agentgrain.TargetNamespaceOfGroup(group)
	if err != nil {
		return nil, err
	}
	cluster := group.Spec.Cluster
	if !clients.Ready() {
		return nil, fmt.Errorf("member clients are not ready")
	}
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		return nil, fmt.Errorf("the group's cluster %q is unavailable", cluster)
	}
	ns := &corev1.Namespace{}
	if err := cli.Direct().Get(ctx, types.NamespacedName{Name: namespace}, ns); err != nil {
		return nil, fmt.Errorf("reading the group's namespace %q: %w", namespace, err)
	}
	project, ok := ownership.ProjectOf(ns)
	if !ok || project == "" {
		return nil, fmt.Errorf("the group's namespace %q is not owned by a project", namespace)
	}
	list := &corev1.NamespaceList{}
	if err := cli.Direct().List(ctx, list, client.MatchingLabelsSelector{Selector: ownership.Selector(ownership.KindProject, project)}); err != nil {
		return nil, fmt.Errorf("listing the project's namespaces: %w", err)
	}
	return businessNamespaces(list.Items), nil
}

// A tenant or project identity lives on the pivot. The namespaces it owns
// must be resolved on the cluster whose objects the session will actually read.
func listScopeNamespaces(ctx context.Context, sessionScope scope.Session, list *corev1.NamespaceList, selector client.ListOption) error {
	cluster := sessionScope.Ref.Cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		return fmt.Errorf("the scope's cluster %q is unavailable", cluster)
	}
	return cli.Direct().List(ctx, list, selector)
}

// businessNamespaces drops the internal sandbox namespaces from a tenant or
// project boundary. A sandbox is where a session writes its own drafts, not a
// business location a broader session may reach.
func businessNamespaces(namespaces []corev1.Namespace) []string {
	out := make([]string, 0, len(namespaces))
	for i := range namespaces {
		if level, ok := ownership.LevelOf(&namespaces[i]); ok && level == ownership.LevelSandbox {
			continue
		}
		out = append(out, namespaces[i].Name)
	}
	sort.Strings(out)
	return out
}
