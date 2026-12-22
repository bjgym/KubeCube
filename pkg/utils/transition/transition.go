/*
Copyright 2023 KubeCube Authors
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

package transition

import (
	"context"
	"fmt"
	"sort"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func TransBinding(labels map[string]string, sub rbacv1.Subject, ref rbacv1.RoleRef) (scopeType string, scopeName string, role string, user string, err error) {
	if labels == nil {
		err = fmt.Errorf("empty labels")
		return
	}

	tenant := labels[constants.TenantLabel]
	project := labels[constants.ProjectLabel]
	platform := labels[constants.PlatformLabel]

	// A project member binding carries the parent tenant label as well as the
	// project label (the console's payload and older bindings do). The project
	// is the narrower scope and the one the role is granted in; checking the
	// tenant first recorded every project grant as a tenant grant, so the
	// member page could not list it under the project and warden spread the
	// role across the whole tenant.
	if len(project) > 0 {
		scopeType = constants.ClusterRoleProject
		scopeName = project
		role = ref.Name
		user = sub.Name
		return
	}

	if len(tenant) > 0 {
		scopeType = constants.ClusterRoleTenant
		scopeName = tenant
		role = ref.Name
		user = sub.Name
		return
	}

	if len(platform) > 0 {
		scopeType = constants.ClusterRolePlatform
		scopeName = constants.ClusterRolePlatform
		role = ref.Name
		user = sub.Name
		return
	}

	err = fmt.Errorf("invalid labels: %v", labels)
	return
}

func AddUserScopeBindings(user *userv1.User, scopeType, scopeName, role string) {
	bindingUnique := []string{}
	for _, binding := range user.Spec.ScopeBindings {
		bindingUnique = append(bindingUnique, ScopeBindingUnique(binding))
	}

	bindingUniqueSet := sets.New[string](bindingUnique...)

	if !bindingUniqueSet.Has(scopeName + scopeType + role) {
		user.Spec.ScopeBindings = append(user.Spec.ScopeBindings, userv1.ScopeBinding{
			ScopeName: scopeName,
			ScopeType: userv1.BindingScopeType(scopeType),
			Role:      role,
		})
		clog.Info("add ScopeBinding for user %v: type (%v), scope (%v), role (%v))", user.Name, scopeType, scopeName, role)
	}
}

func RemoveUserScopeBindings(user *userv1.User, scopeType, scopeName, role string) {
	newScopeBindings := []userv1.ScopeBinding{}
	for _, binding := range user.Spec.ScopeBindings {
		if binding.ScopeName == scopeName && string(binding.ScopeType) == scopeType && binding.Role == role {
			clog.Info("remove ScopeBinding for user %v: type (%v), scope (%v), role (%v))", user.Name, scopeType, scopeName, role)
			continue
		}
		newScopeBindings = append(newScopeBindings, binding)
	}
	user.Spec.ScopeBindings = newScopeBindings
}

func ScopeBindingUnique(b userv1.ScopeBinding) string {
	return b.ScopeName + string(b.ScopeType) + b.Role
}

func UpdateUserSpec(ctx context.Context, cli client.Client, user *userv1.User) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		newUser := &userv1.User{}
		err := cli.Get(ctx, types.NamespacedName{Name: user.Name}, newUser)
		if err != nil {
			return err
		}

		newUser.Spec = user.Spec

		err = cli.Update(ctx, newUser)
		if err != nil {
			return err
		}
		return nil
	})
}

func RefreshUserStatus(ctx context.Context, user *userv1.User, cli client.Client) {
	// reset status here
	user.Status.BelongTenants = []string{}
	user.Status.BelongProjectInfos = make([]userv1.ProjectInfo, 0)
	user.Status.PlatformAdmin = false

	for _, binding := range user.Spec.ScopeBindings {
		switch binding.ScopeType {
		case userv1.TenantScope:
			addUserToTenant(user, binding.ScopeName)
		case userv1.ProjectScope:
			project := tenantv1.Project{}
			err := cli.Get(ctx, types.NamespacedName{Name: binding.ScopeName}, &project)
			if err != nil {
				clog.Error("get project %v error: %v", binding.ScopeName, err)
			}
			tenant := project.Labels[constants.TenantLabel]
			addUserToProject(user, binding.ScopeName, tenant)
		case userv1.PlatformScope:
			if binding.Role == constants.PlatformAdmin {
				appointUserAdmin(user)
			}
		}
	}
}

func UserBelongsToTenant(user *userv1.User, tenant string) bool {
	tenantSet := sets.New[string](user.Status.BelongTenants...)
	return tenantSet.Has(tenant)
}

func UserBelongsToProject(user *userv1.User, project string) bool {
	for _, info := range user.Status.BelongProjectInfos {
		if info.Project == project {
			return true
		}
	}
	return false
}

func addUserToTenant(user *userv1.User, tenant string) {
	tenantSet := sets.New[string](user.Status.BelongTenants...)
	tenantSet.Insert(tenant)
	user.Status.BelongTenants = sets.List[string](tenantSet)
	clog.Info("ensure user %v belongs to tenant %v", user.Name, tenant)
}

func addUserToProject(user *userv1.User, project string, tenant string) {
	projectSet := sets.New[userv1.ProjectInfo](user.Status.BelongProjectInfos...)
	projectSet.Insert(userv1.ProjectInfo{
		Project: project,
		Tenant:  tenant,
	})
	list := projectSet.UnsortedList()
	sort.Slice(list, func(i, j int) bool {
		if list[i].Tenant != list[j].Tenant {
			return strings.Compare(list[i].Tenant, list[j].Tenant) < 0
		}
		return strings.Compare(list[i].Project, list[j].Project) < 0
	})
	user.Status.BelongProjectInfos = list
	clog.Info("ensure user %v belongs to project %v", user.Name, project)
}

func appointUserAdmin(user *userv1.User) {
	user.Status.PlatformAdmin = true
	clog.Info("appoint user %v is platform admin", user.Name)
}
