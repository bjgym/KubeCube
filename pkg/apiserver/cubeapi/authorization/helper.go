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

package authorization

import (
	"context"
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/authorizer/mapping"
	"github.com/kubecube-io/kubecube/pkg/authorizer/rbac"
	"github.com/kubecube-io/kubecube/pkg/clog"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
	rbacv1 "k8s.io/api/rbac/v1"
)

func makeRoleNamesByPtr(roles []*rbacv1.Role, clusterRoles []*rbacv1.ClusterRole) ([]string, []string) {
	roleNames := make([]string, 0, len(roles))
	clusterRoleNames := make([]string, 0, len(clusterRoles))
	for _, r := range roles {
		roleNames = append(roleNames, r.Name)
	}
	for _, r := range clusterRoles {
		clusterRoleNames = append(clusterRoleNames, r.Name)
	}
	return roleNames, clusterRoleNames
}

// todo: to optimize
func makeRoleNames(roles []rbacv1.Role, clusterRoles []rbacv1.ClusterRole) ([]string, []string) {
	roleNames := make([]string, 0, len(roles))
	clusterRoleNames := make([]string, 0, len(clusterRoles))
	for _, r := range roles {
		roleNames = append(roleNames, r.Name)
	}
	for _, r := range clusterRoles {
		clusterRoleNames = append(clusterRoleNames, r.Name)
	}
	return roleNames, clusterRoleNames
}

func makeUserNames(users []*userv1.User) []string {
	userNames := make([]string, 0, len(users))

	for _, u := range users {
		userNames = append(userNames, u.Name)
	}

	return userNames
}

// getAllRoles get all roles and cluster roles related with kubecube
func getAllRoles(ctx context.Context, cli mgrclient.Client) (map[string]interface{}, error) {
	labelSelector, err := labels.Parse(fmt.Sprintf("%v=%v", constants.RbacLabel, true))
	if err != nil {
		return nil, err
	}

	clusterRoleList := rbacv1.ClusterRoleList{}
	err = cli.Cache().List(ctx, &clusterRoleList, &client.ListOptions{LabelSelector: labelSelector})
	if err != nil {
		return nil, err
	}

	roleList := rbacv1.RoleList{}
	err = cli.Cache().List(ctx, &roleList, &client.ListOptions{LabelSelector: labelSelector})
	if err != nil {
		return nil, err
	}

	roleNames, clusterRoleNames := makeRoleNames(roleList.Items, clusterRoleList.Items)

	r := make(map[string]interface{})
	r["roles"] = result{
		Total: len(roleNames),
		Items: roleNames,
	}
	r["clusterRoles"] = result{
		Total: len(clusterRoleNames),
		Items: clusterRoleNames,
	}

	return r, nil
}

// getRolesByNs get all role under tenant or project
func getRolesByNs(ctx context.Context, cli mgrclient.Client, ns string) (map[string]interface{}, error) {
	const (
		symbol        = "-"
		tenantPrefix  = "kubecube-tenant"
		projectPrefix = "kubecube-project"
	)

	strs := strings.Split(ns, "-")
	if len(strs) < 3 {
		return nil, fmt.Errorf("unknown namespace format: %v", ns)
	}

	// listClusterRoleFn list ClusterRole by given label selectors
	listClusterRoleFn := func(labelStr string) ([]string, error) {
		labelSelector, err := labels.Parse(labelStr)
		if err != nil {
			return nil, err
		}

		list := rbacv1.ClusterRoleList{}
		err = cli.Cache().List(ctx, &list, &client.ListOptions{LabelSelector: labelSelector})
		if err != nil {
			return nil, err
		}
		res := make([]string, 0, len(list.Items))
		for _, v := range list.Items {
			res = append(res, v.Name)
		}
		return res, nil
	}

	r := make(map[string]interface{})

	prefix := strs[0] + symbol + strs[1]
	switch prefix {
	case tenantPrefix:
		res, err := listClusterRoleFn(fmt.Sprintf("%v=%v", constants.RoleLabel, "tenant"))
		if err != nil {
			return nil, err
		}
		res = append(res, constants.Reviewer)
		r["clusterRoles"] = result{Total: len(res), Items: res}
	case projectPrefix:
		res, err := listClusterRoleFn(fmt.Sprintf("%v=%v", constants.RoleLabel, "project"))
		if err != nil {
			return nil, err
		}
		res = append(res, constants.Reviewer)
		r["clusterRoles"] = result{Total: len(res), Items: res}
	default:
		return nil, fmt.Errorf("unknown prefix of namespace: %v", prefix)
	}

	labelSelector, err := labels.Parse(fmt.Sprintf("%v=%v", constants.RbacLabel, true))
	if err != nil {
		return nil, err
	}

	roleList := rbacv1.RoleList{}
	err = cli.Cache().List(ctx, &roleList, &client.ListOptions{LabelSelector: labelSelector, Namespace: ns})
	if err != nil {
		return nil, err
	}

	roleNames, _ := makeRoleNames(roleList.Items, nil)

	r["roles"] = result{
		Total: len(roleNames),
		Items: roleNames,
	}

	return r, nil
}

func isPlatformAdmin(user *userv1.User) bool {
	return user.Status.PlatformAdmin
}

func isTenantAdmin(user *userv1.User) bool {
	var res bool
	for _, binding := range user.Spec.ScopeBindings {
		if binding.Role == constants.TenantAdmin {
			res = true
		}
	}
	return res
}

func isProjectAdmin(user *userv1.User) bool {
	var res bool
	for _, binding := range user.Spec.ScopeBindings {
		if binding.Role == constants.ProjectAdmin {
			res = true
		}
	}
	return res
}

// isReviewer reports whether the user holds a reviewer binding anywhere.
//
// A reviewer is neither a tenant nor a project administrator: the role carries
// the request queue's read and status-write verbs and nothing else. The console
// needs it as its own identity so that the request centre opens for the person
// who decides requests without also opening every administrator page.
func isReviewer(user *userv1.User) bool {
	for _, binding := range user.Spec.ScopeBindings {
		if binding.Role == constants.Reviewer {
			return true
		}
	}
	return false
}

func isAllowedAccess(rbac rbac.Interface, user, resource, namespace string, auth mapping.VerbRepresent) bool {
	read, write, res1, res2 := false, false, true, true

	switch auth {
	case mapping.Read:
		read = true
	case mapping.Write:
		write = true
	case mapping.All:
		read, write = true, true
	}

	// note:we just sort up auth to write and read, take care of it
	if read {
		a := authorizer.AttributesRecord{
			User:            &userinfo.DefaultInfo{Name: user},
			Verb:            "get",
			Namespace:       namespace,
			Resource:        resource,
			ResourceRequest: true,
		}
		d, _, err := rbac.Authorize(context.Background(), a)
		if err != nil {
			clog.Error(err.Error())
		}
		res1 = d == authorizer.DecisionAllow
	}

	if write {
		a := authorizer.AttributesRecord{
			User:            &userinfo.DefaultInfo{Name: user},
			Verb:            "create",
			Namespace:       namespace,
			Resource:        resource,
			ResourceRequest: true,
		}
		d, _, err := rbac.Authorize(context.Background(), a)
		if err != nil {
			clog.Error(err.Error())
		}
		res2 = d == authorizer.DecisionAllow
	}

	return res1 && res2
}

func isPlatformRole(labels map[string]string) bool {
	if labels == nil {
		return false
	}
	return labels[constants.RoleLabel] == constants.ClusterRolePlatform
}

// callerOf reads the user making a request.
func (h *handler) callerOf(c *gin.Context) (*userv1.User, error) {
	name := c.GetString(constants.UserName)
	if name == "" {
		return nil, fmt.Errorf("the request carries no user")
	}

	caller := &userv1.User{}
	if err := h.Cache().Get(c.Request.Context(), types.NamespacedName{Name: name}, caller); err != nil {
		return nil, err
	}
	return caller, nil
}

// requirePlatformAdmin refuses a request from anybody but a platform
// administrator.
//
// It guards the endpoints that write permissions, which are not like the reads
// beside them: a read tells you what you may do, and a write decides what
// everybody may do.
func (h *handler) requirePlatformAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		caller, err := h.callerOf(c)
		if err != nil {
			response.FailReturn(c, errcode.BadRequest(err))
			c.Abort()
			return
		}
		if !isPlatformAdmin(caller) {
			response.FailReturn(c, errcode.ForbiddenErr)
			c.Abort()
			return
		}
		c.Next()
	}
}

// reachesScope reports whether what the caller administers contains one scope.
//
// A platform administrator reaches everything. Anyone else reaches the scopes
// they hold a binding for, and a tenant administrator also reaches that
// tenant's projects: that is the one nesting the platform has, and it is what a
// member page needs when it grants a role inside a project.
func (h *handler) reachesScope(caller *userv1.User, scopeType, scopeName string) bool {
	if caller == nil {
		return false
	}
	if isPlatformAdmin(caller) {
		return true
	}

	for _, binding := range caller.Spec.ScopeBindings {
		if string(binding.ScopeType) == scopeType && binding.ScopeName == scopeName {
			return true
		}
		if binding.ScopeType == userv1.TenantScope && scopeType == string(userv1.ProjectScope) &&
			h.tenantOfProject(scopeName) == binding.ScopeName {
			return true
		}
	}

	return false
}

// tenantOfProject reads the tenant a project belongs to. The label is the
// authority the project type already prints.
func (h *handler) tenantOfProject(name string) string {
	project := &tenantv1.Project{}
	if err := h.Cache().Get(context.Background(), types.NamespacedName{Name: name}, project); err != nil {
		clog.Error("read project %s while checking a binding: %v", name, err)
		return ""
	}
	return project.Labels[constants.TenantLabel]
}

func GetVisibleTenants(ctx context.Context, cli mgrclient.Client, username string) ([]tenantv1.Tenant, error) {
	user := userv1.User{}
	err := cli.Cache().Get(ctx, types.NamespacedName{Name: username}, &user)
	if err != nil {
		return nil, err
	}

	tenants := tenantv1.TenantList{}
	err = cli.Cache().List(ctx, &tenants)
	if err != nil {
		return nil, err
	}

	if user.Status.PlatformAdmin || user.IsUserPlatformScope() {
		return tenants.Items, nil
	}

	tenantSet := sets.NewString(user.Status.BelongTenants...)
	for _, info := range user.Status.BelongProjectInfos {
		if len(info.Tenant) == 0 && len(info.Project) != 0 {
			// the data is not correct, fix it
			// get project
			project := tenantv1.Project{}
			err := cli.Cache().Get(ctx, types.NamespacedName{Name: info.Project}, &project)
			if err != nil {
				return nil, err
			}
			info.Tenant = project.Labels[constants.TenantLabel]
			// todo trigger update user data
		}
		tenantSet.Insert(info.Tenant)
	}
	res := make([]tenantv1.Tenant, 0)
	for _, t := range tenants.Items {
		if tenantSet.Has(t.Name) {
			res = append(res, t)
			continue
		}
	}

	return res, nil
}
