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
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	controllerruntime "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	user "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/authorizer/mapping"
	"github.com/kubecube-io/kubecube/pkg/authorizer/rbac"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
	"github.com/kubecube-io/kubecube/pkg/utils/transition"
)

const subPath = "/authorization"

func (h *handler) AddApisTo(root *gin.Engine) {
	r := root.Group(constants.ApiPathRoot + subPath)
	r.GET("roles", h.getRolesByUser)
	r.GET("clusterroles", h.getClusterRolesByLevel)
	r.GET("users", h.getUsersByRole)
	r.GET("tenants", h.getTenantByUser)
	r.GET("projects", h.getProjectByUser)
	r.GET("identities", h.getIdentity)
	r.POST("bindings", h.createBinds)
	r.DELETE("bindings", h.deleteBinds)
	r.POST("access", h.authorization)
	r.POST("resources", h.resourcesGate)
	r.GET("authitems/:clusterrole", h.getAuthItems)
	r.GET("authitems", h.getAuthItemsByLabelSelector)
	r.POST("authitems/permissions", h.getPermissions)
	// The catalogue is what may be granted; a role is written from it. The two
	// replaced POST authitems, which took a rule set from the caller.
	r.GET("catalogue", h.getCatalogue)
	r.GET("roles/:name", h.getRoleItems)
	// 写权限与读权限不是同一件事：读告诉你自己能做什么，写决定所有人能做什么。
	r.PUT("roles/:name", h.requirePlatformAdmin(), h.setRoleItems)
	// 删除一个角色和写它一样，决定的是所有人能做什么，所以用同一道门。服务端
	// 还会拒绝内置角色，以及仍然有人绑定的角色：见 roledeletion.go。
	r.DELETE("roles/:name", h.requirePlatformAdmin(), h.deleteRole)
	r.GET("daemonsets/level", h.getDaemonSetsLevel)
	r.GET("deamonsets/level", h.getDaemonSetsLevel)
	r.GET("members", h.getScopeMembers)
	r.DELETE("members", h.delScopeMembers)
}

type result struct {
	Total int         `json:"total"`
	Items interface{} `json:"items"`
}

type handler struct {
	rbac.Interface
	mgrclient.Client
	catalogue      *mapping.Catalogue
	cmData         map[string]string
	platformCmData map[string]string
}

func NewHandler() *handler {
	h := new(handler)
	h.Interface = rbac.NewDefaultResolver(constants.LocalCluster)
	h.Client = clients.Interface().Kubernetes(constants.LocalCluster)

	cm := corev1.ConfigMap{}
	nn := types.NamespacedName{Name: constants.AuthMappingCM, Namespace: env.CubeNamespace()}
	err := h.Client.Direct().Get(context.Background(), nn, &cm)
	if err != nil {
		clog.Fatal("get auth item configmap %v failed: %v", nn, err)
	}

	// One catalogue, read once. The two views below are the same definition seen
	// from two levels rather than two tables: an item is visible where its own
	// levels allow it, so which table to read is no longer a question a role's
	// label answers.
	catalogue, err := mapping.ParseCatalogue(cm.Data)
	if err != nil {
		clog.Fatal("read the auth catalogue %v failed: %v", nn, err)
	}

	h.catalogue = catalogue
	h.cmData = catalogue.FlatItemsAt(mapping.LevelTenant, mapping.LevelProject)
	h.platformCmData = catalogue.FlatItemsAt(mapping.LevelPlatform)

	return h
}

// getAuthItemsByLabelSelector get auth items by label selector.
func (h *handler) getAuthItemsByLabelSelector(c *gin.Context) {
	labelSelector := c.Query("labelSelector")
	verbose := c.Query("verbose")

	selector, err := labels.Parse(labelSelector)
	if err != nil {
		response.FailReturn(c, errcode.ParamsInvalid(err))
		return
	}

	clusterRoleList := &rbacv1.ClusterRoleList{}
	err = h.Direct().List(context.Background(), clusterRoleList, &client.ListOptions{LabelSelector: selector})
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	res := make([]*mapping.RoleAuthBody, 0, len(clusterRoleList.Items))

	for _, clusterRole := range clusterRoleList.Items {
		var cmData map[string]string
		if isPlatformRole(clusterRole.Labels) {
			cmData = h.platformCmData
		} else {
			cmData = h.cmData
		}
		v := mapping.ClusterRoleMapping(clusterRole.DeepCopy(), cmData, verbose == "true")
		res = append(res, v)
	}

	response.SuccessReturn(c, res)
}

// getAuthItems get auth items by ClusterRole name.
func (h *handler) getAuthItems(c *gin.Context) {
	clusterRoleName := c.Param("clusterrole")
	verbose := c.Query("verbose")

	clusterRole := &rbacv1.ClusterRole{}

	err := h.Direct().Get(context.Background(), types.NamespacedName{Name: clusterRoleName}, clusterRole)
	if err != nil {
		if errors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusNotFound, err.Error()))
			return
		}
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	var cmData map[string]string

	if isPlatformRole(clusterRole.Labels) {
		cmData = h.platformCmData
	} else {
		cmData = h.cmData
	}

	roleAuths := mapping.ClusterRoleMapping(clusterRole, cmData, verbose == "true")

	response.SuccessReturn(c, roleAuths)
}

// getCatalogue answers what may be granted, and at which levels.
//
// It is the list a console renders. A role's own items decide which boxes are
// ticked; they never decide which boxes exist, which is why this endpoint does
// not depend on the caller or on any role.
func (h *handler) getCatalogue(c *gin.Context) {
	if h.catalogue == nil {
		response.FailReturn(c, errcode.BadRequest(fmt.Errorf("the permission catalogue was not read")))
		return
	}
	response.SuccessReturn(c, h.catalogue)
}

// getRoleItems answers which items one role holds.
//
// The items are reported against the whole catalogue, not against one level's
// view, so a console can render every box there is and tick the ones this role
// holds: which boxes exist is the catalogue's answer, and it does not depend on
// the role, on its labels or on who is asking.
func (h *handler) getRoleItems(c *gin.Context) {
	name := c.Param("name")
	if strings.TrimSpace(name) == "" {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}
	if h.catalogue == nil {
		response.FailReturn(c, errcode.BadRequest(fmt.Errorf("the permission catalogue was not read")))
		return
	}

	clusterRole := &rbacv1.ClusterRole{}
	if err := h.Cache().Get(context.Background(), types.NamespacedName{Name: name}, clusterRole); err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	everyLevel := h.catalogue.FlatItemsAt(mapping.LevelPlatform, mapping.LevelTenant, mapping.LevelProject)
	held := mapping.ClusterRoleMapping(clusterRole, everyLevel, false)

	items := make(map[string]mapping.VerbRepresent, len(held.AuthItems))
	for item, detail := range held.AuthItems {
		items[item] = detail.Verb
	}

	holders, err := h.roleHolders(name)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	response.SuccessReturn(c, &roleItemsAnswer{
		// What the server wrote down when the role was saved. It is reported for
		// display; nothing here is decided from it.
		Scope:   clusterRole.Labels[constants.RoleLabel],
		Items:   items,
		Builtin: isBuiltinRole(clusterRole),
		Holders: holders.Len(),
	})
}

// roleItemsAnswer is what a console reads when it asks about one role: what the
// role holds, and whether it may be removed.
//
// Builtin and Holders are the two facts the removal decision rests on, reported
// with the read the console already makes when it selects a role — so the
// action it offers and the answer the server would give cannot disagree, and
// neither of them has to guess from the name.
type roleItemsAnswer struct {
	Scope string                           `json:"scope"`
	Items map[string]mapping.VerbRepresent `json:"items"`
	// Builtin says the role belongs to the deployment and may not be deleted.
	Builtin bool `json:"builtin"`
	// Holders is how many subjects are bound to the role; a role with holders
	// is in use and may not be deleted.
	Holders int `json:"holders"`
}

// setRoleItems writes a role from the items a person chose.
//
// The body carries items and a level, never rules: the rules are derived here
// from the catalogue, so a caller selects from a list the deployment defines
// rather than inventing one. An item the catalogue does not hold, or one the
// level does not allow, refuses the whole request — a role that quietly lost an
// item is a permission nobody can explain afterwards.
func (h *handler) setRoleItems(c *gin.Context) {
	name := c.Param("name")
	if strings.TrimSpace(name) == "" {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// An empty set is a role that grants nothing yet, which is what creating a
	// role and ticking its boxes afterwards means. What is refused is a body
	// that names no scope, not a body that names no permission.
	body := &mapping.RoleItemsBody{}
	if err := c.ShouldBindJSON(body); err != nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	level, err := mapping.LevelOf(body.Scope)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	clusterRole := &rbacv1.ClusterRole{}
	err = h.Cache().Get(context.Background(), types.NamespacedName{Name: name}, clusterRole)
	if err != nil && !errors.IsNotFound(err) {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	exists := err == nil

	newClusterRole, err := mapping.DeriveRole(h.catalogue, level, name, body.Items)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	// What the role already carried is kept, and only this platform's own
	// markers are set: a label somebody else put on the role is not this
	// endpoint's to remove.
	labels := map[string]string{}
	annotations := map[string]string{}
	if exists {
		for k, v := range clusterRole.Labels {
			labels[k] = v
		}
		for k, v := range clusterRole.Annotations {
			annotations[k] = v
		}
	}
	labels[constants.RbacLabel] = "true"
	labels[constants.RoleLabel] = string(level)
	annotations[constants.SyncAnnotation] = "true"

	newClusterRole.Labels = labels
	newClusterRole.Annotations = annotations
	runtimeObject := newClusterRole.DeepCopy()

	_, err = controllerruntime.CreateOrUpdate(context.Background(), h.Client.Direct(), runtimeObject, func() error {
		runtimeObject.Rules = newClusterRole.Rules
		runtimeObject.Labels = newClusterRole.Labels
		runtimeObject.Annotations = newClusterRole.Annotations
		return nil
	})
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	response.SuccessReturn(c, nil)
}

// deleteRole removes one role this platform manages.
//
// The condition is the product's, not the API's: a role nobody holds is a
// leftover and may go, and a role somebody holds is a grant, so removing it
// would take authority away without saying whose. The two refusals live in
// roleRemovalRefusal, and both name what to do about them.
// @Summary Delete role
// @Description delete a role that is not built in and that nobody is bound to
// @Tags authorization
// @Param name path string true "role name"
// @Success 200 {object} response.SuccessInfo
// @Failure 400 {object} errcode.ErrorInfo
// @Failure 403 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/roles/:name [delete]
func (h *handler) deleteRole(c *gin.Context) {
	ctx := c.Request.Context()
	name := c.Param("name")
	if strings.TrimSpace(name) == "" {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// The same authority the role write needs, because removing a role decides
	// what everybody may do just as writing one does. The scope check beside it
	// is the one the binding writes use, in the shape a cluster-scoped object
	// allows: a role is bound by every scope at once, so no tenant and no project
	// owns it alone and the scope that does is the platform. Today only a
	// platform administrator passes the gate above, so this refuses nobody the
	// gate has not already refused — it is here so that a destructive endpoint
	// carries the check in its own body rather than depending on the gate.
	caller, err := h.callerOf(c)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	if !h.reachesScope(caller, string(user.PlatformScope), "") {
		response.FailReturn(c, errcode.ForbiddenErr)
		return
	}

	clusterRole := &rbacv1.ClusterRole{}
	err = h.Cache().Get(ctx, types.NamespacedName{Name: name}, clusterRole)
	if err != nil {
		if errors.IsNotFound(err) {
			// The console asked for the role to be absent, and it is.
			response.SuccessJsonReturn(c, "resource has been deleted")
			return
		}
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	holders, err := h.roleHolders(name)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	// A refusal here is the caller's to act on, so it carries its own message
	// instead of the generic "bad request" wrapper.
	if err := roleRemovalRefusal(clusterRole, holders.Len()); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, err.Error()))
		return
	}

	// The copies in the member clusters go with it and nothing has to be removed
	// by hand: the role carries kubecube.io/sync=true, so a warden's sync
	// controller receives the deletion on its pivot and deletes the copy it
	// mirrored (pkg/warden/syncmgr/register.go, deleteObjFunc).
	if err := h.Direct().Delete(ctx, clusterRole); err != nil && !errors.IsNotFound(err) {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	clog.Info("role %s was deleted by %s", name, caller.Name)
	response.SuccessReturn(c, nil)
}

type authItemAccessInfos struct {
	Cluster string `json:"cluster"`
	User    string `json:"user,omitempty"`
	Infos   []struct {
		AuthItem  string `json:"authItem"`
		Namespace string `json:"namespace"`
	} `json:"infos"`
}

// getPermissions query access permissions by asking k8s.
func (h *handler) getPermissions(c *gin.Context) {
	data := &authItemAccessInfos{}
	err := c.ShouldBindJSON(data)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	if len(data.User) == 0 {
		data.User = c.GetString(constants.UserName)
	}

	res := make(map[string]mapping.VerbRepresent)

	if data.Cluster == "" {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// A namespace-grain member's member RBAC cannot answer for a console user:
	// the credential cannot impersonate one. The pivot-side platform
	// administrator boundary is the answer, matching AccessAllow.
	if isGrain, allowed := access.NamespaceGrainUserAllowed(data.Cluster, data.User); isGrain {
		for _, info := range data.Infos {
			if info.AuthItem == "" {
				continue
			}
			if _, ok := h.platformCmData[info.AuthItem]; !ok {
				res[info.AuthItem] = mapping.Null
				continue
			}
			if allowed {
				res[info.AuthItem] = mapping.All
			} else {
				res[info.AuthItem] = mapping.Null
			}
		}
		response.SuccessReturn(c, res)
		return
	}

	r := rbac.NewDefaultResolver(data.Cluster)

	for _, info := range data.Infos {
		if info.AuthItem == "" {
			continue
		}

		resources, ok := h.platformCmData[info.AuthItem]
		if !ok {
			res[info.AuthItem] = mapping.Null
			continue
		}

		allowedRead, allowedWrite := true, true
		for _, resource := range strings.Split(resources, ";") {
			allowedRead = isAllowedAccess(r, data.User, resource, info.Namespace, mapping.Read)
			if !allowedRead {
				break
			}
		}

		for _, resource := range strings.Split(resources, ";") {
			allowedWrite = isAllowedAccess(r, data.User, resource, info.Namespace, mapping.Write)
			if !allowedWrite {
				break
			}
		}

		verb := mapping.Null

		if allowedWrite {
			verb = mapping.Write
		}
		if allowedRead {
			verb = mapping.Read
		}
		if allowedRead && allowedWrite {
			verb = mapping.All
		}

		res[info.AuthItem] = verb
	}

	response.SuccessReturn(c, res)
}

type DaemonSetsAccessResult struct {
	PlatformAccess string `json:"platformAccess"`
	TenantAccess   string `json:"tenantAccess"`
}

func daemonSetAccess(r *rbac.DefaultResolver, username string, verb string, namespace string) (bool, error) {
	record := &authorizer.AttributesRecord{
		User:            &userinfo.DefaultInfo{Name: username},
		Verb:            verb,
		Namespace:       namespace,
		Resource:        constants.ResourceDaemonSets,
		ResourceRequest: true,
	}

	d, _, err := r.Authorize(context.Background(), record)
	if err != nil {
		return false, err
	}

	return d == authorizer.DecisionAllow, nil
}

// getDaemonSetsLevel tells if given user can access platform or tenant level DaemonSets
func (h *handler) getDaemonSetsLevel(c *gin.Context) {
	tenant := c.Query("tenant")
	username := c.GetString(constants.UserName)
	tenantNamespace := constants.TenantNsPrefix + tenant
	rbacResolver := &rbac.DefaultResolver{Cache: h.Cache()}

	res := DaemonSetsAccessResult{
		PlatformAccess: string(mapping.Null),
		TenantAccess:   string(mapping.Null),
	}

	// a user can access daemonSet cross all namespace represents a platform level
	platformWritable, err := daemonSetAccess(rbacResolver, username, constants.CreateVerb, "")
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	platformReadable, err := daemonSetAccess(rbacResolver, username, constants.GetVerb, "")
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	if platformWritable {
		res.PlatformAccess = string(mapping.Write)
	}

	if platformReadable {
		res.PlatformAccess = string(mapping.Read)
	}

	if platformWritable && platformReadable {
		res.PlatformAccess = string(mapping.All)
	}

	// a user can access daemonSet under tenant namespace represents a given tenant level
	tenantWritable, err := daemonSetAccess(rbacResolver, username, constants.CreateVerb, tenantNamespace)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	tenantReadable, err := daemonSetAccess(rbacResolver, username, constants.GetVerb, tenantNamespace)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	if tenantWritable {
		res.TenantAccess = string(mapping.Write)
	}

	if tenantReadable {
		res.TenantAccess = string(mapping.Read)
	}

	if tenantWritable && tenantReadable {
		res.TenantAccess = string(mapping.All)
	}

	response.SuccessReturn(c, res)
}

// getRolesByUser return roles if namespace specified role and
// clusterRole contained, otherwise just return clusterRole.
// @Summary Get roles
// @Description get roles if namespace specified role and clusterRole contained, otherwise just return clusterRole
// @Tags authorization
// @Param user query string false "user name"
// @Param namespace query string false "namespace name"
// @Param details query string false "details true or false"
// @Success 200 {object} map[string]interface{} "{"clusterRoles":{"total":2,"items":["tenant-admin","reviewer"]},"roles":{"total":0,"items":[]}}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/roles [get]
func (h *handler) getRolesByUser(c *gin.Context) {
	userName := c.Query("user")
	ns := c.Query("namespace")
	details := c.Query("details")
	byUser := c.Query("byuser")

	if byUser == "true" && userName == "" {
		userName = c.GetString(constants.UserName)
	}

	if userName == "" {
		var r map[string]interface{}
		var err error
		if ns != "" {
			r, err = getRolesByNs(c.Request.Context(), h.Client, ns)
			if err != nil {
				response.FailReturn(c, errcode.BadRequest(err))
				return
			}
		} else {
			r, err = getAllRoles(c.Request.Context(), h.Client)
			if err != nil {
				response.FailReturn(c, errcode.BadRequest(err))
				return
			}
		}
		response.SuccessReturn(c, r)
		return
	}

	user, err := h.GetUser(userName)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	roles, clusterRoles, err := h.RolesFor(rbac.User2UserInfo(user.Name), ns)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	r := make(map[string]interface{})

	if details == "true" {
		r["roles"] = result{
			Total: len(roles),
			Items: roles,
		}
		r["clusterRoles"] = result{
			Total: len(clusterRoles),
			Items: clusterRoles,
		}
	} else {
		roleNames, clusterRoleNames := makeRoleNamesByPtr(roles, clusterRoles)
		r["roles"] = result{
			Total: len(roleNames),
			Items: roleNames,
		}
		r["clusterRoles"] = result{
			Total: len(clusterRoleNames),
			Items: clusterRoleNames,
		}
	}

	response.SuccessReturn(c, r)
}

// getUsersByRole get all of roles and cluster roles bind to user, with non empty
// namespace will match both Role and ClusterRole, otherwise only clusterRole
// will be matched.
// @Summary Get users
// @Description  get all of roles and cluster roles bind to user, with non empty namespace will match both Role and ClusterRole, otherwise only clusterRole
// @Tags authorization
// @Param role query string false "role name"
// @Param namespace query string false "namespace name"
// @Param details query string false "details true or false"
// @Success 200 {object} result "{"total":1,"items":["admin"]}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/users [get]
func (h *handler) getUsersByRole(c *gin.Context) {
	roleName := c.Query("role")
	ns := c.Query("namespace")
	details := c.Query("details")

	role := rbacv1.RoleRef{
		Name:     roleName,
		APIGroup: constants.K8sGroupRBAC,
		Kind:     constants.K8sKindClusterRole,
	}

	if len(ns) > 0 {
		role.Kind = constants.K8sKindRole
	}

	users, err := h.UsersFor(role, ns)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	r := result{Total: len(users)}

	if details == "true" {
		r.Items = users
	} else {
		r.Items = makeUserNames(users)
	}

	response.SuccessReturn(c, r)
}

// getTenantByUser get all visible tenant for user
// @Summary Get visible tenant
// @Description get all visible tenant for user
// @Tags authorization
// @Param user query string true "user name"
// @Success 200 {object} result "{"total":4,"items":[{"kind":"Tenant","apiVersion":"tenant.kubecube.io/v1","metadata":{"name":"tenant-1","uid":"103a636a-1532-4eb6-a5d1-695fb4007c5a","resourceVersion":"34659","generation":2,"creationTimestamp":"2022-04-28T08:57:33Z","annotations":{"kubecube.io/sync":"1"},"managedFields":[{"manager":"Mozilla","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:57:33Z","fieldsType":"FieldsV1","fieldsV1":{"f:spec":{".":{},"f:displayName":{}}}},{"manager":"cube","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:57:33Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:kubecube.io/sync":{}}},"f:spec":{"f:namespace":{}},"f:status":{}}}]},"spec":{"displayName":"tenant-1","namespace":"kubecube-tenant-tenant-1"},"status":{}},{"kind":"Tenant","apiVersion":"tenant.kubecube.io/v1","metadata":{"name":"tenant-2","uid":"31de5d32-22f0-445a-9d32-27f87fb82d53","resourceVersion":"24174","generation":2,"creationTimestamp":"2022-04-28T08:17:29Z","annotations":{"kubecube.io/sync":"1"},"managedFields":[{"manager":"Mozilla","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:17:29Z","fieldsType":"FieldsV1","fieldsV1":{"f:spec":{".":{},"f:displayName":{}}}},{"manager":"cube","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:17:29Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:kubecube.io/sync":{}}},"f:spec":{"f:namespace":{}},"f:status":{}}}]},"spec":{"displayName":"tenant-2","namespace":"kubecube-tenant-tenant-2"},"status":{}},{"kind":"Tenant","apiVersion":"tenant.kubecube.io/v1","metadata":{"name":"tenant-3","uid":"a5756286-bf2b-4094-8c67-c65b4cd2fe7c","resourceVersion":"30156","generation":2,"creationTimestamp":"2022-04-28T08:40:28Z","annotations":{"kubecube.io/sync":"1"},"managedFields":[{"manager":"Mozilla","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:40:28Z","fieldsType":"FieldsV1","fieldsV1":{"f:spec":{".":{},"f:displayName":{}}}},{"manager":"cube","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:40:28Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:kubecube.io/sync":{}}},"f:spec":{"f:namespace":{}},"f:status":{}}}]},"spec":{"displayName":"tenant-3","namespace":"kubecube-tenant-tenant-3"},"status":{}},{"kind":"Tenant","apiVersion":"tenant.kubecube.io/v1","metadata":{"name":"tenant-4","uid":"0e30568f-1a91-41de-9991-deaa987245eb","resourceVersion":"2936367","generation":2,"creationTimestamp":"2022-05-06T03:35:55Z","annotations":{"kubecube.io/sync":"1"},"managedFields":[{"manager":"Mozilla","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-05-06T03:35:55Z","fieldsType":"FieldsV1","fieldsV1":{"f:spec":{".":{},"f:displayName":{}}}},{"manager":"cube","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-05-06T03:35:55Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:kubecube.io/sync":{}}},"f:spec":{"f:namespace":{}},"f:status":{}}}]},"spec":{"displayName":"tenant-4","namespace":"kubecube-tenant-tenant-4"},"status":{}}]}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/tenants [get]
func (h *handler) getTenantByUser(c *gin.Context) {
	userName := c.Query("user")
	ctx := c.Request.Context()

	if len(userName) == 0 {
		userName = c.GetString(constants.UserName)
	}

	res, err := GetVisibleTenants(ctx, h.Client, userName)
	if err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusNotFound, err.Error()))
		return
	}

	sort.SliceStable(res, func(i, j int) bool {
		return res[i].CreationTimestamp.Time.After(res[j].CreationTimestamp.Time)
	})

	response.SuccessReturn(c, result{Total: len(res), Items: res})
}

// getProjectByUser get all visible project for user under tenant
// @Summary Get projects
// @Description get all visible project for user under tenant
// @Tags authorization
// @Param user query string true "user name"
// @Param tenant query string true "tenant name"
// @Success 200 {object} result "{"total":1,"items":[{"kind":"Project","apiVersion":"tenant.kubecube.io/v1","metadata":{"name":"project-1","uid":"bd1d139f-2c22-481b-ad26-a0905eb70651","resourceVersion":"34703","generation":2,"creationTimestamp":"2022-04-28T08:57:41Z","labels":{"kubecube.io/tenant":"tenant-1"},"annotations":{"kubecube.io/sync":"1"},"managedFields":[{"manager":"Mozilla","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:57:41Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:labels":{".":{},"f:kubecube.io/tenant":{}}},"f:spec":{".":{},"f:description":{},"f:displayName":{}}}},{"manager":"cube","operation":"Update","apiVersion":"tenant.kubecube.io/v1","time":"2022-04-28T08:57:41Z","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:annotations":{".":{},"f:kubecube.io/sync":{}}},"f:spec":{"f:namespace":{}},"f:status":{}}}]},"spec":{"displayName":"project-1","description":"project-1","namespace":"kubecube-project-project-1"},"status":{}}]}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/projects [get]
func (h *handler) getProjectByUser(c *gin.Context) {
	userName := c.Query("user")
	if len(userName) == 0 {
		userName = c.GetString(constants.UserName)
	}
	tenantArray := c.Query("tenant")
	cli := h.Client
	user := user.User{}
	err := h.Client.Cache().Get(c, types.NamespacedName{Name: userName}, &user)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	projectList := tenantv1.ProjectList{}
	err = cli.Cache().List(c, &projectList)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	res := getUserProjects(&user, &projectList, tenantArray)
	sort.SliceStable(res, func(i, j int) bool {
		return res[i].CreationTimestamp.Time.After(res[j].CreationTimestamp.Time)
	})

	response.SuccessReturn(c, result{Total: len(res), Items: res})
}

func getUserProjects(user *user.User, projectList *tenantv1.ProjectList, tenantArray string) []tenantv1.Project {
	res := make([]tenantv1.Project, 0)
	tenants := strings.Split(tenantArray, "|")
	if len(tenantArray) == 0 {
		tenants = nil
	}

	tenantQuerySet := sets.NewString(tenants...)
	projectSet := sets.NewString()
	for _, p := range user.Status.BelongProjectInfos {
		projectSet.Insert(p.Project)
	}
	tenantSet := sets.NewString(user.Status.BelongTenants...)
	isUserPlatform := user.IsUserPlatformScope()

	for _, p := range projectList.Items {
		t, ok := p.Labels[constants.TenantLabel]
		if !ok {
			continue
		}
		// project will be added if matched conditions follow:
		// 1. user is platform admin
		// 2. user's belong projects had this queried project
		// 3. user's belong tenants had this queried tenant
		if !isUserPlatform && !user.Status.PlatformAdmin && !projectSet.Has(p.Name) && !tenantSet.Has(t) {
			continue
		}

		// no need tenants filter
		if tenants == nil {
			res = append(res, p)
			continue
		}

		// do tenants filter: only added projects under tenants
		if tenantQuerySet.Has(t) {
			res = append(res, p)
		}
	}
	return res
}

// getIdentity show a user identity of platform, tenant, project or reviewer
// @Summary Show identity
// @Description show a user identity of platform, tenant, project or reviewer
// @Tags authorization
// @Param user query string true "user name"
// @Success 200 {object} map[string]bool "{"platformAdmin":true,"tenantAdmin":true,"projectAdmin":true,"reviewer":false}"
// @Router /api/v1/cube/authorization/identities [get]
func (h *handler) getIdentity(c *gin.Context) {
	userName := c.Query("user")

	if len(userName) == 0 {
		userName = c.GetString(constants.UserName)
	}

	r := make(map[string]bool)

	u := &user.User{}
	err := h.Cache().Get(context.Background(), types.NamespacedName{Name: userName}, u)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	r["platformAdmin"] = isPlatformAdmin(u)
	r["tenantAdmin"] = isTenantAdmin(u)
	r["projectAdmin"] = isProjectAdmin(u)
	// The reviewer is a fourth identity, not a weaker administrator: it opens the
	// request centre and nothing else. The console's page policy names it
	// separately so a reviewer never inherits an administrator's pages.
	r["reviewer"] = isReviewer(u)

	response.SuccessReturn(c, r)
}

// createBinds create roleBinding and clusterRoleBinding
// @Summary Create roleBinding
// @Description create roleBinding and clusterRoleBinding
// @Tags authorization
// @Param roleBinding body rbacv1.RoleBinding true "roleBinding data"
// @Success 200 {string} string "success"
// @Failure 400 {object} errcode.ErrorInfo
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/bindings [post]
func (h *handler) createBinds(c *gin.Context) {
	cli := h.Client
	ctx := c.Request.Context()

	roleBinding := &rbacv1.RoleBinding{}
	err := c.ShouldBindJSON(roleBinding)
	if err != nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}
	if len(roleBinding.Subjects) != 1 {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// translate rolebinding to scopebinding
	scopeType, scopeName, role, userName, err := transition.TransBinding(roleBinding.Labels, roleBinding.Subjects[0], roleBinding.RoleRef)
	if err != nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// A binding grants a role inside a scope, so the caller has to administer
	// that scope: a tenant administrator binding somebody into another tenant is
	// the mistake this refuses.
	caller, err := h.callerOf(c)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	if !h.reachesScope(caller, scopeType, scopeName) {
		response.FailReturn(c, errcode.ForbiddenErr)
		return
	}

	// add user scope binding
	u := &user.User{}
	err = cli.Cache().Get(ctx, types.NamespacedName{Name: userName}, u)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	transition.AddUserScopeBindings(u, scopeType, scopeName, role)

	err = transition.UpdateUserSpec(ctx, cli.Direct(), u)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	response.SuccessJsonReturn(c, "success")
}

// deleteBinds delete roleBinding and clusterRoleBinding
// @Summary Delete roleBinding
// @Description delete roleBinding and clusterRoleBinding
// @Tags authorization
// @Param name query string true "roleBinding name"
// @Param namespace query string true "roleBinding namespace"
// @Success 200 {string} string "success"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/bindings [delete]
func (h *handler) deleteBinds(c *gin.Context) {
	cli := h.Client
	ctx := c.Request.Context()

	key := types.NamespacedName{
		Name:      c.Query("name"),
		Namespace: c.Query("namespace"),
	}

	roleBinding := rbacv1.RoleBinding{}
	err := cli.Cache().Get(ctx, key, &roleBinding)
	if err != nil {
		if errors.IsNotFound(err) {
			response.SuccessJsonReturn(c, "resource has been deleted")
			return
		}
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	// translate rolebinding to scopebinding
	scopeType, scopeName, role, userName, err := transition.TransBinding(roleBinding.Labels, roleBinding.Subjects[0], roleBinding.RoleRef)
	if err != nil {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// Removing a binding is the same authority as making one.
	caller, err := h.callerOf(c)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}
	if !h.reachesScope(caller, scopeType, scopeName) {
		response.FailReturn(c, errcode.ForbiddenErr)
		return
	}

	// remove user scope binding
	u := &user.User{}
	err = cli.Cache().Get(ctx, types.NamespacedName{Name: userName}, u)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	transition.RemoveUserScopeBindings(u, scopeType, scopeName, role)

	err = transition.UpdateUserSpec(ctx, cli.Direct(), u)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	response.SuccessJsonReturn(c, "success")
}

// getClusterRolesByLevel gets the clusterRoles a tenancy level owns
// @Summary Get roleBinding
// @Description get clusterRoles by level
// @Tags authorization
// @Param level query string true "tenancy level"
// @Success 200 {object} result "{"total":1,"items":[{"kind":"ClusterRole","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"name":"platform-admin","uid":"87851558-7247-4e17-94fa-bf9ddcb48387","resourceVersion":"793","creationTimestamp":"2022-04-28T06:41:26Z","labels":{"app.kubernetes.io/managed-by":"Helm","kubecube.io/rbac":"true","kubecube.io/role":"platform"},"annotations":{"kubecube.io/sync":"true","meta.helm.sh/release-name":"kubecube","meta.helm.sh/release-namespace":"default"},"managedFields":[{"manager":"clusterrole-aggregation-controller","operation":"Apply","apiVersion":"rbac.authorization.k8s.io/v1","time":"2022-04-28T06:41:26Z","fieldsType":"FieldsV1","fieldsV1":{"f:rules":{}}},{"manager":"Go-http-client","operation":"Update","apiVersion":"rbac.authorization.k8s.io/v1","time":"2022-04-28T06:41:26Z","fieldsType":"FieldsV1","fieldsV1":{"f:aggregationRule":{".":{},"f:clusterRoleSelectors":{}},"f:metadata":{"f:annotations":{".":{},"f:kubecube.io/sync":{},"f:meta.helm.sh/release-name":{},"f:meta.helm.sh/release-namespace":{}},"f:labels":{".":{},"f:app.kubernetes.io/managed-by":{},"f:kubecube.io/rbac":{},"f:kubecube.io/role":{}}}}}]},"rules":[{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods/attach"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods/execescalate"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods/exec"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods/portforward"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods/proxy"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["pods/log"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["replicationcontrollers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["replicationcontrollers/scale"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["replicationcontrollers/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["persistentvolumeclaims"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["persistentvolumeclaims/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["configmaps"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["endpoints"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["endpointslices"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["secrets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["services"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["services/proxy"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["services/status"]},{"verbs":["impersonate","get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["serviceaccounts"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["daemonsets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["daemonsets/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["deployments"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["deployments/rollback"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["deployments/scale"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["deployments/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["statefulsets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["statefulsets/scale"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["statefulsets/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["replicasets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["replicasets/scale"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["replicasets/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["controllerrevisions"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["horizontalpodautoscalers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["horizontalpodautoscalers/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["verticalpodautoscalercheckpoints"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["verticalpodautoscalers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["cronjobs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["cronjobs/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["jobs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["jobs/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ingresses"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ingresses/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["networkpolicies"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ingressclasses"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["poddisruptionbudgets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["poddisruptionbudgets/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["nodes"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["persistentvolumes"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["storageclasses"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["bindings"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["events"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["limitranges"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["resourcequotas"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["resourcequotas/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["namespaces"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["namespaces/status"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["localsubjectaccessreviews"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["selfsubjectaccessreviews"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["selfsubjectrulesreviews"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["subjectaccessreviews"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["rolebindings"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["roles"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["clusterrolebindings"]},{"verbs":["create","delete","deletecollection","get","list","patch","update","watch"],"apiGroups":["*"],"resources":["clusterroles"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["customresourcedefinitions"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["componentstatuses"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["podtemplates"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["mutatingwebhookconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["validatingwebhookconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["apiservices"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["tokenreviews"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["certificatesigningrequests"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["leases"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["flowschemas"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["prioritylevelconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["runtimeclasses"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["priorityclasses"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["csidrivers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["csinodes"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["volumeattachments"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["podsecuritypolicies"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["cuberesourcequota"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["cuberesourcequota/finalizers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["cuberesourcequota/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["clusters"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["clusters/finalizers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["tenants"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["tenants/finalizers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["tenants/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["projects"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["projects/finalizers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["projects/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["users"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["users/finalizers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["users/status"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["keys"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["hotplugs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["externalresources"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["dashboards"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["alertmanagerconfigs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["alertmanagers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["podmonitors"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["probes"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["prometheuses"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["prometheusrules"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["servicemonitors"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["thanosrulers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["bgpconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["bgppeers"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["blockaffinities"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["clusterinformations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["felixconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["globalnetworkpolicies"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["globalnetworksets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["hostendpoints"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ipamblocks"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ipamconfigs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ipamhandles"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ippools"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["kubecontrollersconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["networksets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["hierarchyconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["hncconfigurations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["subnamespaceanchors"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["catalogsources"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["clusterserviceversions"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["installplans"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["operatorconditions"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["operatorgroups"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["operators"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["subscriptions"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["packagemanifests"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["nodelogconfigs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["logconfigs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["cephs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["nfs"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ipallocations"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["ipranges"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["podstickyips"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["subnets"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["contactgroups"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["notifypolicies"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["notifytemplates"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["silencerules"]},{"verbs":["get","list","watch","create","delete","deletecollection","patch","update"],"apiGroups":["*"],"resources":["loadbalancers"]}],"aggregationRule":{"clusterRoleSelectors":[{"matchLabels":{"rbac.authorization.k8s.io/aggregate-to-platform-admin":"true"}}]}}]}"
// @Failure 500 {object} errcode.ErrorInfo
// @Router /api/v1/cube/authorization/clusterroles [get]
func (h *handler) getClusterRolesByLevel(c *gin.Context) {
	level := c.Query("level")

	labelSelector, err := labels.Parse(fmt.Sprintf("%v=%v", constants.RoleLabel, level))
	if err != nil {
		errcode.ParamsInvalid(fmt.Errorf("level:%v", level))
		return
	}

	clusterRoleList := rbacv1.ClusterRoleList{}
	err = h.Client.Cache().List(c.Request.Context(), &clusterRoleList, &client.ListOptions{LabelSelector: labelSelector})
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	r := result{
		Total: len(clusterRoleList.Items),
		Items: clusterRoleList.Items,
	}

	response.SuccessReturn(c, r)
}

type attributes struct {
	Cluster         string `json:"cluster,omitempty"`
	User            string `json:"user,omitempty"`
	Verb            string `json:"verb,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	APIGroup        string `json:"apiGroup,omitempty"`
	APIVersion      string `json:"apiVersion,omitempty"`
	Resource        string `json:"resource,omitempty"`
	Subresource     string `json:"subresource,omitempty"`
	Name            string `json:"name,omitempty"`
	ResourceRequest bool   `json:"resourceRequest,omitempty"`
	Path            string `json:"path,omitempty"`
}

// authorization is out way for authorize by KubeCube
func (h *handler) authorization(c *gin.Context) {
	a := &attributes{}
	err := c.ShouldBindJSON(a)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	record := &authorizer.AttributesRecord{
		User:            &userinfo.DefaultInfo{Name: a.User},
		Verb:            a.Verb,
		Namespace:       a.Namespace,
		APIGroup:        a.APIGroup,
		APIVersion:      a.APIVersion,
		Resource:        a.Resource,
		Subresource:     a.Subresource,
		Name:            a.Name,
		ResourceRequest: a.ResourceRequest,
		Path:            a.Path,
	}

	// do auth access in local cluster by default
	// todo: remove it as soon as other caller complete retrofit
	if len(a.Cluster) == 0 {
		a.Cluster = constants.LocalCluster
	}

	// The namespace-grain credential cannot impersonate the console user, so
	// the member RBAC has no answer for them. Use the pivot's platform
	// administrator boundary, as AccessAllow does.
	if isGrain, allowed := access.NamespaceGrainUserAllowed(a.Cluster, a.User); isGrain {
		response.SuccessReturn(c, allowed)
		return
	}

	cli := clients.Interface().Kubernetes(a.Cluster)
	if cli == nil {
		response.FailReturn(c, errcode.ClusterNotFoundError(a.Cluster))
		return
	}

	rbacResolver := &rbac.DefaultResolver{Cache: cli.Cache()}
	d, _, err := rbacResolver.Authorize(c.Request.Context(), record)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	response.SuccessReturn(c, d == authorizer.DecisionAllow)
}

type resourcesAccessInfos struct {
	Cluster string `json:"cluster"`
	Infos   []struct {
		Resource  string `json:"resource"`
		Operator  string `json:"operator"`
		Namespace string `json:"namespace"`
	} `json:"infos"`
}

// resourcesGate tells if given resources can access
func (h *handler) resourcesGate(c *gin.Context) {
	data := &resourcesAccessInfos{}
	if err := c.ShouldBindJSON(data); err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	user := c.GetString(constants.UserName)
	result := make(map[string]bool)

	if data.Cluster == "" {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// Mirror AccessAllow: a namespace-grain member's RBAC is not consulted for
	// a console user, because its credential cannot impersonate that user. The
	// platform administrator set is the whole pivot-side boundary.
	if isGrain, allowed := access.NamespaceGrainUserAllowed(data.Cluster, user); isGrain {
		for _, info := range data.Infos {
			if info.Resource == "" {
				continue
			}
			result[info.Resource] = allowed
		}
		response.SuccessReturn(c, result)
		return
	}

	r := rbac.NewDefaultResolver(data.Cluster)

	for _, info := range data.Infos {
		if info.Resource == "" || info.Operator == "" {
			continue
		}
		// note:we just sort up auth to write and read, take care of it
		var verb string
		if info.Operator == "write" {
			verb = "create"
		}
		if info.Operator == "read" {
			verb = "get"
		}
		record := &authorizer.AttributesRecord{
			User:            &userinfo.DefaultInfo{Name: user},
			Verb:            verb,
			Namespace:       info.Namespace,
			Resource:        info.Resource,
			ResourceRequest: true,
		}
		d, _, err := r.Authorize(c.Request.Context(), record)
		if err != nil {
			response.FailReturn(c, errcode.BadRequest(err))
			return
		}
		result[info.Resource] = d == authorizer.DecisionAllow
	}

	response.SuccessReturn(c, result)
}

// delScopeMembers removes one scope binding from a user. The user CRD is the
// source of truth for bindings, so warden reconciles the RBAC objects from it.
func (h *handler) delScopeMembers(c *gin.Context) {
	scopeType := c.Query("scopetype")
	scopeName := c.Query("scopename")
	username := c.Query("user")
	ctx := c.Request.Context()

	clog.Info("[DEBUG] request params: scopetype: %v, scopename: %v, user: %v", scopeType, scopeName, username)

	// remove user scope binding
	u := &user.User{}
	err := h.Cache().Get(ctx, types.NamespacedName{Name: username}, u)
	if err != nil {
		if errors.IsNotFound(err) {
			response.SuccessJsonReturn(c, "resource has been deleted")
			return
		}
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	clog.Info("[DEBUG] user binding: %v", u.Spec.ScopeBindings)

	newScopeBindings := []user.ScopeBinding{}
	for _, binding := range u.Spec.ScopeBindings {
		clog.Info("[DEBUG]range binding: %v, %v", binding.ScopeName, binding.ScopeType)
		if binding.ScopeName == scopeName && string(binding.ScopeType) == scopeType {
			clog.Info("remove ScopeBinding for user %v: type (%v), scope (%v), role (%v))", u.Name, scopeType, scopeName, binding.Role)
			continue
		}
		newScopeBindings = append(newScopeBindings, binding)
	}
	u.Spec.ScopeBindings = newScopeBindings

	err = transition.UpdateUserSpec(ctx, h.Direct(), u)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	response.SuccessJsonReturn(c, "success")
}

// getScopeMembers lists the users holding a binding on one scope, optionally
// narrowed to a single role.
func (h *handler) getScopeMembers(c *gin.Context) {
	scopeType := c.Query("scopetype")
	scopeName := c.Query("scopename")
	role := c.Query("role")

	userList := user.UserList{}
	err := h.Cache().List(c.Request.Context(), &userList)
	if err != nil {
		clog.Error(err.Error())
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	matchedUsers := []user.User{}
	for _, u := range userList.Items {
		for _, binding := range u.Spec.ScopeBindings {
			if binding.ScopeType != user.BindingScopeType(scopeType) {
				continue
			}
			if role != "" && binding.Role != role {
				continue
			}
			if binding.ScopeName != scopeName {
				continue
			}
			matchedUsers = append(matchedUsers, u)
		}
	}

	sort.SliceStable(matchedUsers, func(i, j int) bool {
		return matchedUsers[i].Name < matchedUsers[j].Name
	})

	r := result{
		Total: len(matchedUsers),
		Items: matchedUsers,
	}

	response.SuccessReturn(c, r)
}
