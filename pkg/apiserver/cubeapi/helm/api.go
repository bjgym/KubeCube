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

package helm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	membership "github.com/kubecube-io/kubecube/pkg/utils/transition"
	wh "github.com/kubecube-io/kubecube/pkg/workspacehelm"
)

type permissions struct {
	Write  bool `json:"write"`
	Admin  bool `json:"admin"`
	Values bool `json:"values"`
}
type runtime interface {
	List(context.Context) ([]wh.Release, error)
	Get(context.Context, string, int) (wh.Release, error)
	History(context.Context, string) ([]wh.Release, error)
	Plan(context.Context, wh.Request) (wh.Plan, error)
	Execute(context.Context, wh.Request, string) error
}
type session struct {
	*gin.Context
	ctx                                                          context.Context
	store                                                        store
	user, cluster, namespace, project, tenant, scope, projectUID string
	rights                                                       permissions
	restricted                                                   bool
	runtime                                                      runtime
	resourceClient                                               func() (client.Client, error)
}
type endpoint func(*session) (interface{}, error)

func Register(router *gin.Engine) {
	register(router, openSession)
}
func register(router *gin.Engine, open func(*gin.Context, bool) (*session, error)) {
	group := router.Group(constants.ApiPathRoot + "/helm")
	route := func(method, path string, h endpoint) {
		group.Handle(method, path, func(c *gin.Context) {
			// The audit trail records the verb and scope. Neither the uploaded Chart
			// nor Values from a preview belong in the generic response log.
			c.Header("Cache-Control", "no-store")
			c.Set(constants.EventRespBody, "")
			c.Set(constants.EventName, "Helm "+method+" "+path)
			if c.GetString(constants.UserName) == "" {
				c.AbortWithStatusJSON(401, gin.H{"message": "请先登录"})
				return
			}
			s, err := open(c, strings.HasPrefix(path, "/admin/"))
			var out interface{}
			if err == nil {
				out, err = h(s)
			}
			if err != nil {
				status, message := responseError(err)
				c.AbortWithStatusJSON(status, gin.H{"message": message})
				return
			}
			if out == nil {
				out = gin.H{"ok": true}
			}
			c.JSON(200, out)
		})
	}
	route("GET", "/releases", inventory)
	route("GET", "/releases/:name", detail)
	route("GET", "/releases/:name/history", history)
	route("GET", "/releases/:name/events", events)
	route("GET", "/releases/:name/resource", resource)
	route("POST", "/releases/:name/ownership", manage)
	route("GET", "/repositories", repositories)
	route("POST", "/catalog", catalog)
	route("POST", "/resolve", resolve)
	route("POST", "/preview", preview)
	route("GET", "/changes", changes)
	route("GET", "/changes/:id", getChange)
	route("POST", "/changes/:id/submit", submit)
	route("GET", "/admin/repositories", repositories)
	route("POST", "/admin/repositories/test", testRepository)
	route("PUT", "/admin/repositories/:name", putRepository)
	route("POST", "/admin/repositories/:name/sync", syncRepository)
	route("DELETE", "/admin/repositories/:name", deleteRepository)
}

func (s *session) decode(out interface{}) error {
	max := int64(512 * 1024)
	if strings.HasPrefix(s.FullPath(), constants.ApiPathRoot+"/helm/admin/") {
		max = 1500 * 1024
	}
	d := json.NewDecoder(http.MaxBytesReader(s.Writer, s.Request.Body, max))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || !errors.Is(d.Decode(new(interface{})), io.EOF) {
		return bad("请求格式错误或数据过大")
	}
	return nil
}
func valid(v string) bool { return v != "" && len(validation.IsDNS1123Subdomain(v)) == 0 }
func (s *session) allows(verb, resource, group, sub string) bool {
	return access.CheckAuthorize(s.ctx, s.cluster, s.user, authorizer.AttributesRecord{
		User: &userinfo.DefaultInfo{Name: s.user}, Verb: verb, Namespace: s.namespace, APIGroup: group, APIVersion: "v1", Resource: resource, Subresource: sub, ResourceRequest: true,
	}) == nil
}
func openSession(c *gin.Context, admin bool) (*session, error) {
	user := c.GetString(constants.UserName)
	if user == "" || !clients.Ready() || multicluster.Interface() == nil {
		return nil, denied()
	}
	pivot := clients.Interface().Kubernetes(constants.LocalCluster)
	if pivot == nil || pivot.Direct() == nil {
		return nil, denied()
	}
	s := &session{Context: c, ctx: c.Request.Context(), store: store{pivot.Direct(), env.CubeNamespace()}, user: user}
	account := &userv1.User{}
	if err := s.store.Get(s.ctx, client.ObjectKey{Name: user}, account); err != nil || account.DeletionTimestamp != nil {
		return nil, denied()
	}
	s.rights.Admin = userv1.IsPlatformAdmin(account)
	if admin {
		if !s.rights.Admin {
			return nil, denied()
		}
		return s, nil
	}
	s.cluster, s.namespace, s.project, s.tenant = c.Query("cluster"), c.Query("namespace"), c.Query("project"), c.Query("tenant")
	if !valid(s.cluster) || s.cluster == constants.LocalCluster || len(validation.IsDNS1123Label(s.namespace)) != 0 {
		return nil, bad("请选择有效的集群和空间")
	}
	mc, err := multicluster.Interface().Get(s.cluster)
	if err != nil || mc == nil || mc.Config == nil || mc.Client == nil || mc.RawCluster == nil || mc.RawCluster.UID == "" {
		return nil, conflict("集群未注册或不可用")
	}
	if ns, limited := multicluster.NamespaceGrainOf(s.cluster); limited {
		if !s.rights.Admin || ns != s.namespace {
			return nil, denied()
		}
		s.restricted = true
		s.scope = hash(string(mc.RawCluster.UID), ns)
		s.runtime, err = wh.NewReadOnly(mc.Config, s.namespace)
		return s, err
	}
	ns := &corev1.Namespace{}
	if mc.Client.Direct() == nil {
		return nil, denied()
	}
	if err = mc.Client.Direct().Get(s.ctx, types.NamespacedName{Name: s.namespace}, ns); err != nil || ns.UID == "" || ns.DeletionTimestamp != nil {
		return nil, denied()
	}
	if err = s.verifySpace(ns); err != nil {
		return nil, err
	}
	if !s.rights.Admin && !membership.UserBelongsToTenant(account, s.tenant) && !membership.UserBelongsToProject(account, s.project) {
		return nil, denied()
	}
	s.scope = hash(s.cluster, string(mc.RawCluster.UID), string(ns.UID), s.projectUID, s.namespace)
	s.rights.Values = !s.restricted && (s.rights.Admin || s.allows("list", "secrets", "", "") && s.allows("get", "secrets", "", ""))
	userConfig := wh.UserConfig(mc.Config, s.user)
	s.resourceClient = func() (client.Client, error) {
		return client.New(userConfig, client.Options{})
	}
	if !s.rights.Values {
		if !s.rights.Admin && (!s.allows("list", "deployments", "apps", "") || !s.allows("list", "pods", "", "")) {
			return nil, denied()
		}
		// Project viewers receive only the release summary and resource status.
		s.runtime, err = wh.NewReadOnly(mc.Config, s.namespace)
		return s, err
	}
	s.rights.Write = s.rights.Values && (s.rights.Admin || (s.allows("create", "secrets", "", "") && s.allows("update", "secrets", "", "") && s.allows("create", "deployments", "apps", "")))
	s.runtime, err = wh.New(userConfig, s.namespace)
	return s, err
}
func (s *session) verifySpace(ns *corev1.Namespace) error {
	project, ok := ownership.ProjectOf(ns)
	if !ok || ns.Labels[ownership.LevelKey] != string(ownership.LevelSpace) || ns.Name == s.store.ns || strings.HasPrefix(ns.Name, "kube-") {
		if !s.rights.Admin {
			return denied()
		}
		s.restricted = true
		s.project = ""
		return nil
	}
	tenant, _ := ownership.TenantOf(ns)
	if ownership.Inconsistency(ns.Labels) != "" || !valid(s.project) || !valid(s.tenant) || s.project != project || tenant != s.tenant {
		return denied()
	}
	return s.verifyProject(tenant, project)
}
func (s *session) verifyProject(tenant, project string) error {
	p := &tenantv1.Project{}
	if err := s.store.Get(s.ctx, client.ObjectKey{Name: project}, p); err != nil || p.DeletionTimestamp != nil || p.UID == "" || p.Labels[constants.TenantLabel] != tenant {
		return denied()
	}
	s.projectUID = string(p.UID)
	return nil
}

// ChartVersions searches only repositories granted to the current project UID.
func ChartVersions(ctx context.Context, tenant, project, chart string) ([]string, error) {
	s := &session{ctx: ctx, store: store{clients.Interface().Kubernetes(constants.LocalCluster).Direct(), env.CubeNamespace()}, project: project}
	if err := s.verifyProject(tenant, project); err != nil {
		return nil, err
	}
	return s.chartVersions(chart)
}
