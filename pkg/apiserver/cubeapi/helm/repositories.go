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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/uuid"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	hs "github.com/kubecube-io/kubecube/pkg/helmsource"
)

type repoView struct {
	hs.Repository
	Digest  string `json:"digest,omitempty"`
	Synced  bool   `json:"synced"`
	Updated string `json:"updated"`
}
type savedRepo struct {
	repoView
	ID     string
	Grants map[string]string
}
type repoInput struct {
	repoView
	Package []byte `json:"data,omitempty"`
}

func (s *session) granted(r savedRepo) bool {
	return !s.restricted && s.projectUID != "" && r.Enabled && r.Synced && r.Grants[s.project] == s.projectUID
}
func repositories(s *session) (interface{}, error) {
	rows, err := s.store.list(s.ctx, "repo", "")
	if err != nil {
		return nil, err
	}
	items := []repoView{}
	for _, v := range rows {
		var r savedRepo
		if err = json.Unmarshal(v.Data["record"], &r); err != nil {
			return nil, err
		}
		if s.scope != "" {
			if !s.granted(r) {
				continue
			}
			r.Projects = nil
			r.Credential = ""
		}
		items = append(items, r.repoView)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return gin.H{"items": items}, nil
}
func (s *session) loadRepo(name string) (savedRepo, *corev1.Secret, error) {
	var r savedRepo
	if !valid(name) {
		return r, nil, bad("请填写有效的仓库名")
	}
	row, err := s.store.load(s.ctx, "repo", hash(name), &r)
	if err != nil || row == nil {
		return r, row, err
	}
	if r.Name != name || r.ID == "" {
		return r, nil, conflict("仓库身份不一致")
	}
	r.Data = row.Data["package"]
	return r, row, nil
}
func (s *session) auth(r hs.Repository) (hs.Auth, error) {
	var a hs.Auth
	if r.Credential == "" {
		return a, nil
	}
	if !valid(r.Credential) {
		return a, bad("凭据应为有效的 Secret 名称")
	}
	key := client.ObjectKey{Namespace: s.store.ns, Name: r.Credential}
	secret := &corev1.Secret{}
	if err := s.store.Get(s.ctx, key, secret); err != nil || secret.Labels["helm.kubecube.io/credential"] != "true" {
		return a, bad("未找到已标记的 Helm 仓库凭据")
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Host == "" || !strings.EqualFold(secret.Annotations["helm.kubecube.io/host"], u.Host) {
		return a, bad("凭据授权主机与仓库地址不匹配")
	}
	a.Username = string(secret.Data["username"])
	a.Password = string(secret.Data["password"])
	if a.Password == "" {
		return hs.Auth{}, bad("凭据缺少 password 字段")
	}
	return a, nil
}
func (s *session) checkRepo(r hs.Repository) error {
	if hs.Validate(r) != nil {
		return bad("仓库地址不正确，请使用 HTTPS、OCI 地址或离线包")
	}
	a, err := s.auth(r)
	if err != nil {
		return err
	}
	if _, err := hs.Browse(s.ctx, r, a, hs.Selection{}); err != nil {
		return bad("仓库连接或解析失败，请检查地址、只读凭据、默认分支或离线包内容")
	}
	return nil
}
func (s *session) repoInput() (savedRepo, *corev1.Secret, error) {
	var input repoInput
	if err := s.decode(&input); err != nil {
		return savedRepo{}, nil, err
	}
	r, row, err := s.loadRepo(input.Name)
	if err != nil {
		return r, nil, err
	}
	if row != nil {
		if r.URL != input.URL || r.Type != input.Type || len(input.Package) > 0 {
			return r, nil, conflict("仓库地址、类型和离线包不可覆盖，请新增仓库")
		}
	} else {
		r.ID = string(uuid.NewUUID())
		r.Data = input.Package
	}
	if input.Type != "offline" && len(input.Package) > 0 {
		return r, nil, bad("仅离线仓库允许上传 Chart 包")
	}
	if input.Type == "offline" {
		if len(r.Data) == 0 || len(r.Data) > 950*1024 {
			return r, nil, bad("请选择 950 KiB 以内的离线包")
		}
		r.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(r.Data))
		if input.Digest != "" && r.Digest != input.Digest {
			return r, nil, bad("离线包 SHA-256 摘要不匹配")
		}
	}
	input.Data = r.Data
	if input.Credential != r.Credential || !r.Enabled && input.Enabled {
		r.Synced = false
	}
	r.Repository = input.Repository
	return r, row, nil
}
func testRepository(s *session) (interface{}, error) {
	r, _, err := s.repoInput()
	if err != nil {
		return nil, err
	}
	return nil, s.checkRepo(r.Repository)
}
func putRepository(s *session) (interface{}, error) {
	r, row, err := s.repoInput()
	if err != nil {
		return nil, err
	}
	if r.Name != s.Param("name") || len(r.Projects) > 500 {
		return nil, bad("仓库名称不一致或项目过多")
	}
	if !r.Synced {
		if err = s.checkRepo(r.Repository); err != nil {
			return nil, err
		}
		r.Synced = true
	}
	grants := map[string]string{}
	for _, name := range r.Projects {
		if !valid(name) || grants[name] != "" {
			return nil, bad("请检查项目名称，不能重复授权")
		}
		p := &tenantv1.Project{}
		if err = s.store.Get(s.ctx, client.ObjectKey{Name: name}, p); err != nil || p.UID == "" || p.DeletionTimestamp != nil {
			return nil, bad("项目不存在或已删除，请刷新授权列表")
		}
		grants[name] = string(p.UID)
	}
	r.Grants = grants
	r.Updated = now()
	return nil, s.store.save(s.ctx, "repo", hash(r.Name), "", row, r, r.Data)
}
func syncRepository(s *session) (interface{}, error) {
	r, row, err := s.loadRepo(s.Param("name"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, notFound()
	}
	if err = s.checkRepo(r.Repository); err != nil {
		return nil, err
	}
	r.Synced = true
	r.Updated = now()
	return nil, s.store.save(s.ctx, "repo", hash(r.Name), "", row, r, r.Data)
}
func deleteRepository(s *session) (interface{}, error) {
	r, row, err := s.loadRepo(s.Param("name"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, notFound()
	}
	if r.Enabled || len(r.Grants) > 0 {
		return nil, conflict("删除前请停用仓库并撤销全部项目授权")
	}
	records, err := s.store.list(s.ctx, "release", "")
	if err != nil {
		return nil, err
	}
	for _, v := range records {
		var t track
		if err = json.Unmarshal(v.Data["record"], &t); err != nil {
			return nil, err
		}
		if t.ActiveRepo == r.Name || t.UID != "" && t.Sources[t.UID].Repo == r.Name {
			return nil, conflict("仍有实例或进行中的变更引用该仓库")
		}
	}
	return nil, s.store.remove(s.ctx, row)
}

func (s *session) source(name string) (savedRepo, hs.Auth, error) {
	r, row, err := s.loadRepo(name)
	if err != nil {
		return r, hs.Auth{}, err
	}
	if row == nil || !s.granted(r) {
		return r, hs.Auth{}, denied()
	}
	a, err := s.auth(r.Repository)
	return r, a, err
}
func catalog(s *session) (interface{}, error) {
	var q hs.Selection
	if err := s.decode(&q); err != nil {
		return nil, err
	}
	r, a, err := s.source(q.Repo)
	if err != nil {
		return nil, err
	}
	data, err := hs.Browse(s.ctx, r.Repository, a, q)
	if err != nil {
		return nil, bad("无法读取仓库目录，请检查引用、同步状态与仓库授权")
	}
	return data, nil
}
func (s *session) artifact(q hs.Selection, id string) (hs.Artifact, string, error) {
	r, a, err := s.source(q.Repo)
	if err != nil {
		return hs.Artifact{}, "", err
	}
	if id != "" && r.ID != id {
		return hs.Artifact{}, "", conflict("仓库已重建，请重新选择 Chart")
	}
	art, err := hs.Resolve(s.ctx, r.Repository, a, q)
	if err != nil {
		return hs.Artifact{}, "", conflict("无法校验所选 Chart、提交、Values 文件或摘要，请重新选择")
	}
	return art, r.ID, nil
}
func resolve(s *session) (interface{}, error) {
	var q hs.Selection
	if err := s.decode(&q); err != nil {
		return nil, err
	}
	art, _, err := s.artifact(q, "")
	if err != nil {
		return nil, err
	}
	out := gin.H{"selection": art.Selection}
	if s.rights.Values {
		out["values"] = agenthelm.RedactValues(art.Values)
		out["defaults"] = agenthelm.RedactValues(art.Chart.Values)
	}
	return out, nil
}

type policy struct {
	RequireApproval     bool     `json:"requireApproval"`
	ProtectedNamespaces []string `json:"protectedNamespaces"`
}

func (s *session) policy() (policy, error) {
	p := policy{ProtectedNamespaces: []string{"prod", "production", "*-prod"}}
	_, err := s.store.load(s.ctx, "policy", "default", &p)
	return p, err
}
func readPolicy(s *session) (interface{}, error) { return s.policy() }
func putPolicy(s *session) (interface{}, error) {
	var p policy
	if err := s.decode(&p); err != nil {
		return nil, err
	}
	if p.ProtectedNamespaces == nil || len(p.ProtectedNamespaces) > 200 {
		return nil, bad("请提供受保护的空间列表")
	}
	for _, pattern := range p.ProtectedNamespaces {
		if !valid(strings.ReplaceAll(pattern, "*", "a")) {
			return nil, bad("空间规则只支持名称与 * 通配符")
		}
	}
	row, err := s.store.load(s.ctx, "policy", "default", nil)
	if err != nil {
		return nil, err
	}
	return p, s.store.save(s.ctx, "policy", "default", "", row, p, nil)
}
func (s *session) needsApproval(action string) (bool, error) {
	if s.production || action == "uninstall" {
		return true, nil
	}
	p, err := s.policy()
	if err != nil {
		return false, err
	}
	for _, v := range p.ProtectedNamespaces {
		if ok, _ := path.Match(v, s.namespace); ok {
			return true, nil
		}
	}
	return p.RequireApproval, nil
}
