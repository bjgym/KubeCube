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
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/uuid"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	hs "github.com/kubecube-io/kubecube/pkg/helmsource"
	wh "github.com/kubecube-io/kubecube/pkg/workspacehelm"
)

type change struct {
	ID             string        `json:"id"`
	Action         string        `json:"action"`
	Name           string        `json:"name"`
	Namespace      string        `json:"namespace"`
	Cluster        string        `json:"cluster"`
	Requester      string        `json:"requester"`
	Status         string        `json:"status"`
	Revision       int           `json:"revision"`
	TargetRevision int           `json:"targetRevision,omitempty"`
	Source         *hs.Selection `json:"source,omitempty"`
	PreviousSource *hs.Selection `json:"previousSource,omitempty"`
	Approval       bool          `json:"approval"`
	Created        string        `json:"created"`
	Updated        string        `json:"updated"`
	Reviewer       string        `json:"reviewer,omitempty"`
	Executor       string        `json:"executor,omitempty"`
	Note           string        `json:"note,omitempty"`
	Comment        string        `json:"comment,omitempty"`
	Message        string        `json:"message,omitempty"`
	Plan           *wh.Plan      `json:"plan,omitempty"`
}

// Only Change is public. Never send Input (which may include new secrets)
// to the approval client. Drop it permanently when the change is terminal.
type record struct {
	Change change
	Input  operation
	RepoID string
}
type decision struct {
	Digest  string `json:"digest"`
	Confirm string `json:"confirm"`
	Note    string `json:"note"`
	Comment string `json:"comment"`
}

func (s *session) saveChange(r record, row *corev1.Secret) error {
	return s.store.save(s.ctx, "change", r.Change.ID, s.scope, row, r, nil)
}
func (s *session) loadChange(id string) (record, *corev1.Secret, error) {
	var r record
	if !valid(id) || len(id) != 36 {
		return r, nil, notFound()
	}
	row, err := s.store.load(s.ctx, "change", id, &r)
	if err != nil {
		return r, nil, err
	}
	if row == nil || row.Labels[scopeKey] != s.scope || r.Change.ID != id || r.Change.Namespace != s.namespace || r.Change.Cluster != s.cluster {
		return record{}, nil, notFound()
	}
	if r.Change.Status == "preview" && r.Change.Requester != s.user {
		return record{}, nil, notFound()
	}
	return r, row, nil
}
func expired(c change) bool {
	at, err := time.Parse(time.RFC3339Nano, c.Created)
	return err != nil || time.Since(at) > 15*time.Minute
}
func getChange(s *session) (interface{}, error) {
	r, _, err := s.loadChange(s.Param("id"))
	if err != nil {
		return nil, err
	}
	if !s.rights.Values {
		r.Change.Plan = nil
	}
	return r.Change, nil
}
func changes(s *session) (interface{}, error) {
	rows, err := s.store.list(s.ctx, "change", s.scope)
	if err != nil {
		return nil, err
	}
	items := []change{}
	for _, row := range rows {
		var r record
		if err = json.Unmarshal(row.Data["record"], &r); err != nil {
			return nil, err
		}
		c := r.Change
		if c.Status == "preview" || c.Cluster != s.cluster || c.Namespace != s.namespace {
			continue
		}
		c.Plan = nil
		items = append(items, c)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Updated > items[j].Updated })
	return gin.H{"items": items}, nil
}

func (s *session) cleanupPreviews() error {
	rows, err := s.store.listPhase(s.ctx, "change", s.scope, "preview")
	if err != nil {
		return err
	}
	active := 0
	for i, row := range rows {
		var r record
		if err := json.Unmarshal(row.Data["record"], &r); err != nil {
			return err
		}
		if r.Change.Status != "preview" {
			continue
		}
		if expired(r.Change) {
			// Delete with preconditions so an intervening submission always wins.
			if err := s.store.remove(s.ctx, &rows[i]); err == nil {
				_ = s.unlock(r.Change)
			}
		} else if r.Change.Requester == s.user {
			active++
		}
	}
	if active >= 30 {
		return conflict("未提交的预览过多，请稍后重试")
	}
	return nil
}
func preview(s *session) (interface{}, error) {
	if !s.rights.Write || s.restricted {
		return nil, denied()
	}
	var op operation
	if err := s.decode(&op); err != nil {
		return nil, err
	}
	if err := s.cleanupPreviews(); err != nil {
		return nil, err
	}
	t, _, err := s.track(op.Name)
	if err != nil {
		return nil, err
	}
	r := record{Input: op, Change: change{ID: string(uuid.NewUUID()), Action: op.Action, Name: op.Name, Namespace: s.namespace, Cluster: s.cluster, Requester: s.user, Status: "preview", Revision: op.Revision, TargetRevision: op.TargetRevision}}
	p, err := s.prepare(&r, t)
	if err != nil {
		return nil, err
	}
	approval, err := s.needsApproval(op.Action)
	if err != nil {
		return nil, err
	}
	plan, err := s.runtime.Plan(s.ctx, p.req)
	if err != nil {
		return nil, err
	}
	if plan.Digest == "" {
		return nil, wh.ErrInvalid
	}
	at := now()
	r.Change.Created, r.Change.Updated, r.Change.Plan, r.Change.Approval = at, at, &plan, approval
	if err = s.saveChange(r, nil); err != nil {
		return nil, err
	}
	return r.Change, nil
}
func (s *session) unlock(c change) error {
	t, row, err := s.track(c.Name)
	if err != nil || t.Active != c.ID {
		return err
	}
	t.Active, t.ActiveRepo = "", ""
	return s.saveTrack(t, row)
}
func transition(s *session) (interface{}, error) {
	var d decision
	if err := s.decode(&d); err != nil {
		return nil, err
	}
	d.Note, d.Comment = strings.TrimSpace(d.Note), strings.TrimSpace(d.Comment)
	if len(d.Note) > 4096 || len(d.Comment) > 4096 {
		return nil, bad("变更说明或审核意见过长")
	}
	r, row, err := s.loadChange(s.Param("id"))
	if err != nil {
		return nil, err
	}
	c := &r.Change
	command := s.Param("command")
	if c.Plan == nil || c.Plan.Digest == "" || r.Input.Name != c.Name || r.Input.Action != c.Action {
		return nil, conflict("此记录不支持变更操作")
	}
	t, trackRow, err := s.track(c.Name)
	if err != nil {
		return nil, err
	}
	if command != "submit" && t.Active != c.ID {
		return nil, conflict("该变更已结束或已失效")
	}
	c.Updated = now()
	switch command {
	case "approve", "reject":
		if !s.rights.Approve || s.user == c.Requester {
			return nil, denied()
		}
		if c.Status != "pending" || !c.Approval {
			return nil, conflict("申请已处理，请刷新变更记录")
		}
		if command == "reject" && d.Comment == "" {
			return nil, bad("请填写拒绝原因")
		}
		c.Reviewer, c.Comment, c.Status = s.user, d.Comment, "approved"
		if command == "reject" {
			c.Status = "rejected"
			r.Input = operation{}
		}
		if err = s.saveChange(r, row); err != nil {
			return nil, err
		}
		if command == "reject" {
			if err = s.unlock(*c); err != nil {
				return nil, err
			}
		}
		return c, nil
	case "submit":
		if !s.rights.Write || s.user != c.Requester {
			return nil, denied()
		}
		if c.Status != "preview" || expired(*c) || d.Digest != c.Plan.Digest {
			return nil, conflict("预览已过期或已提交，请刷新变更记录")
		}
		if c.Action == "uninstall" && d.Confirm != c.Name {
			return nil, bad("请输入完整的实例名称以确认卸载")
		}
		if t.Active != "" {
			return nil, conflict("该实例已有进行中的变更")
		}
		required, err := s.needsApproval(c.Action)
		if err != nil {
			return nil, err
		}
		if required && !c.Approval {
			return nil, conflict("审批规则已变更，请重新预览")
		}
		c.Note = d.Note
		t.Active = c.ID
		if c.Source != nil {
			t.ActiveRepo = c.Source.Repo
		}
		if err = s.saveTrack(t, trackRow); err != nil {
			return nil, err
		}
		if c.Approval {
			c.Status = "pending"
		}
	case "execute":
		if !s.rights.Write {
			return nil, denied()
		}
		if c.Status != "approved" || !c.Approval || c.Reviewer == "" || c.Reviewer == c.Requester {
			return nil, conflict("尚未通过独立审批或已执行")
		}
	default:
		return nil, bad("不支持的变更操作")
	}
	// Persist the claim across client disconnects. Once execution has started
	// another API replica must never retry the same Helm operation.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	s.ctx = ctx
	if c.Status != "pending" {
		c.Status, c.Executor = "executing", s.user
	}
	if err = s.saveChange(r, row); err != nil {
		if command == "submit" {
			_ = s.unlock(*c)
		}
		return nil, err
	}
	if c.Status == "pending" {
		return c, nil
	}
	return s.execute(c.ID)
}
func (s *session) execute(id string) (interface{}, error) {
	r, row, err := s.loadChange(id)
	if err != nil {
		return nil, err
	}
	c := &r.Change
	if c.Status != "executing" || c.Executor != s.user {
		return nil, conflict("变更状态已更新")
	}
	t, trackRow, err := s.track(c.Name)
	if err != nil {
		return nil, err
	}
	if t.Active != c.ID {
		return nil, conflict("执行锁已失效")
	}
	p, err := s.prepare(&r, t)
	var createdUID string
	p.req.CreatedUID = &createdUID
	if err == nil {
		err = s.runtime.Execute(s.ctx, p.req, c.Plan.Digest)
	}
	// Finishing the ledger gets its own deadline even on a Helm timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s.ctx = ctx
	partial := false
	if err == nil || createdUID != "" {
		// A failed readiness check can leave a real Helm revision behind.
		// Retain only the exact Secret created by this execution for recovery.
		observed := s.observe(&t, r, p, err != nil)
		if observed == nil {
			observed = s.saveTrack(t, trackRow)
		}
		if observed != nil {
			err = observed
		} else if err != nil {
			partial = true
		}
	}
	c.Status = "succeeded"
	if err != nil {
		code, message := responseError(err)
		c.Status, c.Message = "failed", message
		if partial {
			c.Message = "已生成修订，部分资源可能已变更，请检查实例状态后选择回滚或卸载"
		}
		if code == 409 || code == 403 || code == 404 {
			c.Status = "stale"
		}
	}
	c.Updated = now()
	r.Input = operation{}
	if err = s.saveChange(r, row); err != nil {
		return nil, err
	}
	if err = s.unlock(*c); err != nil {
		return nil, err
	}
	return c, nil
}
func (s *session) observe(t *track, r record, p prepared, partial bool) error {
	c := r.Change
	live, err := s.runtime.Get(s.ctx, c.Name, 0)
	if c.Action == "uninstall" {
		if !errors.Is(err, agenthelm.ErrReleaseNotFound) {
			return wh.ErrAction
		}
		*t = track{Name: c.Name, Active: c.ID}
		return nil
	}
	if err != nil || live.Namespace != s.namespace || live.Name != c.Name || live.UID == "" || p.req.CreatedUID == nil || live.UID != *p.req.CreatedUID || live.Revision != c.Revision+1 || live.Owner != "" || (!partial && live.Status != "deployed") || live.Version != c.Plan.Version {
		return wh.ErrAction
	}
	if c.Action == "install" || t.Sources == nil {
		t.Sources = map[string]hs.Selection{}
	}
	t.UID, t.Revision = live.UID, live.Revision
	if c.Source != nil {
		t.Sources[live.UID] = *c.Source
	}
	t.Baseline = p.baseline
	return nil
}
