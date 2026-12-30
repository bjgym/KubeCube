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
	"helm.sh/helm/v3/pkg/chartutil"

	hs "github.com/kubecube-io/kubecube/pkg/helmsource"
	wh "github.com/kubecube-io/kubecube/pkg/workspacehelm"
)

type operation struct {
	Action         string                 `json:"action"`
	Name           string                 `json:"name"`
	UID            string                 `json:"uid"`
	Revision       int                    `json:"revision"`
	TargetRevision int                    `json:"targetRevision"`
	Source         *hs.Selection          `json:"source"`
	Values         map[string]interface{} `json:"values"`
}
type prepared struct {
	req      wh.Request
	baseline map[string]interface{}
}

func (s *session) prepare(r *record, t track) (prepared, error) {
	op := r.Input
	var p prepared
	if !s.rights.Write || s.restricted {
		return p, denied()
	}
	if chartutil.ValidateReleaseName(op.Name) != nil {
		return p, bad("实例名不符合 Helm 命名要求")
	}
	if t.Active != "" && t.Active != r.Change.ID {
		return p, conflict("该实例已有进行中的变更")
	}
	groups, err := s.bindings()
	if err != nil {
		return p, err
	}
	if groups[op.Name] {
		return p, denied()
	}
	p.req = wh.Request{Action: op.Action, Name: op.Name, UID: op.UID, Revision: op.Revision, TargetRevision: op.TargetRevision, Values: op.Values}
	if op.Action != "install" {
		live, err := s.get(op.Name, 0)
		if err != nil {
			return p, err
		}
		v := s.view(live, t, groups)
		if live.UID != op.UID || live.Revision != op.Revision || v.Owner != "workspace" {
			return p, wh.ErrChanged
		}
		r.Change.PreviousSource = v.Source
		r.Change.Source = v.Source
		p.baseline = t.Baseline
		if op.Action == "update" && live.NeedsChart {
			if v.Source == nil {
				return p, bad("存储修订缺少依赖，请从原始 Chart 来源更新")
			}
			art, id, err := s.artifact(*v.Source, r.RepoID)
			if err != nil {
				return p, conflict("此 Chart 需从源仓库还原依赖，请检查授权与版本")
			}
			if art.Selection != *v.Source {
				return p, wh.ErrChanged
			}
			r.RepoID = id
			p.req.Chart = art.Chart
		}
	}
	switch op.Action {
	case "install", "upgrade":
		if op.Source == nil || op.Source.Digest == "" || op.Source.Chart == "" || op.Source.Version == "" {
			return p, bad("请选择已解析并锁定摘要的 Chart")
		}
		art, id, err := s.artifact(*op.Source, r.RepoID)
		if err != nil {
			return p, err
		}
		if art.Selection != *op.Source {
			return p, conflict("来源未锁定，请重新选择版本或提交")
		}
		if op.Action == "upgrade" {
			prev := r.Change.PreviousSource
			if prev == nil || prev.Repo != art.Selection.Repo || prev.Path != art.Selection.Path || prev.Chart != art.Selection.Chart {
				return p, bad("升级须沿用已安装的仓库、目录与 Chart 名称")
			}
			if prev.Digest == art.Selection.Digest && prev.Commit == art.Selection.Commit && prev.ValuesFile == art.Selection.ValuesFile {
				return p, bad("请选择其他 Chart 版本、提交或 Values 文件")
			}
			p.req.PreviousValues = t.Baseline
		}
		r.RepoID = id
		r.Change.Source = &art.Selection
		p.req.Chart = art.Chart
		p.baseline = art.Values
		p.req.SourceValues = art.Values
	case "rollback":
		if op.Source != nil || op.TargetRevision <= 0 || op.TargetRevision >= op.Revision {
			return p, wh.ErrInvalid
		}
		target, err := s.get(op.Name, op.TargetRevision)
		if err != nil {
			return p, err
		}
		r.Change.Source = s.view(target, t, groups).Source
		// Rollback uses Helm's stored chart and config, even if access to
		// the original repository has since been revoked.
		p.baseline = nil
	case "update", "uninstall":
		if op.Action == "uninstall" && !s.rights.Admin && !s.allows("delete", "secrets", "", "") {
			return p, denied()
		}
		if op.Source != nil {
			return p, wh.ErrInvalid
		}
	default:
		return p, wh.ErrInvalid
	}
	return p, nil
}
