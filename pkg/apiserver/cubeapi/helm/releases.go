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
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/uuid"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	hs "github.com/kubecube-io/kubecube/pkg/helmsource"
	wh "github.com/kubecube-io/kubecube/pkg/workspacehelm"
)

// Each Helm revision has its own storage Secret. Using only the name, or
// only the revision number, would silently adopt a recreated release.
type track struct {
	Name, UID, Active, ActiveRepo string
	Revision                      int
	Sources                       map[string]hs.Selection
	Baseline                      map[string]interface{}
}

func (s *session) track(name string) (track, *corev1.Secret, error) {
	t := track{Name: name, Sources: map[string]hs.Selection{}}
	row, err := s.store.load(s.ctx, "release", hash(s.scope, name), &t)
	if err != nil {
		return t, nil, err
	}
	if row != nil && (row.Labels[scopeKey] != s.scope || t.Name != name) {
		return t, nil, denied()
	}
	return t, row, nil
}
func (s *session) saveTrack(t track, row *corev1.Secret) error {
	return s.store.save(s.ctx, "release", hash(s.scope, t.Name), s.scope, row, t, nil)
}
func (s *session) bindings() (map[string]bool, error) {
	set := map[string]bool{}
	if s.restricted {
		return set, nil
	}
	groups := &appv1.ResourceGroupList{}
	if err := s.store.List(s.ctx, groups, client.InNamespace(s.namespace)); err != nil {
		return nil, err
	}
	for _, group := range groups.Items {
		if group.Spec.Cluster != s.cluster {
			continue
		}
		for _, binding := range group.Spec.HelmBindings {
			if binding.Namespace == s.namespace && binding.Cluster == s.cluster {
				set[binding.Name] = true
			}
		}
	}
	return set, nil
}

type releaseView struct {
	wh.Release
	Owner        string                 `json:"owner"`
	SourceValues map[string]interface{} `json:"sourceValues,omitempty"`
	Source       *hs.Selection          `json:"source,omitempty"`
}

func (s *session) view(r wh.Release, t track, groups map[string]bool) releaseView {
	v := releaseView{Release: r, Owner: "unmanaged"}
	switch {
	case s.restricted:
		v.Owner = "platform"
	case groups[r.Name]:
		v.Owner = "group"
	case r.Owner != "":
		v.Owner = r.Owner
	case t.UID != "" && t.UID == r.UID && t.Revision == r.Revision:
		v.Owner = "workspace"
	}
	if source, ok := t.Sources[r.UID]; ok {
		v.Source = &source
	}
	if s.rights.Values && r.UID == t.UID && r.Values != nil && t.Baseline != nil {
		v.SourceValues = agenthelm.RedactValues(t.Baseline)
	}
	if !s.rights.Values {
		v.Manifest = ""
		v.Values, v.Defaults, v.Hooks = nil, nil, nil
		for i := range v.Resources {
			v.Resources[i].Manifest = ""
		}
	}
	return v
}
func inventory(s *session) (interface{}, error) {
	list, err := s.runtime.List(s.ctx)
	if err != nil {
		return nil, err
	}
	groups, err := s.bindings()
	if err != nil {
		return nil, err
	}
	rows, err := s.store.list(s.ctx, "release", s.scope)
	if err != nil {
		return nil, err
	}
	tracks := map[string]track{}
	for _, row := range rows {
		var t track
		if err = json.Unmarshal(row.Data["record"], &t); err != nil {
			return nil, err
		}
		tracks[t.Name] = t
	}
	items := make([]releaseView, 0, len(list))
	for _, r := range list {
		if r.Namespace != s.namespace {
			return nil, denied()
		}
		items = append(items, s.view(r, tracks[r.Name], groups))
	}
	return gin.H{"items": items, "permissions": s.rights}, nil
}
func (s *session) get(name string, revision int) (wh.Release, error) {
	r, err := s.runtime.Get(s.ctx, name, revision)
	if errors.Is(err, agenthelm.ErrReleaseNotFound) {
		return r, notFound()
	}
	if err != nil {
		return r, err
	}
	if r.Namespace != s.namespace || r.Name != name || r.UID == "" || revision != 0 && r.Revision != revision {
		return r, denied()
	}
	return r, nil
}
func detail(s *session) (interface{}, error) {
	rev, err := strconv.Atoi(s.DefaultQuery("revision", "0"))
	if err != nil || rev < 0 {
		return nil, bad("修订号无效")
	}
	r, err := s.get(s.Param("name"), rev)
	if err != nil {
		return nil, err
	}
	t, _, err := s.track(r.Name)
	if err != nil {
		return nil, err
	}
	groups, err := s.bindings()
	if err != nil {
		return nil, err
	}
	return s.view(r, t, groups), nil
}
func history(s *session) (interface{}, error) {
	name := s.Param("name")
	rows, err := s.runtime.History(s.ctx, name)
	if err != nil {
		return nil, err
	}
	t, _, err := s.track(name)
	if err != nil {
		return nil, err
	}
	groups, err := s.bindings()
	if err != nil {
		return nil, err
	}
	items := make([]releaseView, 0, len(rows))
	for _, r := range rows {
		if r.Name != name || r.Namespace != s.namespace {
			return nil, denied()
		}
		items = append(items, s.view(r, t, groups))
	}
	return gin.H{"items": items}, nil
}
func manage(s *session) (interface{}, error) {
	if !s.rights.Admin || !s.rights.Write || s.restricted {
		return nil, denied()
	}
	var input struct {
		Manage   *bool  `json:"manage"`
		UID      string `json:"uid"`
		Revision int    `json:"revision"`
	}
	if err := s.decode(&input); err != nil {
		return nil, err
	}
	if input.Manage == nil {
		return nil, bad("请选择纳管或解除纳管")
	}
	name := s.Param("name")
	t, row, err := s.track(name)
	if err != nil {
		return nil, err
	}
	r, err := s.get(name, 0)
	if err != nil {
		return nil, err
	}
	groups, err := s.bindings()
	if err != nil {
		return nil, err
	}
	if t.Active != "" || r.UID != input.UID || r.Revision != input.Revision || strings.HasPrefix(r.Status, "pending") || r.Status == "uninstalling" || r.Status == "uninstalled" {
		return nil, conflict("存在进行中的变更或实例已变化，请刷新")
	}
	v := s.view(r, t, groups)
	action := "adopt"
	if *input.Manage {
		if v.Owner != "unmanaged" {
			return nil, denied()
		}
		t = track{Name: name, UID: r.UID, Revision: r.Revision}
	} else {
		if v.Owner != "workspace" {
			return nil, denied()
		}
		action = "detach"
		t = track{Name: name}
	}
	if err = s.saveTrack(t, row); err != nil {
		return nil, err
	}
	at := now()
	c := change{ID: string(uuid.NewUUID()), Name: name, Action: action, Cluster: s.cluster, Namespace: s.namespace, Revision: r.Revision, Requester: s.user, Created: at, Updated: at, Status: "succeeded", Source: v.Source}
	return nil, s.store.save(s.ctx, "change", c.ID, s.scope, nil, record{Change: c}, nil)
}

func resource(s *session) (interface{}, error) {
	if !s.rights.Values || s.restricted {
		return nil, denied()
	}
	r, err := s.get(s.Param("name"), 0)
	if err != nil {
		return nil, err
	}
	for _, member := range r.Resources {
		if member.Name != s.Query("resourceName") || member.Kind != s.Query("kind") || member.APIVersion != s.Query("apiVersion") || member.Namespace != s.namespace {
			continue
		}
		cli, err := client.New(s.config, client.Options{})
		if err != nil {
			return nil, err
		}
		obj := &unstructured.Unstructured{}
		gvk := schema.FromAPIVersionAndKind(member.APIVersion, member.Kind)
		mapping, err := cli.RESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version)
		if err != nil || mapping.Scope.Name() != "namespace" {
			return nil, denied()
		}
		obj.SetGroupVersionKind(gvk)
		if err := cli.Get(s.ctx, client.ObjectKey{Namespace: s.namespace, Name: member.Name}, obj); err != nil {
			return nil, storageError(err)
		}
		if obj.GetNamespace() != s.namespace {
			return nil, denied()
		}
		obj.SetManagedFields(nil)
		redacted, _ := agenthelm.RedactObject(obj.Object)
		return gin.H{"object": redacted}, nil
	}
	return nil, notFound()
}

type releaseEvent struct {
	Time    string `json:"time"`
	Type    string `json:"type"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Object  string `json:"object"`
}

func events(s *session) (interface{}, error) {
	if s.restricted {
		return nil, denied()
	}
	r, err := s.get(s.Param("name"), 0)
	if err != nil {
		return nil, err
	}
	members := map[string]bool{}
	for _, m := range r.Resources {
		if m.Namespace == s.namespace {
			members[m.Kind+"/"+m.Name] = true
		}
	}
	cli, err := client.New(s.config, client.Options{})
	if err != nil {
		return nil, err
	}
	rows := &corev1.EventList{}
	if err = cli.List(s.ctx, rows, client.InNamespace(s.namespace), client.Limit(1000)); err != nil {
		return nil, err
	}
	items := []releaseEvent{}
	for _, e := range rows.Items {
		key := e.InvolvedObject.Kind + "/" + e.InvolvedObject.Name
		if !members[key] || e.InvolvedObject.Namespace != s.namespace {
			continue
		}
		at := e.LastTimestamp.Time
		if at.IsZero() {
			at = e.EventTime.Time
		}
		if at.IsZero() {
			at = e.CreationTimestamp.Time
		}
		items = append(items, releaseEvent{at.UTC().Format(time.RFC3339), e.Type, e.Reason, e.Message, key})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Time > items[j].Time })
	return gin.H{"items": items}, nil
}
