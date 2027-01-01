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

package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	app "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

type Field struct {
	Path   string      `json:"path"`
	Before interface{} `json:"before"`
	After  interface{} `json:"after"`
}
type Edit struct {
	Key    string           `json:"key"`
	Target app.ChangeTarget `json:"target"`
	Fields []Field          `json:"fields"`
	Create *u.Unstructured  `json:"create,omitempty"`
}
type Workspace struct {
	Resources []u.Unstructured `json:"resources"`
	Changes   []Edit           `json:"changes"`
	Versions  []string         `json:"versions"`
}

func Digest(value interface{}) (string, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// Compare by stable list keys but address the original index on the version-pinned
// target. Never copy an entire pod template from a replica.
func diffFields(r Replica, live *u.Unstructured) []Field {
	var out []Field
	add := func(path string, orig, initial, next interface{}) {
		if orig != nil && initial != nil && next != nil && !reflect.DeepEqual(initial, next) && !reflect.DeepEqual(orig, next) {
			out = append(out, Field{path, orig, next})
		}
	}
	original, base, current := r.Original.Object, r.Initial.Object, live.Object
	if live.GetKind() == "ConfigMap" {
		for key, val := range fields(original, "data") {
			next, _ := fields(current, "data")[key].(string)
			if SafeSetting(key, next) {
				add("/data/"+key, val, fields(base, "data")[key], next)
			}
		}
	} else {
		original, base, current = fields(original, "spec"), fields(base, "spec"), fields(current, "spec")
		if live.GetKind() == "Service" {
			for i, p := range entries(original, "ports") {
				orig, _ := p.(map[string]interface{})
				old, now := matching(base, "ports", orig["name"]), matching(current, "ports", orig["name"])
				for _, k := range []string{"port", "targetPort"} {
					add(fmt.Sprintf("/spec/ports/%d/%s", i, k), orig[k], old[k], now[k])
				}
			}
		} else {
			add("/spec/replicas", original["replicas"], base["replicas"], current["replicas"])
			pod := func(spec map[string]interface{}) map[string]interface{} {
				return fields(fields(spec, "template"), "spec")
			}
			for i, c := range entries(pod(original), "containers") {
				orig, _ := c.(map[string]interface{})
				old, now := matching(pod(base), "containers", orig["name"]), matching(pod(current), "containers", orig["name"])
				path := fmt.Sprintf("/spec/template/spec/containers/%d/", i)
				add(path+"image", orig["image"], old["image"], now["image"])
				for j, v := range entries(orig, "env") {
					e, _ := v.(map[string]interface{})
					key, _ := e["name"].(string)
					before, _ := e["value"].(string)
					next, _ := matching(now, "env", key)["value"].(string)
					if SafeSetting(key, before) && SafeSetting(key, next) {
						add(fmt.Sprintf("%senv/%d/value", path, j), before, matching(old, "env", key)["value"], next)
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
func matching(m map[string]interface{}, field string, name interface{}) map[string]interface{} {
	for _, v := range entries(m, field) {
		item, _ := v.(map[string]interface{})
		if item["name"] == name {
			return item
		}
	}
	return nil
}

func Inspect(ctx context.Context, member client.Client, b *Baseline, ns, cluster, groupNS string) (Workspace, error) {
	byKey := map[string]Replica{}
	for _, r := range b.Items {
		byKey[r.Source.Kind+"/"+r.Source.Name] = r
	}
	var w Workspace
	for _, gvk := range BusinessKinds {
		list := &u.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		if err := member.List(ctx, list, client.InNamespace(ns)); err != nil {
			return w, err
		}
		sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].GetName() < list.Items[j].GetName() })
		for i := range list.Items {
			o := &list.Items[i]
			o.SetGroupVersionKind(gvk)
			if !BusinessObject(o) || len(o.GetOwnerReferences()) != 0 {
				continue
			}
			key := o.GetKind() + "/" + o.GetName()
			w.Versions = append(w.Versions, key+"/"+string(o.GetUID())+"/"+o.GetResourceVersion())
			o.SetManagedFields(nil)
			w.Resources = append(w.Resources, *o)
			if o.GetDeletionTimestamp() != nil {
				continue
			}
			target := app.ChangeTarget{Cluster: cluster, Namespace: groupNS, APIVersion: o.GetAPIVersion(), Kind: o.GetKind(), Name: o.GetName()}
			r, ok := byKey[key]
			if !ok {
				// New resources remain local unless explicitly selected for creation.
				clean, _ := Sanitize(o)
				clean.SetNamespace(groupNS)
				clean.SetAnnotations(nil)
				labels := clean.GetLabels()
				if labels == nil {
					labels = map[string]string{}
				}
				labels[resourcegroup.Label] = b.GroupUID
				clean.SetLabels(labels)
				target.Operation = app.ChangeTargetCreate
				if strings.HasPrefix(o.GetName(), "debug-") || strings.HasPrefix(o.GetName(), "tmp-") || !promotableCreate(o, ns) {
					continue
				}
				w.Changes = append(w.Changes, Edit{Key: key, Target: target, Create: clean, Fields: []Field{{Path: "/", After: clean.Object}}})
				continue
			}
			if o.GetUID() != r.Initial.GetUID() {
				continue
			}
			target.Operation = app.ChangeTargetUpdate
			target.UID = r.Source.UID
			target.ResourceVersion = r.Version
			if changes := diffFields(r, o); len(changes) > 0 {
				w.Changes = append(w.Changes, Edit{Key: key, Target: target, Fields: changes})
			}
		}
	}
	return w, nil
}

func (w Workspace) Select(keys []string) ([]Edit, string, error) {
	selected := map[string]bool{}
	for _, k := range keys {
		selected[k] = true
	}
	var out []Edit
	for _, e := range w.Changes {
		if !selected[e.Key] {
			continue
		}
		delete(selected, e.Key)
		out = append(out, e)
	}
	if len(selected) > 0 || len(out) == 0 {
		return nil, "", fmt.Errorf("select current business changes")
	}
	digest, err := Digest(struct {
		Edits    []Edit
		Versions []string
	}{out, w.Versions})
	return out, digest, err
}

func (e Edit) Patch() ([]byte, error) {
	ops := []map[string]interface{}{
		{"op": "test", "path": "/metadata/uid", "value": e.Target.UID},
		{"op": "test", "path": "/metadata/resourceVersion", "value": e.Target.ResourceVersion},
	}
	for _, f := range e.Fields {
		ops = append(ops, map[string]interface{}{"op": "test", "path": f.Path, "value": f.Before}, map[string]interface{}{"op": "replace", "path": f.Path, "value": f.After})
	}
	return json.Marshal(ops)
}

// A new object has no production baseline. Only self-contained workloads and
// scalar configuration can be promoted without carrying a test binding along.
func promotableCreate(o *u.Unstructured, ns string) bool {
	if CheckBusiness(o, ns) != nil {
		return false
	}
	switch o.GetKind() {
	case "Service":
		return true
	case "ConfigMap":
		if len(fields(o.Object, "binaryData")) != 0 || len(fields(o.Object, "data")) == 0 {
			return false
		}
		for k, v := range fields(o.Object, "data") {
			value, ok := v.(string)
			if !ok || !SafeSetting(k, value) {
				return false
			}
		}
		return true
	}
	pod := podSpec(o)
	if pod["enableServiceLinks"] != false || len(entries(pod, "volumes")) > 0 || len(entries(pod, "initContainers")) > 0 {
		return false
	}
	for _, v := range entries(pod, "containers") {
		c, _ := v.(map[string]interface{})
		if len(entries(c, "command"))+len(entries(c, "args"))+len(entries(c, "envFrom")) != 0 {
			return false
		}
		for _, v := range entries(c, "env") {
			e, _ := v.(map[string]interface{})
			if !SafeSetting(fmt.Sprint(e["name"]), fmt.Sprint(e["value"])) {
				return false
			}
		}
	}
	return true
}
