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

package workspacehelm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage/driver"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type Request struct {
	Action         string                 `json:"action"`
	Name           string                 `json:"name"`
	UID            string                 `json:"uid"`
	Revision       int                    `json:"revision"`
	TargetRevision int                    `json:"targetRevision"`
	Chart          *chart.Chart           `json:"-"`
	Values         map[string]interface{} `json:"-"`
	SourceValues   map[string]interface{} `json:"-"`
	PreviousValues map[string]interface{} `json:"-"`
	// CreatedUID receives the pending revision's identity from the CREATE
	// response. It remains available if deploying the workloads later fails.
	CreatedUID *string `json:"-"`
}

type Plan struct {
	Digest  string                 `json:"digest"`
	Version string                 `json:"version"`
	Changes []Change               `json:"changes"`
	Hooks   []Change               `json:"hooks"`
	Before  map[string]interface{} `json:"before,omitempty"`
	After   map[string]interface{} `json:"after,omitempty"`
}

type Change struct {
	APIVersion     string   `json:"apiVersion"`
	Namespace      string   `json:"namespace"`
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	Action         string   `json:"action"`
	Events         []string `json:"events,omitempty"`
	DeletePolicies []string `json:"deletePolicies,omitempty"`
}

type prepared struct {
	request       Request
	before, after *release.Release
	targetUID     string
	plan          Plan
}

func (c *Client) Plan(ctx context.Context, req Request) (Plan, error) {
	p, err := c.prepare(ctx, req)
	if err != nil {
		return Plan{}, err
	}
	return p.plan, nil
}

func (c *Client) prepare(ctx context.Context, req Request) (prepared, error) {
	cfg, err := c.actionConfig(ctx)
	if err != nil {
		return prepared{}, err
	}
	if chartutil.ValidateReleaseName(req.Name) != nil || (req.Action != "rollback" && req.TargetRevision != 0) {
		return prepared{}, ErrInvalid
	}
	p := prepared{request: req}
	old, err := c.load(req.Name, 0)
	if req.Action == "install" {
		if req.Revision != 0 || req.UID != "" || err == nil {
			return prepared{}, ErrChanged
		}
		if !errors.Is(err, driver.ErrReleaseNotFound) {
			return prepared{}, ErrRender
		}
	} else {
		if err != nil || req.Revision != old.Version || old.Info.Status.IsPending() || old.Info.Status == release.StatusUninstalling || old.Info.Status == release.StatusUninstalled {
			return prepared{}, ErrChanged
		}
		uid, owner, err := c.identity(ctx, old)
		if err != nil || uid != req.UID || owner != "" {
			return prepared{}, ErrChanged
		}
		p.before = old
	}
	switch req.Action {
	case "rollback":
		if req.TargetRevision <= 0 || req.TargetRevision >= req.Revision || len(req.Values) > 0 || req.Chart != nil {
			return prepared{}, ErrInvalid
		}
		target, err := c.load(req.Name, req.TargetRevision)
		if err != nil || (target.Info.Status != release.StatusSuperseded && target.Info.Status != release.StatusDeployed) {
			return prepared{}, ErrChanged
		}
		uid, owner, err := c.identity(ctx, target)
		if err != nil || owner != "" {
			return prepared{}, ErrChanged
		}
		p.targetUID = uid
		target.Version = req.Revision + 1
		p.after = target
	case "uninstall":
		if len(req.Values) > 0 || req.Chart != nil {
			return prepared{}, ErrInvalid
		}
	case "install", "upgrade", "update":
		if old != nil && old.Info.Status != release.StatusDeployed {
			// Helm may fall back to an older deployed release when the latest
			// failed. That is not the revision the human just approved.
			return prepared{}, ErrChanged
		}
		if req.Action == "update" {
			p.request.Chart, err = updateChart(old, req.Chart)
			if err != nil {
				return prepared{}, err
			}
		}
		p.request.Values, err = valuesFor(p.request, old)
		if err != nil {
			return prepared{}, err
		}
		p.after, err = c.render(ctx, cfg, p.request, true)
		if err != nil {
			return prepared{}, err
		}
	default:
		return prepared{}, ErrInvalid
	}
	if err := c.review(ctx, &p); err != nil {
		return prepared{}, err
	}
	return p, nil
}

func (c *Client) review(ctx context.Context, p *prepared) error {
	current := p.after
	if current == nil {
		current = p.before
	}
	if current.Chart == nil || current.Chart.Metadata == nil {
		return ErrInvalid
	}
	if ownerOf(current.Chart.Metadata.Annotations) != "" {
		return ErrScope
	}
	var err error
	p.plan = Plan{Version: current.Chart.Metadata.Version, Changes: []Change{}, Hooks: []Change{}}
	p.plan.Before, err = effective(p.before)
	if err != nil {
		return err
	}
	p.plan.After, err = effective(p.after)
	if err != nil {
		return err
	}
	before, err := c.index(p.before)
	if err != nil {
		return err
	}
	after, err := c.index(p.after)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(before)+len(after))
	for key := range before {
		keys = append(keys, key)
	}
	for key := range after {
		if before[key] == nil {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		old, next := before[key], after[key]
		obj, verb := next, "modify"
		switch {
		case old == nil:
			verb = "add"
		case next == nil:
			obj, verb = old, "delete"
			if strings.EqualFold(strings.TrimSpace(old.GetAnnotations()["helm.sh/resource-policy"]), "keep") {
				verb = "keep"
			}
		case reflect.DeepEqual(old.Object, next.Object):
			verb = "unchanged"
		}
		p.plan.Changes = append(p.plan.Changes, changeOf(obj, verb))
		if verb != "keep" {
			if err := c.admit(ctx, p.request.Name, obj, verb, false); err != nil {
				return err
			}
		}
	}
	operation := p.request.Action
	if operation == "update" {
		operation = "upgrade"
	}
	if operation == "uninstall" {
		operation = "delete"
	}
	for _, hook := range current.Hooks {
		if hook == nil {
			return ErrInvalid
		}
		objects, err := c.objects(hook.Manifest, true)
		if err != nil {
			return err
		}
		for _, u := range objects {
			change := changeOf(u, "add")
			for _, event := range hook.Events {
				if string(event) == "pre-"+operation || string(event) == "post-"+operation {
					change.Events = append(change.Events, string(event))
				}
			}
			if len(change.Events) == 0 {
				continue
			}
			for _, policy := range hook.DeletePolicies {
				change.DeletePolicies = append(change.DeletePolicies, string(policy))
			}
			if len(change.DeletePolicies) == 0 {
				change.DeletePolicies = []string{string(release.HookBeforeHookCreation)}
			}
			p.plan.Hooks = append(p.plan.Hooks, change)
			if err := c.admit(ctx, p.request.Name, u, "add", true); err != nil {
				return err
			}
		}
	}
	// Include both deployment payloads. Redacted before/after values alone
	// cannot bind changes to secrets, hooks, or charts with unchanged versions.
	p.plan.Digest, err = digest([]interface{}{p.request, p.targetUID, content(p.before), content(p.after)})
	return err
}

func changeOf(u *unstructured.Unstructured, action string) Change {
	return Change{APIVersion: u.GetAPIVersion(), Kind: u.GetKind(), Namespace: u.GetNamespace(), Name: u.GetName(), Action: action}
}

func (c *Client) index(r *release.Release) (map[string]*unstructured.Unstructured, error) {
	items := map[string]*unstructured.Unstructured{}
	if r == nil {
		return items, nil
	}
	objects, err := c.objects(r.Manifest, true)
	if err != nil {
		return nil, err
	}
	for _, u := range objects {
		if ownerOf(u.GetLabels(), u.GetAnnotations()) != "" {
			return nil, ErrScope
		}
		key := strings.Join([]string{u.GroupVersionKind().Group, u.GetKind(), u.GetName()}, "/")
		if items[key] != nil {
			return nil, ErrInvalid
		}
		items[key] = u
	}
	return items, nil
}

// Exclude wall-clock timestamps and status strings, which Helm changes
// between a dry run and the write. Helm does not serialize child charts.
func content(r *release.Release) interface{} {
	if r == nil {
		return nil
	}
	// Chart tests often render random resource names. Only "helm test" runs
	// these hooks. Keep the templates pinned and include any hook that can
	// also run during a release operation, even if it has a test event.
	var hooks []*release.Hook
	for _, hook := range r.Hooks {
		if !testOnly(hook) {
			hooks = append(hooks, hook)
		}
	}
	return []interface{}{r.Name, r.Namespace, r.Version, chartTree(r.Chart), r.Config, r.Manifest, hooks}
}

func testOnly(h *release.Hook) bool {
	if h == nil || len(h.Events) == 0 {
		return false
	}
	for _, event := range h.Events {
		if event != release.HookTest {
			return false
		}
	}
	return true
}

func chartTree(ch *chart.Chart) []interface{} {
	if ch == nil {
		return nil
	}
	tree := []interface{}{ch}
	for _, dep := range ch.Dependencies() {
		tree = append(tree, chartTree(dep))
	}
	return tree
}
func digest(v interface{}) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", ErrInvalid
	}
	d := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(d[:]), nil
}

// Helm's Secret encoding omits private child charts. A values-only update
// must not silently drop the resources from those children. The API resolves
// the original, digest-pinned source again only when this flag is set.
func needsChart(r *release.Release) bool {
	if r.Chart == nil || r.Chart.Metadata == nil || len(r.Chart.Dependencies()) != 0 {
		return false
	}
	return len(r.Chart.Metadata.Dependencies) > 0 || strings.Contains(r.Manifest, "# Source: "+r.Chart.Name()+"/charts/")
}

func updateChart(old *release.Release, verified *chart.Chart) (*chart.Chart, error) {
	if !needsChart(old) {
		return old.Chart, nil
	}
	if verified == nil || verified.Metadata == nil || len(verified.Dependencies()) == 0 {
		return nil, ErrInvalid
	}
	if old.Chart.Name() != verified.Name() || old.Chart.Metadata.Version != verified.Metadata.Version ||
		!reflect.DeepEqual(old.Chart.Templates, verified.Templates) {
		return nil, ErrChanged
	}
	return verified, nil
}

// A values-only change starts from the installed overrides. An upgrade starts
// from the new source, preserving only overrides relative to the prior source.
// Editors can submit the entire masked source or just the fields they changed.
func valuesFor(req Request, old *release.Release) (map[string]interface{}, error) {
	if req.Chart == nil || req.Chart.Metadata == nil {
		return nil, ErrInvalid
	}
	base, prior, input := req.SourceValues, req.SourceValues, req.Values
	if old != nil {
		if old.Chart == nil {
			return nil, ErrInvalid
		}
		if req.Action == "upgrade" {
			defaults := req.PreviousValues
			if defaults == nil {
				defaults = old.Chart.Values
			}
			manual := different(old.Config, defaults)
			merged, err := overlay(manual, base, base)
			if err != nil {
				return nil, err
			}
			base, prior = merged, merged
			// The editor starts with this merged view. A user may reset a
			// manual override to the new chart default explicitly.
			input = different(input, agenthelm.RedactValues(merged))
		} else {
			computed, err := chartutil.CoalesceValues(req.Chart, old.Config)
			if err != nil {
				return nil, ErrInvalid
			}
			base, prior = old.Config, computed
		}
	}
	result, err := overlay(input, base, prior)
	if err != nil {
		return nil, err
	}
	if req.Action == "update" {
		updated, err := chartutil.CoalesceValues(req.Chart, result)
		if err != nil || reflect.DeepEqual(map[string]interface{}(updated), prior) {
			return nil, ErrInvalid
		}
	}
	return result, nil
}

// Different leaves only, so changing an image tag does not preserve a stale
// registry, or replace a manually supplied password in a sibling field.
func different(input, defaults map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{})
	for k, v := range input {
		def, ok := defaults[k]
		if ok && reflect.DeepEqual(v, def) {
			continue
		}
		if nested, isMap := v.(map[string]interface{}); isMap {
			if previous, isMap := def.(map[string]interface{}); isMap {
				child := different(nested, previous)
				if len(child) > 0 {
					out[k] = child
				}
				continue
			}
		}
		out[k] = v
	}
	return out
}

// Restore redaction markers only at their original locations. Arrays with
// redactions must be left intact as a unit.
func overlay(input, base, prior map[string]interface{}) (map[string]interface{}, error) {
	out := make(map[string]interface{}, len(input)+len(base))
	for key, v := range base {
		out[key] = v
	}
	for key, v := range input {
		switch typed := v.(type) {
		case map[string]interface{}:
			prev, _ := prior[key].(map[string]interface{})
			sub, _ := base[key].(map[string]interface{})
			merged, err := overlay(typed, sub, prev)
			if err != nil {
				return nil, err
			}
			out[key] = merged
		case []interface{}:
			b, err := json.Marshal(typed)
			if err != nil {
				return nil, ErrInvalid
			}
			if strings.Contains(string(b), agenthelm.RedactedValue) {
				masked := agenthelm.RedactValues(map[string]interface{}{key: prior[key]})
				if !reflect.DeepEqual(masked[key], typed) {
					return nil, ErrInvalid
				}
				v = prior[key]
			}
			out[key] = v
		default:
			if v == agenthelm.RedactedValue {
				var ok bool
				v, ok = prior[key]
				if !ok {
					return nil, ErrInvalid
				}
			}
			out[key] = v
		}
	}
	return out, nil
}
