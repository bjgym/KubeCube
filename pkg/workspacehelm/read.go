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
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage/driver"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

type Release struct {
	Name       string                 `json:"name"`
	Namespace  string                 `json:"namespace"`
	Status     string                 `json:"status"`
	Chart      string                 `json:"chart"`
	Version    string                 `json:"version"`
	AppVersion string                 `json:"appVersion"`
	UID        string                 `json:"uid"`
	Revision   int                    `json:"revision"`
	Updated    string                 `json:"updated"`
	Ready      *int32                 `json:"ready,omitempty"`
	Desired    *int32                 `json:"desired,omitempty"`
	Owner      string                 `json:"-"`
	NeedsChart bool                   `json:"-"`
	Manifest   string                 `json:"manifest,omitempty"`
	Values     map[string]interface{} `json:"values,omitempty"`
	Defaults   map[string]interface{} `json:"defaults,omitempty"`
	Resources  []Resource             `json:"resources,omitempty"`
	Hooks      []Resource             `json:"hooks,omitempty"`
}

type Resource struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	Namespace  string   `json:"namespace"`
	Status     string   `json:"status,omitempty"`
	Ready      *int32   `json:"ready,omitempty"`
	Desired    *int32   `json:"desired,omitempty"`
	Manifest   string   `json:"manifest,omitempty"`
	Events     []string `json:"events,omitempty"`
}

func (c *Client) matches(r *release.Release, name string, revision int) bool {
	return r != nil && r.Info != nil && r.Namespace == c.namespace && r.Name == name &&
		chartutil.ValidateReleaseName(name) == nil && r.Version > 0 && (revision == 0 || r.Version == revision)
}

func (c *Client) load(name string, revision int) (*release.Release, error) {
	if chartutil.ValidateReleaseName(name) != nil || revision < 0 {
		return nil, ErrInvalid
	}
	var r *release.Release
	var err error
	if revision == 0 {
		r, err = c.cfg.Releases.Last(name)
	} else {
		r, err = c.cfg.Releases.Get(name, revision)
	}
	if err != nil {
		return nil, err
	}
	if !c.matches(r, name, revision) {
		return nil, ErrChanged
	}
	return r, nil
}

func (c *Client) identity(ctx context.Context, r *release.Release) (string, string, error) {
	secret, err := c.secrets.Get(ctx, agenthelm.StorageObjectName(r.Name, r.Version), metav1.GetOptions{})
	if err != nil {
		return "", "", err
	}
	if secret.Type != "helm.sh/release.v1" || secret.Namespace != c.namespace || secret.UID == "" || secret.Labels["owner"] != "helm" || secret.Labels["name"] != r.Name {
		return "", "", ErrChanged
	}
	var chartLabels map[string]string
	if r.Chart != nil && r.Chart.Metadata != nil {
		chartLabels = r.Chart.Metadata.Annotations
	}
	return string(secret.UID), ownerOf(secret.Labels, secret.Annotations, chartLabels), nil
}

// An external manager takes precedence over a claim made in workspace data.
func ownerOf(labels ...map[string]string) string {
	for _, m := range labels {
		switch v := m["helm.kubecube.io/owner"]; v {
		case "delivery", "external", "platform":
			return v
		}
		if m["helm.toolkit.fluxcd.io/name"] != "" || m["argocd.argoproj.io/instance"] != "" || m["argocd.argoproj.io/tracking-id"] != "" {
			return "external"
		}
	}
	return ""
}

func (c *Client) List(ctx context.Context) ([]Release, error) {
	records, err := c.cfg.Releases.ListReleases()
	if err != nil {
		return nil, err
	}
	latest := map[string]*release.Release{}
	for _, r := range records {
		if r == nil || !c.matches(r, r.Name, 0) {
			continue
		}
		if old := latest[r.Name]; old == nil || r.Version > old.Version {
			latest[r.Name] = r
		}
	}
	out := make([]Release, 0, len(latest))
	for _, r := range latest {
		row, err := c.describe(ctx, r, false, true)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (c *Client) History(ctx context.Context, name string) ([]Release, error) {
	if chartutil.ValidateReleaseName(name) != nil {
		return nil, ErrInvalid
	}
	records, err := c.cfg.Releases.History(name)
	if err != nil {
		return nil, err
	}
	out := make([]Release, 0, len(records))
	for _, r := range records {
		if !c.matches(r, name, 0) {
			return nil, ErrChanged
		}
		row, err := c.describe(ctx, r, false, false)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Revision > out[j].Revision })
	return out, nil
}

func (c *Client) Get(ctx context.Context, name string, revision int) (Release, error) {
	r, err := c.load(name, revision)
	if errors.Is(err, driver.ErrReleaseNotFound) {
		return Release{}, agenthelm.ErrReleaseNotFound
	}
	if err != nil {
		return Release{}, err
	}
	return c.describe(ctx, r, true, revision == 0)
}

// Helm's SDK stores the merged user overrides separately from chart defaults.
func effective(r *release.Release) (map[string]interface{}, error) {
	if r == nil {
		return nil, nil
	}
	if r.Chart == nil {
		return agenthelm.RedactValues(r.Config), nil
	}
	vals, err := chartutil.CoalesceValues(r.Chart, r.Config)
	if err != nil {
		return nil, ErrInvalid
	}
	return agenthelm.RedactValues(vals), nil
}

func (c *Client) describe(ctx context.Context, r *release.Release, detail, current bool) (Release, error) {
	uid, owner, err := c.identity(ctx, r)
	if err != nil {
		return Release{}, err
	}
	row := Release{Name: r.Name, Namespace: r.Namespace, Status: r.Info.Status.String(), UID: uid, Owner: owner, Revision: r.Version}
	if !r.Info.LastDeployed.IsZero() {
		row.Updated = r.Info.LastDeployed.UTC().Format(time.RFC3339)
	}
	if r.Chart != nil && r.Chart.Metadata != nil {
		row.Chart, row.Version, row.AppVersion = r.Chart.Name(), r.Chart.Metadata.Version, r.Chart.AppVersion()
		row.NeedsChart = needsChart(r)
		if detail {
			row.Defaults = agenthelm.RedactValues(r.Chart.Values)
		}
	}
	if detail {
		if row.Values, err = effective(r); err != nil {
			return Release{}, err
		}
	}
	objects, err := c.objects(r.Manifest, false)
	if err != nil {
		// A broken third-party manifest should not hide healthy releases.
		if !detail {
			return row, nil
		}
		return Release{}, err
	}
	var documents []string
	for _, u := range objects {
		if row.Owner == "" {
			row.Owner = ownerOf(u.GetLabels(), u.GetAnnotations())
		}
		item := resource(u)
		if current && u.GetNamespace() == c.namespace {
			c.readiness(ctx, u, &item)
		}
		if item.Ready != nil && item.Desired != nil {
			if row.Ready == nil {
				row.Ready, row.Desired = new(int32), new(int32)
			}
			*row.Ready += *item.Ready
			*row.Desired += *item.Desired
		}
		if detail {
			item.Manifest, err = manifest(u)
			if err != nil {
				return Release{}, err
			}
			row.Resources = append(row.Resources, item)
			documents = append(documents, item.Manifest)
		}
	}
	if detail {
		row.Manifest = strings.Join(documents, "---\n")
		for _, hook := range r.Hooks {
			if hook == nil {
				continue
			}
			hooks, err := c.objects(hook.Manifest, false)
			if err != nil {
				return Release{}, err
			}
			for _, u := range hooks {
				item := resource(u)
				item.Manifest, err = manifest(u)
				if err != nil {
					return Release{}, err
				}
				for _, event := range hook.Events {
					item.Events = append(item.Events, string(event))
				}
				row.Hooks = append(row.Hooks, item)
			}
		}
	}
	return row, ctx.Err()
}

func resource(u *unstructured.Unstructured) Resource {
	return Resource{APIVersion: u.GetAPIVersion(), Name: u.GetName(), Namespace: u.GetNamespace(), Kind: u.GetKind()}
}

func manifest(u *unstructured.Unstructured) (string, error) {
	redacted, _ := agenthelm.RedactObject(u.Object)
	if u.IsList() {
		// Imported releases may store a Kubernetes List with embedded
		// Secrets. Its items have no independent scope or kind check.
		redacted["items"] = agenthelm.RedactedValue
	}
	data, err := yaml.Marshal(redacted)
	if err != nil {
		return "", ErrInvalid
	}
	return string(data), nil
}

func (c *Client) objects(raw string, strict bool) ([]*unstructured.Unstructured, error) {
	decoder := utilyaml.NewYAMLOrJSONDecoder(strings.NewReader(raw), 4096)
	var out []*unstructured.Unstructured
	for {
		u := new(unstructured.Unstructured)
		err := decoder.Decode(u)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, ErrInvalid
		}
		if len(u.Object) == 0 {
			continue
		}
		gvk := u.GroupVersionKind()
		if strict {
			if u.GetName() == "" || gvk.Empty() || u.IsList() || (u.GetNamespace() != "" && u.GetNamespace() != c.namespace) {
				return nil, ErrScope
			}
			m, err := c.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
			if err != nil || m.Scope.Name() != meta.RESTScopeNameNamespace {
				return nil, ErrScope
			}
			if u.GetKind() == "Secret" && strings.HasPrefix(u.GetName(), "sh.helm.release.") {
				return nil, ErrScope
			}
		}
		if u.GetNamespace() == "" && (strict || !agenthelm.IsClusterScopedKind(u.GetKind())) {
			u.SetNamespace(c.namespace)
		}
		out = append(out, u)
	}
}

// Read only the workload kinds with replica semantics. Lack of workload
// permission leaves readiness unknown rather than reporting zero replicas.
func (c *Client) readiness(ctx context.Context, u *unstructured.Unstructured, item *Resource) {
	if c.live == nil || u.GetAPIVersion() != "apps/v1" {
		return
	}
	var plural string
	switch u.GetKind() {
	case "Deployment":
		plural = "deployments"
	case "StatefulSet":
		plural = "statefulsets"
	case "DaemonSet":
		plural = "daemonsets"
	default:
		return
	}
	gvr := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: plural}
	live, err := c.live.Resource(gvr).Namespace(c.namespace).Get(ctx, u.GetName(), metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			item.Status = "missing"
		}
		return
	}
	desired, ok, _ := unstructured.NestedInt64(live.Object, "spec", "replicas")
	if !ok {
		desired = 1
	}
	ready, _, _ := unstructured.NestedInt64(live.Object, "status", "readyReplicas")
	if u.GetKind() == "DaemonSet" {
		desired, _, _ = unstructured.NestedInt64(live.Object, "status", "desiredNumberScheduled")
		ready, _, _ = unstructured.NestedInt64(live.Object, "status", "numberReady")
	}
	want, got := int32(desired), int32(ready)
	item.Desired, item.Ready = &want, &got
	item.Status = "ready"
	if ready < desired {
		item.Status = "progressing"
	}
}
