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
	"encoding/json"
	"errors"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage/driver"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
)

// Execute reproduces preview, including admission, before invoking Helm.
// The storage driver also checks the actual live render before the first write.
// This catches time-dependent templates, lookups and concurrent revisions.
func (c *Client) Execute(ctx context.Context, req Request, expectedDigest string) error {
	if req.CreatedUID != nil {
		*req.CreatedUID = ""
	}
	if c.readOnly {
		return ErrScope
	}
	if expectedDigest == "" {
		return ErrChanged
	}
	p, err := c.prepare(ctx, req)
	if err != nil {
		return err
	}
	if p.plan.Digest != expectedDigest {
		return ErrChanged
	}
	cfg, err := c.actionConfig(ctx)
	if err != nil {
		return err
	}
	cfg.Releases.Driver = &reviewedDriver{Driver: cfg.Releases.Driver, ctx: ctx, client: c, approved: &p}
	switch req.Action {
	case "rollback":
		rollback := action.NewRollback(cfg)
		rollback.Version, rollback.Wait, rollback.Timeout = req.TargetRevision, true, agenthelm.DefaultActionTimeout
		rollback.MaxHistory = 0
		err = rollback.Run(req.Name)
	case "uninstall":
		uninstall := action.NewUninstall(cfg)
		uninstall.Wait, uninstall.Timeout = true, agenthelm.DefaultActionTimeout
		_, err = uninstall.Run(req.Name)
	default:
		_, err = c.render(ctx, cfg, p.request, false)
	}
	if errors.Is(err, ErrChanged) {
		return ErrChanged
	}
	if err != nil {
		return ErrAction
	}
	return nil
}

// Helm mutates dependencies and values during rendering. Each invocation
// must start with its own chart, including the private child chart tree.
func copyChart(src *chart.Chart) (*chart.Chart, error) {
	if src == nil {
		return nil, ErrInvalid
	}
	b, err := json.Marshal(src)
	if err != nil {
		return nil, ErrInvalid
	}
	var ch chart.Chart
	if json.Unmarshal(b, &ch) != nil || ch.Metadata.Validate() != nil {
		return nil, ErrInvalid
	}
	for _, files := range [][]*chart.File{ch.Files, ch.Templates} {
		for _, file := range files {
			if file == nil {
				return nil, ErrInvalid
			}
		}
	}
	if len(ch.Schema) > 0 {
		var schema interface{}
		if json.Unmarshal(ch.Schema, &schema) != nil || !localReferences(schema) {
			return nil, ErrInvalid
		}
	}
	for _, dep := range src.Dependencies() {
		cloned, err := copyChart(dep)
		if err != nil {
			return nil, err
		}
		ch.AddDependency(cloned)
	}
	if action.CheckDependencies(&ch, ch.Metadata.Dependencies) != nil {
		return nil, ErrInvalid
	}
	return &ch, nil
}

// Values schema resolution must never fetch files or additional endpoints.
func localReferences(schema interface{}) bool {
	switch v := schema.(type) {
	case map[string]interface{}:
		for key, child := range v {
			if key == "$ref" {
				if ref, ok := child.(string); !ok || !strings.HasPrefix(ref, "#") {
					return false
				}
			}
			if !localReferences(child) {
				return false
			}
		}
	case []interface{}:
		for _, child := range v {
			if !localReferences(child) {
				return false
			}
		}
	}
	return true
}

func (c *Client) render(ctx context.Context, cfg *action.Configuration, req Request, dry bool) (*release.Release, error) {
	ch, err := copyChart(req.Chart)
	if err != nil {
		return nil, err
	}
	if ch.Metadata.Type == "library" {
		return nil, ErrInvalid
	}
	if len(ch.CRDObjects()) != 0 {
		return nil, ErrScope
	}
	var target *release.Release
	if req.Action == "install" {
		install := action.NewInstall(cfg)
		install.ReleaseName, install.Namespace = req.Name, c.namespace
		install.SkipCRDs, install.DryRun = true, dry
		install.Wait, install.Timeout = true, agenthelm.DefaultActionTimeout
		target, err = install.RunWithContext(ctx, ch, req.Values)
	} else {
		upgrade := action.NewUpgrade(cfg)
		upgrade.Namespace, upgrade.DryRun = c.namespace, dry
		upgrade.ResetValues = true // already merged the approved overrides
		upgrade.MaxHistory = 0     // never prune unreviewed history on Create
		upgrade.Wait, upgrade.Timeout = true, agenthelm.DefaultActionTimeout
		target, err = upgrade.RunWithContext(ctx, req.Name, ch, req.Values)
	}
	if err != nil {
		// Helm errors can contain rendered secrets and user values.
		if errors.Is(err, ErrChanged) {
			return nil, ErrChanged
		}
		if dry {
			return nil, ErrRender
		}
		return nil, ErrAction
	}
	if !c.matches(target, req.Name, req.Revision+1) {
		return nil, ErrChanged
	}
	return target, nil
}

type reviewedDriver struct {
	driver.Driver
	ctx      context.Context
	client   *Client
	approved *prepared
}

func sameContent(actual, expected *release.Release) bool {
	got, err := digest(content(actual))
	if err != nil {
		return false
	}
	want, err := digest(content(expected))
	return err == nil && got == want
}

func (d *reviewedDriver) checkCurrent(current *release.Release) error {
	p := d.approved
	if p.before == nil || !d.client.matches(current, p.request.Name, p.request.Revision) ||
		current.Info.Status != p.before.Info.Status || !sameContent(current, p.before) {
		return ErrChanged
	}
	uid, owner, err := d.client.identity(d.ctx, current)
	if err != nil || uid != p.request.UID || owner != "" {
		return ErrChanged
	}
	return nil
}

// Helm 3 executes uninstall hooks immediately after querying history. This
// is the last point to check the exact release selected for removal.
func (d *reviewedDriver) Query(labels map[string]string) ([]*release.Release, error) {
	records, err := d.Driver.Query(labels)
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var latest *release.Release
	for _, r := range records {
		if !d.client.matches(r, d.approved.request.Name, 0) || seen[r.Version] {
			return nil, ErrChanged
		}
		seen[r.Version] = true
		if latest == nil || latest.Version < r.Version {
			latest = r
		}
	}
	if labels["status"] == "" {
		if err := d.checkCurrent(latest); err != nil {
			return nil, err
		}
	}
	return records, nil
}

// Install, upgrade and rollback all create a pending revision before hooks.
// Reject drift here, before persisting the revision or touching workloads.
func (d *reviewedDriver) Create(key string, r *release.Release) error {
	p := d.approved
	if d.ctx.Err() != nil || !sameContent(r, p.after) {
		return ErrChanged
	}
	// Test-only hooks are absent from the deployment digest. Validate their
	// live render as well, since Helm stores them with the pending revision.
	for _, hook := range r.Hooks {
		if testOnly(hook) {
			if _, err := d.client.objects(hook.Manifest, true); err != nil {
				return ErrChanged
			}
		}
	}
	current, err := d.client.load(p.request.Name, 0)
	if p.before == nil {
		if !errors.Is(err, driver.ErrReleaseNotFound) {
			return ErrChanged
		}
	} else if err != nil || d.checkCurrent(current) != nil {
		return ErrChanged
	}
	if p.request.Action == "rollback" {
		target, err := d.client.load(p.request.Name, p.request.TargetRevision)
		if err != nil {
			return ErrChanged
		}
		uid, owner, err := d.client.identity(d.ctx, target)
		if err != nil || uid != p.targetUID || owner != "" {
			return ErrChanged
		}
		target.Version = r.Version
		if !sameContent(target, r) {
			return ErrChanged
		}
	}
	// Capture the response to the synchronous CREATE itself. A subsequent
	// GET could see a different Secret recreated under this revision's name.
	capture := &createdSecret{SecretInterface: d.client.secrets, ctx: d.ctx}
	if err := driver.NewSecrets(capture).Create(key, r); err != nil {
		return err
	}
	obj := capture.result
	if obj == nil || obj.UID == "" || obj.Name != key || obj.Namespace != d.client.namespace ||
		obj.Type != "helm.sh/release.v1" || obj.Labels["owner"] != "helm" || obj.Labels["name"] != r.Name ||
		ownerOf(obj.Annotations, obj.Labels) != "" {
		return ErrChanged
	}
	if p.request.CreatedUID != nil {
		*p.request.CreatedUID = string(obj.UID)
	}
	return nil
}

type createdSecret struct {
	corev1.SecretInterface
	ctx    context.Context
	result *v1.Secret
}

func (s *createdSecret) Create(_ context.Context, secret *v1.Secret, options metav1.CreateOptions) (*v1.Secret, error) {
	var err error
	s.result, err = s.SecretInterface.Create(s.ctx, secret, options)
	return s.result, err
}
