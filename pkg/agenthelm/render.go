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

package agenthelm

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
	"helm.sh/helm/v3/pkg/releaseutil"
)

// Render renders the chart stored on an existing release with proposed values.
//
// The chart comes from the release itself, so this previews an upgrade of the
// chart the platform already has. An install or a chart-version change needs a
// chart source the platform has not been given yet; those operations are
// refused by the handler rather than rendered from an invented chart.
func Render(current *Release, values map[string]interface{}) (*Release, error) {
	if current == nil {
		return nil, fmt.Errorf("a render preview needs the current release")
	}
	if current.ChartObject == nil {
		return nil, fmt.Errorf("the Helm release %s carries no chart to render", current.Ref())
	}

	merged := mergeValues(current.Config, values)
	options := chartutil.ReleaseOptions{
		Name:      current.Name,
		Namespace: current.Namespace,
		Revision:  current.Version + 1,
		IsUpgrade: true,
	}
	renderValues, err := chartutil.ToRenderValues(current.ChartObject, merged, options, nil)
	if err != nil {
		return nil, fmt.Errorf("preparing the values for %s: %w", current.Ref(), err)
	}
	files, err := engine.Render(current.ChartObject, renderValues)
	if err != nil {
		return nil, fmt.Errorf("rendering the chart for %s: %w", current.Ref(), err)
	}
	hooks, manifests, err := releaseutil.SortManifests(files, chartutil.DefaultCapabilities.APIVersions, releaseutil.InstallOrder)
	if err != nil {
		return nil, fmt.Errorf("sorting the rendered manifests for %s: %w", current.Ref(), err)
	}

	target := &Release{
		Name:         current.Name,
		Namespace:    current.Namespace,
		Version:      current.Version + 1,
		Status:       "pending-upgrade",
		Chart:        current.Chart,
		ChartVersion: current.ChartVersion,
		AppVersion:   current.AppVersion,
		Config:       merged,
		ChartObject:  current.ChartObject,
	}
	for _, manifest := range manifests {
		objects, parseErr := parseManifestObjects(manifest.Content, current.Namespace, func(gvk schema.GroupVersionKind) bool {
			return IsClusterScopedKind(gvk.Kind)
		})
		if parseErr != nil {
			return nil, fmt.Errorf("reading a rendered manifest of %s: %w", current.Ref(), parseErr)
		}
		for i := range objects {
			ref := refOfObject(&objects[i])
			target.Resources = append(target.Resources, ref)
			target.Objects = append(target.Objects, Manifest{
				Ref:    ref,
				Object: deepCopyMap(objects[i].Object),
				Digest: digestObject(objects[i].Object),
			})
		}
	}
	for _, helmHook := range hooks {
		if helmHook == nil {
			continue
		}
		objects, parseErr := parseManifestObjects(helmHook.Manifest, current.Namespace, func(gvk schema.GroupVersionKind) bool {
			return IsClusterScopedKind(gvk.Kind)
		})
		if parseErr != nil {
			return nil, fmt.Errorf("reading a rendered hook of %s: %w", current.Ref(), parseErr)
		}
		for i := range objects {
			hook := Hook{
				Ref:    refOfObject(&objects[i]),
				Object: deepCopyMap(objects[i].Object),
				Digest: digestObject(objects[i].Object),
				Weight: helmHook.Weight,
			}
			for _, event := range helmHook.Events {
				hook.Events = append(hook.Events, string(event))
			}
			for _, policy := range helmHook.DeletePolicies {
				hook.DeletePolicies = append(hook.DeletePolicies, string(policy))
			}
			target.Hooks = append(target.Hooks, hook)
		}
	}
	return target, nil
}

func mergeValues(base, override map[string]interface{}) map[string]interface{} {
	out := deepCopyMap(base)
	if out == nil {
		out = map[string]interface{}{}
	}
	for key, value := range override {
		baseMap, baseOK := out[key].(map[string]interface{})
		overrideMap, overrideOK := value.(map[string]interface{})
		if baseOK && overrideOK {
			out[key] = mergeValues(baseMap, overrideMap)
			continue
		}
		out[key] = value
	}
	return out
}
