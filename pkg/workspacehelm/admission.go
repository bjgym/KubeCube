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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

var ErrAdmission = errors.New("member cluster rejected a Helm dry run; check permissions, quota and admission policies")

const (
	releaseName      = "meta.helm.sh/release-name"
	releaseNamespace = "meta.helm.sh/release-namespace"
	managedBy        = "app.kubernetes.io/managed-by"
)

// Helm 3.12's dry run builds resources but does not run Kubernetes admission.
// Submit individual dry-run mutations with the member's credential. Quota is
// evaluated per request, just as it is for kubectl --dry-run=server.
func (c *Client) admit(ctx context.Context, name string, obj *unstructured.Unstructured, verb string, hook bool) error {
	gvk := obj.GroupVersionKind()
	mapping, err := c.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return ErrScope
	}
	ri := c.live.Resource(mapping.Resource).Namespace(c.namespace)
	live, err := ri.Get(ctx, obj.GetName(), metav1.GetOptions{})
	missing := apierrors.IsNotFound(err)
	if err != nil && !missing {
		return ErrAdmission
	}
	if !missing {
		a, l := live.GetAnnotations(), live.GetLabels()
		if ownerOf(a, l) != "" || live.GetNamespace() != c.namespace {
			return ErrScope
		}
		if hook {
			// Hooks are not tagged by Helm's normal ownership visitor.
			// Never let before-hook-creation delete an ordinary object.
			if a["helm.sh/hook"] == "" || a["helm.sh/hook"] != obj.GetAnnotations()["helm.sh/hook"] ||
				(a[releaseName] != "" && a[releaseName] != name) ||
				(a[releaseNamespace] != "" && a[releaseNamespace] != c.namespace) ||
				(l["app.kubernetes.io/instance"] != "" && l["app.kubernetes.io/instance"] != name) {
				return ErrScope
			}
		} else if a[releaseName] != name || a[releaseNamespace] != c.namespace || l[managedBy] != "Helm" {
			return ErrScope
		}
	}
	dry := []string{metav1.DryRunAll}
	if verb == "delete" || (hook && !missing) {
		if missing {
			return nil
		}
		uid := live.GetUID()
		// A replacement hook cannot also be dry-run created under the same
		// name. Its existing object has not actually been deleted.
		if err := ri.Delete(ctx, obj.GetName(), metav1.DeleteOptions{DryRun: dry, Preconditions: &metav1.Preconditions{UID: &uid}}); err != nil {
			return ErrAdmission
		}
		return nil
	}
	desired := obj.DeepCopy()
	if !hook {
		labels, annotations := desired.GetLabels(), desired.GetAnnotations()
		if labels == nil {
			labels = map[string]string{}
		}
		if annotations == nil {
			annotations = map[string]string{}
		}
		labels[managedBy] = "Helm"
		annotations[releaseName], annotations[releaseNamespace] = name, c.namespace
		desired.SetLabels(labels)
		desired.SetAnnotations(annotations)
	}
	if missing {
		_, err = ri.Create(ctx, desired, metav1.CreateOptions{DryRun: dry})
	} else {
		raw, marshalErr := json.Marshal(desired)
		if marshalErr != nil {
			return ErrInvalid
		}
		_, err = ri.Patch(ctx, obj.GetName(), types.MergePatchType, raw, metav1.PatchOptions{DryRun: dry})
	}
	if err != nil {
		return ErrAdmission
	}
	return nil
}
