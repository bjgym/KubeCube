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

package namespace

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// stripPropagated removes the marker HNC left on the objects it copied into a
// namespace.
//
// Cleaning the namespace's own fields is not enough: HNC propagated whole
// objects down the tree, so a space can still hold the RoleBindings and Secrets
// it copied there, each carrying hnc.x-k8s.io/inherited-from. That label is
// load-bearing in exactly one place — syncmgr refuses to sync an object that
// carries it — so leaving it behind would quietly exempt those objects from
// syncing for good.
//
// The object is kept and only the marker goes. A RoleBinding in a space is
// legitimate either way, and the platform writes its own, so deleting the copy
// would be deleting something the platform may have since adopted.
//
// It is driven by the namespace event rather than by watching RoleBindings and
// Secrets, because watching Secrets means caching every Secret in the cluster,
// which is part of what made HNC heavy in the first place.
func (r *Reconciler) stripPropagated(ctx context.Context, namespace string) error {
	selector := client.MatchingLabelsSelector{Selector: inheritedSelector()}

	bindings := &rbacv1.RoleBindingList{}
	if err := r.reader.List(ctx, bindings, client.InNamespace(namespace), selector); err != nil {
		return err
	}
	for i := range bindings.Items {
		if err := r.stripInherited(ctx, &bindings.Items[i]); err != nil {
			return err
		}
	}

	secrets := &corev1.SecretList{}
	if err := r.reader.List(ctx, secrets, client.InNamespace(namespace), selector); err != nil {
		return err
	}
	for i := range secrets.Items {
		if err := r.stripInherited(ctx, &secrets.Items[i]); err != nil {
			return err
		}
	}

	return nil
}

// stripInherited removes the marker from one object, and does nothing when it is
// already gone, so that a reconcile writes only when it has something to change.
func (r *Reconciler) stripInherited(ctx context.Context, obj client.Object) error {
	marked := obj.GetLabels()
	if _, ok := marked[constants.HncInherited]; !ok {
		return nil
	}

	original, ok := obj.DeepCopyObject().(client.Object)
	if !ok {
		return nil
	}

	patch := client.MergeFrom(original)
	delete(marked, constants.HncInherited)
	obj.SetLabels(marked)

	clog.Info("removed the hnc inheritance marker from %v/%v", obj.GetNamespace(), obj.GetName())
	return r.Patch(ctx, obj, patch)
}

// inheritedSelector matches on the marker's presence rather than its value: HNC
// set it to the namespace it inherited from, which the cleanup has no use for.
func inheritedSelector() labels.Selector {
	req, err := labels.NewRequirement(constants.HncInherited, selection.Exists, nil)
	if err != nil {
		// a requirement on a constant key with no values cannot fail to build
		return labels.Nothing()
	}
	return labels.NewSelector().Add(*req)
}
