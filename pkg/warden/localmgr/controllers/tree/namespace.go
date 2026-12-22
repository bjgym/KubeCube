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

package tree

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clog"
)

// NamespaceState is what a reconcile finds when it looks for the namespace a
// tenant's or a project's tree is rooted at.
//
// It exists because "the namespace is missing" has two causes that want opposite
// answers: a tenant created a moment ago whose namespace has not been built yet,
// and a namespace that was built, used, and then deleted by somebody. The first
// has to be created; the second has to be asked about. Neither the API server
// nor a bare Get can tell them apart — the only thing that can is a record left
// when the namespace was first created.
type NamespaceState string

const (
	// NamespacePresent means the namespace exists and nothing is to be done.
	NamespacePresent NamespaceState = "present"

	// NamespaceNeverBuilt means no namespace exists and none was ever built, so
	// this reconcile is the first one to see the object.
	NamespaceNeverBuilt NamespaceState = "never-built"

	// NamespaceDeleted means a namespace was built before and is now gone.
	NamespaceDeleted NamespaceState = "deleted"
)

// NamespaceCreatedAnnotation records, on the pivot's Tenant or Project object,
// that its namespace has been built at least once.
//
// It lives on the object rather than on the namespace, because the namespace is
// the thing that goes missing: a record written into it disappears with it, and
// the next reconcile would read the loss as a first build and quietly rebuild.
//
// It is written only by the controller serving the cluster that owns the object.
// A member's warden mirrors its Tenant and Project objects from the pivot and
// replaces its own copy on every sync, so an annotation a member wrote there is
// lost on the next resync; the annotation says something about the platform's
// tree, which the pivot owns.
const NamespaceCreatedAnnotation = "kubecube.io/namespace-created"

// NamespaceDeletedAnnotation records that the namespace was found missing after
// having been built, so every reader of the object can see that the tree is
// waiting on a person rather than merely incomplete.
//
// It carries the discovery time. It is written when the loss is first noticed
// and removed once somebody has answered, which is what makes it the console's
// "this needs a decision" marker rather than another status field.
const NamespaceDeletedAnnotation = "kubecube.io/namespace-deleted"

// StateOf answers what a reconcile should do about an object's namespace, from
// the namespace's existence and the two records.
//
// The order matters. An existing namespace is present whatever the annotations
// say, because the annotations are a record of the past and the namespace is the
// present. A missing namespace is never-built only when nothing says otherwise:
// either marker means one existed once, and a namespace that existed and is gone
// waits for a person rather than being rebuilt under them.
//
// The two markers differ only in what they say about how far the wait has got.
// Deleted is "the loss was noticed and recorded"; created alone is "the loss is
// being noticed right now", which is the pass that writes the first one.
func StateOf(exists bool, annotations map[string]string) NamespaceState {
	if exists {
		return NamespacePresent
	}
	if annotations[NamespaceDeletedAnnotation] != "" || annotations[NamespaceCreatedAnnotation] != "" {
		return NamespaceDeleted
	}
	return NamespaceNeverBuilt
}

// patchAnnotation writes one annotation on an object, or removes it when value
// is nil.
//
// It is a JSON merge patch of that single key rather than an Update of the whole
// object: the controller holds a copy that another writer — the console's own
// edit, a sync from the pivot — may have moved past, and a merge patch of one
// annotation cannot lose their work. A nil value is how JSON merge patch spells
// a removal.
func patchAnnotation(ctx context.Context, c client.Client, obj client.Object, key string, value *string) error {
	var patch string
	if value == nil {
		patch = fmt.Sprintf(`{"metadata":{"annotations":{%q:null}}}`, key)
	} else {
		encoded, err := json.Marshal(*value)
		if err != nil {
			return fmt.Errorf("encoding the %s annotation: %w", key, err)
		}
		patch = fmt.Sprintf(`{"metadata":{"annotations":{%q:%s}}}`, key, encoded)
	}

	if err := c.Patch(ctx, obj, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
		return fmt.Errorf("writing the %s annotation on %s %q: %w",
			key, obj.GetObjectKind().GroupVersionKind().Kind, obj.GetName(), err)
	}

	return nil
}

// markNamespaceDeleted records, on the object, that its namespace was found
// missing after having been built.
func markNamespaceDeleted(ctx context.Context, c client.Client, obj client.Object) error {
	if obj.GetAnnotations()[NamespaceDeletedAnnotation] != "" {
		return nil
	}
	value := time.Now().UTC().Format(time.RFC3339)
	return patchAnnotation(ctx, c, obj, NamespaceDeletedAnnotation, &value)
}

// rememberNamespaceBuilt records, on the object, that its namespace exists.
//
// The record is written after the namespace is created, never before: a marker
// written first would describe a build that may not have happened, and the next
// reconcile would then read a genuine first attempt as a deleted namespace and
// wait for a person who was never needed.
func rememberNamespaceBuilt(ctx context.Context, c client.Client, obj client.Object) error {
	if obj.GetAnnotations()[NamespaceCreatedAnnotation] != "" {
		return nil
	}
	value := time.Now().UTC().Format(time.RFC3339)
	return patchAnnotation(ctx, c, obj, NamespaceCreatedAnnotation, &value)
}

// clearStaleDeleted drops only the deleted marker, leaving the build record.
//
// This is the pass that finds the namespace present again after a decision was
// recorded against it — the answer to that decision has already been carried out,
// so the marker describes a state that no longer holds. The build record stays:
// it is what lets a later loss be recognised, and it is true.
func clearStaleDeleted(ctx context.Context, c client.Client, obj client.Object) error {
	if obj.GetAnnotations()[NamespaceDeletedAnnotation] == "" {
		return nil
	}
	return patchAnnotation(ctx, c, obj, NamespaceDeletedAnnotation, nil)
}

// ClearDeleted removes both records, which is how a person answers "rebuild it".
//
// Both, not just the deleted one: StateOf treats either marker as a wait, so
// leaving the build record behind would keep the next reconcile waiting on a
// decision that has already been made. With both gone the object reads as
// never-built, the next reconcile builds, and the build writes the record back —
// so a second loss is recognisable as one.
//
// It is a no-op on an object carrying neither, so the rebuild path can call it
// unconditionally.
func ClearDeleted(ctx context.Context, c client.Client, obj client.Object) error {
	annotations := obj.GetAnnotations()
	if annotations[NamespaceDeletedAnnotation] == "" && annotations[NamespaceCreatedAnnotation] == "" {
		return nil
	}
	if annotations[NamespaceDeletedAnnotation] != "" {
		if err := patchAnnotation(ctx, c, obj, NamespaceDeletedAnnotation, nil); err != nil {
			return err
		}
	}
	if annotations[NamespaceCreatedAnnotation] != "" {
		return patchAnnotation(ctx, c, obj, NamespaceCreatedAnnotation, nil)
	}
	return nil
}

// reconcileNamespace builds the namespace an object's tree is rooted at, or
// records that it is missing and leaves the decision to a person.
//
// It is the shared body of the tenant and project controllers: the two trees
// differ in their namespace's name and in its labels, and in nothing this
// function decides. One copy is what stops the two from drifting — a rule about
// a missing namespace that held for tenants but not for projects would be a
// defect nobody could see from either file alone.
//
// The three outcomes:
//
//   - the namespace exists              → nothing to create; the build is recorded
//     if it never was, which is what lets a later loss be recognised as one;
//   - the namespace was never built     → create it, then record the build;
//   - the namespace was built and went  → do not create it; record the loss and
//     wait for a person to choose between rebuilding and deleting.
func Reconcile(ctx context.Context, c client.Client, obj client.Object, namespace string, labels map[string]string) (NamespaceState, error) {
	existing := &corev1.Namespace{}
	err := c.Get(ctx, types.NamespacedName{Name: namespace}, existing)
	if err == nil {
		// The namespace is there, so nothing is missing and nobody is waiting —
		// whatever the annotations say. A deleted marker left on an object whose
		// namespace exists is a stale one: the console reads it as "this needs a
		// decision" and warns about a namespace that is in fact fine.
		//
		// Stale rather than exotic: two reconciles of the same object can overlap —
		// one answering "rebuild it" creates the namespace while another, holding a
		// copy it read a moment earlier, still sees it missing and records the loss.
		// Observed on a live cluster, created and deleted written in the same second
		// for a namespace that existed.
		if err := clearStaleDeleted(ctx, c, obj); err != nil {
			return NamespacePresent, err
		}
		if obj.GetAnnotations()[NamespaceCreatedAnnotation] == "" {
			return NamespacePresent, rememberNamespaceBuilt(ctx, c, obj)
		}
		return NamespacePresent, nil
	}
	if !apierrors.IsNotFound(err) {
		return NamespacePresent, err
	}

	switch StateOf(false, obj.GetAnnotations()) {
	case NamespaceDeleted:
		clog.Warn("%s %q has no namespace %s although one was built before: waiting for a decision instead of rebuilding it",
			obj.GetObjectKind().GroupVersionKind().Kind, obj.GetName(), namespace)
		return NamespaceDeleted, markNamespaceDeleted(ctx, c, obj)
	case NamespaceNeverBuilt:
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: labels}}
		if err := c.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
			return NamespaceNeverBuilt, err
		}
		return NamespacePresent, rememberNamespaceBuilt(ctx, c, obj)
	default:
		return NamespacePresent, nil
	}
}
