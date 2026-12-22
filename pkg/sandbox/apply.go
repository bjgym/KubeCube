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
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// FieldManager names the platform as the owner of the fields it applies, so a
// later apply can tell its own fields from everyone else's.
const FieldManager = "kubecube-sandbox"

// Applier applies a manifest set into a sandbox namespace.
//
// It is apply-only on purpose. A sandbox is a disposable namespace, so there is
// nothing to prune, nothing to adopt and no revision to keep: teardown is
// deleting the namespace. That is why the half of a release manager that
// deletes things is absent here rather than missing.
type Applier struct {
	Client client.Client

	// Policy is checked before anything reaches the cluster: a set that names a
	// cluster-scoped kind, a privileged container or a foreign namespace is
	// refused without a request being made.
	Policy Policy
}

// RefusedError carries every violation, so one attempt reports all the reasons
// instead of one per round trip.
type RefusedError struct {
	Violations []Violation
}

func (e *RefusedError) Error() string {
	reasons := make([]string, 0, len(e.Violations))
	for _, v := range e.Violations {
		reasons = append(reasons, v.String())
	}
	return "the manifest set was refused: " + strings.Join(reasons, "; ")
}

// DryRun asks the API server to validate the set without keeping it, so a
// session learns about an invalid manifest before it changes the sandbox.
func (a Applier) DryRun(ctx context.Context, objs []unstructured.Unstructured) error {
	return a.apply(ctx, objs, client.DryRunAll)
}

// Apply applies the set into the sandbox namespace, in kind order.
func (a Applier) Apply(ctx context.Context, objs []unstructured.Unstructured) error {
	return a.apply(ctx, objs)
}

func (a Applier) apply(ctx context.Context, objs []unstructured.Unstructured, extra ...client.PatchOption) error {
	if violations := a.Policy.Check(objs); len(violations) > 0 {
		return &RefusedError{Violations: violations}
	}

	options := append([]client.PatchOption{client.FieldOwner(FieldManager), client.ForceOwnership}, extra...)

	for _, obj := range Order(objs) {
		target := obj.DeepCopy()
		if target.GetNamespace() == "" {
			target.SetNamespace(a.Policy.Namespace)
		}

		if err := a.Client.Patch(ctx, target, client.Apply, options...); err != nil {
			return fmt.Errorf("apply %s %s: %w", target.GetKind(), objectName(target), err)
		}
	}

	return nil
}

func objectName(obj *unstructured.Unstructured) string {
	if obj.GetNamespace() == "" {
		return obj.GetName()
	}
	return obj.GetNamespace() + "/" + obj.GetName()
}
