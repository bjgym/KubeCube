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

package agent

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// objectIsGroupMember reports whether one object is a member of a group under
// the anchor model. An environment anchor is a member when it carries the
// group's label; every other object joins through its ownerReferences, so a
// workload is a member when an ownerReference names an anchor that is bound to
// this group.
//
// A label on an ordinary resource no longer makes it a member: the old model
// placed the group label on every environment resource, and an environment
// resource that still carries it (until migration) must not be treated as a
// second declaration. The check is deliberately one hop for modification
// targets - workloads and middleware objects are owned directly by their
// anchor - and it never widens beyond the namespace it was asked about.
func objectIsGroupMember(ctx context.Context, cluster, groupUID string, object *unstructured.Unstructured) (bool, error) {
	if object == nil {
		return false, nil
	}
	if object.GetLabels()[resourcegroup.Label] == groupUID &&
		resourcegroup.IsAnchor(object.GroupVersionKind().GroupKind()) {
		return true, nil
	}
	cli, err := platformMemberClient(cluster)
	if err != nil {
		return false, err
	}
	namespace := object.GetNamespace()
	for _, owner := range object.GetOwnerReferences() {
		if owner.Kind != resourcegroup.AnchorKind || owner.APIVersion != appv1.GroupVersion.String() {
			continue
		}
		anchor := &appv1.AgentEnvironment{}
		if err := cli.Get(ctx, types.NamespacedName{Namespace: namespace, Name: owner.Name}, anchor); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return false, fmt.Errorf("reading the owner %s/%s: %w", namespace, owner.Name, err)
		}
		if owner.UID != "" && string(anchor.UID) != string(owner.UID) {
			continue
		}
		return anchor.GetLabels()[resourcegroup.Label] == groupUID, nil
	}
	return false, nil
}
