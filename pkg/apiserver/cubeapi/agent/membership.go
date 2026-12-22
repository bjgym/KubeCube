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
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// objectIsGroupMember reports whether one object is a member of a group. An
// object a person declared carries the group's label; a derived member is
// reached through its ownerReferences from a declared member. Both environment
// anchors and ordinary Kubernetes/custom resources can be declared, so the
// walk cannot stop at one anchor hop: a declared workload may itself own a
// ReplicaSet or a custom controller may own the target workload.
//
// The walk stays inside the target's namespace, matches owner UIDs when the
// reference carries one, and stops when it has no further owner, so a failed
// read or a missing ancestor narrows membership rather than guessing.
func objectIsGroupMember(ctx context.Context, cluster, groupUID string, object *unstructured.Unstructured) (bool, error) {
	if object == nil {
		return false, nil
	}
	cli, err := platformMemberClient(cluster)
	if err != nil {
		return false, err
	}
	return objectOrOwnerIsGroupMember(ctx, cli, groupUID, object, map[string]bool{})
}

func objectOrOwnerIsGroupMember(ctx context.Context, cli client.Client, groupUID string, object *unstructured.Unstructured, seen map[string]bool) (bool, error) {
	if object == nil {
		return false, nil
	}
	if object.GetLabels()[resourcegroup.Label] == groupUID {
		return true, nil
	}
	namespace := object.GetNamespace()
	for _, owner := range object.GetOwnerReferences() {
		if owner.APIVersion == "" || owner.Kind == "" || owner.Name == "" {
			continue
		}
		key := owner.APIVersion + "/" + owner.Kind + "/" + namespace + "/" + owner.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		ownerGV, err := schema.ParseGroupVersion(owner.APIVersion)
		if err != nil {
			continue
		}
		ownerObject := &unstructured.Unstructured{}
		ownerObject.SetGroupVersionKind(ownerGV.WithKind(owner.Kind))
		if err := cli.Get(ctx, types.NamespacedName{Namespace: namespace, Name: owner.Name}, ownerObject); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return false, fmt.Errorf("reading the owner %s/%s: %w", namespace, owner.Name, err)
		}
		if owner.UID != "" && string(ownerObject.GetUID()) != string(owner.UID) {
			continue
		}
		found, err := objectOrOwnerIsGroupMember(ctx, cli, groupUID, ownerObject, seen)
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}
