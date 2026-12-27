/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
