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
