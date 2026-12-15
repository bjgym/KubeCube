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

package yamldeploy

import (
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
)

// namespaceGrainDeployGuard refuses a YAML deploy against a namespace-grain
// member for a caller or object the grain does not cover: a caller who is not a
// platform administrator, an object naming another namespace, and an object
// with no namespace at all (a cluster-scoped custom resource, a Namespace
// object, a ClusterRole). The member's own credential cannot impersonate the
// console user, so the caller check happens at the pivot; the object checks
// answer with the grain before the member is dialed, per object, so one bad
// object names itself instead of failing the batch with a foreign 403.
func namespaceGrainDeployGuard(clusterName, username string, objects []unstructured.Unstructured) error {
	managed, isNamespaceGrain := multicluster.NamespaceGrainOf(clusterName)
	if !isNamespaceGrain {
		// Unknown cluster, or a cluster-grain member: the normal paths answer.
		return nil
	}
	if !access.IsPlatformAdminUser(username) {
		return fmt.Errorf(
			"namespace-grain member %q can only be operated from the console by a platform administrator: "+
				"its credential holds namespace-only permissions and cannot impersonate console users",
			clusterName)
	}

	for i := range objects {
		obj := &objects[i]
		ns := obj.GetNamespace()
		kind := obj.GetKind()
		if ns == "" {
			return fmt.Errorf(
				"object %d (%s %s) carries no namespace: this member is namespace-grain and only accepts objects in namespace %q",
				i+1, kind, obj.GetName(), managed)
		}
		if ns != managed {
			return fmt.Errorf(
				"object %d (%s %s) names namespace %q: this member is namespace-grain and only accepts objects in namespace %q",
				i+1, kind, obj.GetName(), ns, managed)
		}
	}
	return nil
}
