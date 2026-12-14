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
)

// namespaceGrainDeployGuard refuses a YAML deploy against a namespace-grain
// member for any object the grain does not cover: an object naming another
// namespace, and an object with no namespace at all (a cluster-scoped custom
// resource, a Namespace object, a ClusterRole). The member's own RBAC would
// refuse the same request; the guard answers with the grain before the member
// is dialed, per object, so one bad object names itself instead of failing the
// batch with a foreign 403.
func namespaceGrainDeployGuard(clusterName string, objects []unstructured.Unstructured) error {
	member, err := multicluster.Interface().Get(clusterName)
	if err != nil || member.RawCluster == nil || member.RawCluster.Spec.AccessScope != "namespace" {
		// Unknown cluster, or a cluster-grain member: the normal paths answer.
		return nil
	}
	managed := member.RawCluster.Spec.ManagedNamespace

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
