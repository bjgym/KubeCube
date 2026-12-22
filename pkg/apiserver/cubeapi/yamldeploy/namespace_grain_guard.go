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
