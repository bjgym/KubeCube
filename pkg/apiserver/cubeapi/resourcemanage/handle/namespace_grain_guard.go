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

package resourcemanage

import (
	"fmt"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/conversion"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
)

// namespaceGrainGuard is the pivot-side gate for namespace-grain members.
//
// Enforcement against a namespace-grain member is already guaranteed by the
// member's own RBAC — its stored credential holds no verbs outside the managed
// namespace, and every proxied request carries it. This guard exists for
// clarity and defense-in-depth, not for safety:
//
//   - a URL naming another namespace answers at the pivot with the grain, not
//     with the member's raw Forbidden;
//   - a cluster-scoped URL is refused before the pivot even dials the member;
//   - belongs.RelationshipDetermine deliberately passes list requests through,
//     so without this guard a cluster-scoped list would reach the member and
//     surface as a foreign 403.
//
// Deny by default is the rule for anything the URL cannot prove namespaced:
// subresources (pods/log, deployments/scale) inherit their parent's namespace,
// but only through an explicit namespace segment in the URL, which is exactly
// what this guard checks. A parse failure is a refusal, never a pass-through:
// on a namespace-grain member, an URL the guard cannot reason about is one the
// grain's grant does not cover.
func namespaceGrainGuard(cluster, url string) error {
	member, err := multicluster.Interface().Get(cluster)
	if err != nil {
		// Unknown cluster is the proxy's normal failure path; let it answer.
		return nil
	}
	raw := member.RawCluster
	if raw == nil || raw.Spec.AccessScope != "namespace" {
		return nil
	}
	managed := raw.Spec.ManagedNamespace

	_, isNamespaced, _, err := conversion.ParseURL(url)
	if err != nil {
		return fmt.Errorf("proxy url %q cannot be parsed for a namespace-grain member: %v", url, err)
	}
	if !isNamespaced {
		return fmt.Errorf(
			"this member is namespace-grain and only manages namespace %q; cluster-scoped access is not part of its grant", managed)
	}

	ns := namespaceFromURL(url)
	if ns != managed {
		return fmt.Errorf(
			"this member is namespace-grain and only manages namespace %q, not %q", managed, ns)
	}
	return nil
}

// namespaceFromURL extracts the `namespaces/<ns>` segment's value.
func namespaceFromURL(url string) string {
	parts := strings.Split(strings.Trim(url, "/"), "/")
	for i, p := range parts {
		if p == "namespaces" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}
