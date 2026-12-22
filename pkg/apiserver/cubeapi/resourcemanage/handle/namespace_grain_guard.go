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

package resourcemanage

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/conversion"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
)

// namespaceGrainGuard is the pivot-side gate for namespace-grain members.
//
// A namespace-grain member's stored credential holds no verbs outside the
// managed namespace, and every operation executed with it is bounded by that
// Role. What this guard adds is the part the member credential cannot enforce:
// the member cannot impersonate console users (that permission is cluster
// scoped), so the grain has no member-side per-user RBAC. The pivot-side
// boundary is therefore the platform administrator set — see
// access.NamespaceGrainUserAllowed. In addition, the guard answers the grain's
// structural limits:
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
func namespaceGrainGuard(cluster, url, username string) error {
	managed, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster)
	if !isNamespaceGrain {
		// Unknown cluster, or a cluster-grain member: the normal paths answer.
		return nil
	}
	if !access.IsPlatformAdminUser(username) {
		return fmt.Errorf(
			"namespace-grain member %q can only be operated from the console by a platform administrator: "+
				"its credential holds namespace-only permissions and cannot impersonate console users",
			cluster)
	}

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

// stripImpersonationHeaders removes every impersonation header from a request
// before it is forwarded to a namespace-grain member.
//
// The auth middleware stamps the console user's Impersonate-User onto every
// request; a namespace-grain credential cannot exercise that impersonation (the
// permission is cluster-scoped), so forwarding it turns every console request
// into a 403. The guard has already established which grain this is and that
// the caller may use it; the request executes as the stored credential, whose
// Role is the member-side boundary.
func stripImpersonationHeaders(header http.Header) {
	for key := range header {
		if strings.HasPrefix(strings.ToLower(key), "impersonate-") {
			header.Del(key)
		}
	}
}
