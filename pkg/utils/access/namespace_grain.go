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

package access

import (
	"context"

	"k8s.io/apimachinery/pkg/types"

	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// NamespaceGrainUserAllowed answers whether the console user may operate a
// namespace-grain member.
//
// Cluster-grain members delegate user authorization to the member apiserver:
// KubeCube forwards the console user's identity via impersonation, and the
// member's own RBAC decides. A namespace-grain credential cannot do that. The
// Kubernetes impersonation permission for users and groups is cluster-scoped,
// and the grain exists precisely for credentials that hold no cluster-scoped
// verb; a Role in the managed namespace therefore cannot grant it. A request
// carrying Impersonate-User is rejected by the member before its Role is read.
//
// The platform substitutes for that missing member-side delegation with a
// pivot-side boundary: only platform administrators may use a namespace-grain
// member through the API server. That matches how the console already treats
// the member's unowned namespace (it is shown only to platform administrators)
// and means a namespace-grain credential can never become a way for an
// ordinary tenant user to borrow its permissions. Per-user grants for
// namespace-grain members would need an explicit mapping design and are
// deliberately not guessed here.
//
// The first return value distinguishes a cluster-grain cluster (false) from a
// namespace-grain one (true), so callers keep their existing cluster-grain
// behavior unchanged.
func NamespaceGrainUserAllowed(cluster, username string) (isNamespaceGrain, allowed bool) {
	if _, ok := multicluster.NamespaceGrainOf(cluster); !ok {
		return false, false
	}
	return true, IsPlatformAdminUser(username)
}

// IsPlatformAdminUser reports whether the named KubeCube user is a platform
// administrator. A missing user, an unreachable pivot cache, or an empty name
// answers false: this is an authorization boundary, so anything it cannot
// verify is a refusal.
func IsPlatformAdminUser(username string) bool {
	if username == "" {
		return false
	}
	if !clients.Ready() {
		return false
	}
	local := clients.Interface().Kubernetes(constants.LocalCluster)
	if local == nil {
		return false
	}
	user := &userv1.User{}
	if err := local.Cache().Get(context.Background(), types.NamespacedName{Name: username}, user); err != nil {
		return false
	}
	return userv1.IsPlatformAdmin(user)
}
