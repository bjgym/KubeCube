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

package cluster

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// offboardable reports why a space cannot be released from its project, and
// returns nil when it can.
//
// It is the inverse of onboardable and is pure for the same reason: every rule is
// a statement about what the platform already knows, and the two facts it cannot
// know — that the namespace exists and that somebody owns it — are the caller's,
// which has a client.
//
// The order matters. A namespace nobody owns is refused for that rather than for
// whatever else it may also be, because releasing it would be a no-op dressed up
// as an action. A namespace the platform built itself is refused next, by its
// level: a project's own namespace is what its spaces hang from, and a tenant's
// is what projects hang from.
func offboardable(ns *corev1.Namespace) error {
	if ns == nil {
		return fmt.Errorf("it does not exist")
	}

	if _, _, owned := ownership.Of(ns); !owned {
		return fmt.Errorf("it is not managed by any tenant or project")
	}

	// The level is absent on a namespace an older platform wrote, which is the
	// one case where "owned but unlevelled" is a space rather than a mistake:
	// onboarding writes the level, and the create path always has.
	if level, ok := ownership.LevelOf(ns); ok {
		switch level {
		case ownership.LevelSpace:
			// the only level 空间管理 may release
		case ownership.LevelProject:
			return fmt.Errorf("it is a project's own namespace, which the project page owns")
		case ownership.LevelTenant:
			return fmt.Errorf("it is a tenant's own namespace, which the tenant page owns")
		case ownership.LevelSandbox:
			return fmt.Errorf("it is a sandbox namespace, which the agent session that created it owns")
		}
	}

	if isPlatformNamespace(ns.Name) {
		return fmt.Errorf("%v is a namespace the platform itself needs", ns.Name)
	}

	if !ns.DeletionTimestamp.IsZero() {
		return fmt.Errorf("it is being deleted")
	}

	return nil
}

// releasableLabels are the keys a release removes: the three ownership keys the
// onboard wrote, and the tenant and project pair the create path set on the
// request.
//
// They go together because they were written together. Leaving the tenant and
// project keys behind would make a namespace no owner covers still answer
// `kubecube.io/tenant` to the readers that select a tenant's whole subtree, so a
// released space would keep counting in its old tenant's inventory while
// belonging to nobody.
func releasableLabels(provided map[string]string) map[string]string {
	removed := map[string]string{}
	for _, key := range []string{
		ownership.Label,
		ownership.TenantKey,
		ownership.LevelKey,
		constants.TenantLabel,
		constants.ProjectLabel,
	} {
		if value, ok := provided[key]; ok {
			removed[key] = value
		}
	}
	return removed
}

// isPropagatedBinding reports whether a RoleBinding in a namespace was spread
// there by warden on behalf of a tenant or a project.
//
// These bindings are the half of onboarding a label removal cannot undo. Warden
// reconciles a user when a namespace's labels change, and its namespace predicate
// only fires for a namespace that still carries a tenant and a project, so a
// released namespace stops being watched while the bindings it already holds
// stay in place — its project's members keep reaching it. They have to be deleted
// as part of the release.
//
// Both marks are required. `kubecube.io/rbac` and the relationship label are
// what warden writes and nothing else does, and the `gen-` name is the third
// witness: warden names every binding it spreads `gen-<user>-<role>-<namespace>`.
// A binding a person wrote by hand is left alone, whatever it carries — it is
// not the platform's to remove, and it may be exactly why the namespace has to
// stay reachable.
func isPropagatedBinding(binding *rbacv1.RoleBinding) bool {
	lb := binding.GetLabels()
	if lb[constants.RbacLabel] != constants.TrueStr {
		return false
	}
	if lb[constants.LabelRelationship] == "" {
		return false
	}
	return strings.HasPrefix(binding.Name, "gen-")
}

// releasedSpaceQuotaName is the name of the quota a released space owns, derived
// as the create and onboard paths derive it: the cluster, the tenant, the project
// and the space, joined by dots.
//
// It is computed rather than read back because a release happens once per space
// and the quota may already be gone; the caller treats a missing one as already
// released.
func releasedSpaceQuotaName(cluster string, lb map[string]string, namespace string) string {
	return fmt.Sprintf("%s.%s.%s.%s",
		cluster,
		lb[ownership.TenantKey],
		lb[constants.ProjectLabel],
		namespace,
	)
}
