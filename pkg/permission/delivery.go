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

package permission

import (
	"sort"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// ValidDeliveryPermission deliberately excludes selectors and baseline grants.
// A delivery observation covers exactly the named, UID-pinned resource groups.
func ValidDeliveryPermission(spec appv1.AgentPermissionSpec) bool {
	t := spec.Target
	if spec.Source != appv1.PermissionSourceManual || spec.SessionRef == nil || spec.SessionRef.Namespace == "" || spec.SessionRef.Name == "" || spec.SessionRef.UID == "" ||
		spec.GroupRef != nil || spec.Cluster == "" || len(spec.Namespaces) == 0 || len(spec.Tools) == 0 || len(spec.Operations) > 0 || spec.Execution != "" || spec.Constraints.Exec != nil ||
		len(t.Objects) == 0 || len(t.Kinds)+len(t.MatchLabels)+len(t.MatchAnnotations)+len(t.ExcludeKinds)+len(t.ExcludeObjects) > 0 ||
		(spec.TTL != nil && spec.TTL.Duration <= 0) || (spec.Effect != appv1.PermissionEffectAllow && spec.Effect != appv1.PermissionEffectDeny) {
		return false
	}
	for _, tool := range spec.Tools {
		if !appv1.IsDeliveryTool(tool) {
			return false
		}
	}
	namespaces := map[string]bool{}
	for _, n := range spec.Namespaces {
		namespaces[n] = true
	}
	for _, obj := range t.Objects {
		if len(validation.IsDNS1123Label(obj.Namespace)) > 0 || len(validation.IsDNS1123Subdomain(obj.Name)) > 0 {
			return false
		}
		if obj.APIVersion != appv1.GroupVersion.String() || obj.Kind != "ResourceGroup" || obj.Namespace == "" || !namespaces[obj.Namespace] || obj.UID == "" || obj.Name == "" {
			return false
		}
	}
	return true
}

// DeliveryGroups intersects a project boundary with non-expired permissions.
// Generic "get" never implies observation, and a pipeline permission never
// grants a Kubernetes read. Callers must check the live group UID separately.
func DeliveryGroups(session *appv1.AgentSession, items []appv1.AgentPermission, boundary map[string]bool, now time.Time) map[appv1.ToolName][]appv1.GroupRef {
	if !session.IsDeliveryObserver() || session.UID == "" || session.Spec.Scope.Ref.UID == "" {
		return nil
	}
	enabled := map[appv1.ToolName]bool{}
	for _, tool := range session.Spec.Tools {
		enabled[tool] = true
	}
	type key struct {
		tool  appv1.ToolName
		group appv1.GroupRef
	}
	decisions := map[key]appv1.PermissionEffect{}
	for i := range items {
		perm := &items[i]
		spec := perm.Spec
		if perm.Namespace != session.Namespace || spec.SessionRef == nil || spec.SessionRef.UID != string(session.UID) || !appv1.HasDeliveryTool(spec.Tools) {
			continue
		}
		if perm.DeletionTimestamp != nil || perm.Status.Phase == appv1.PermissionPhaseRevoked || perm.Status.Phase == appv1.PermissionPhaseExpired {
			continue
		}
		if spec.SessionRef.Namespace != session.Namespace || spec.SessionRef.Name != session.Name || !ValidDeliveryPermission(spec) {
			return nil
		}
		if perm.Status.Phase != appv1.PermissionPhaseActive || perm.Generation != perm.Status.ObservedGeneration {
			if spec.Effect == appv1.PermissionEffectDeny {
				return nil
			}
			continue
		}
		if _, ok := GrantOf(perm, session, now); !ok {
			continue
		}
		if cluster := session.Spec.Scope.Ref.Cluster; cluster != "" && spec.Cluster != cluster {
			continue
		}
		for _, tool := range spec.Tools {
			if !enabled[tool] {
				continue
			}
			for _, obj := range spec.Target.Objects {
				if !boundary[obj.Namespace] {
					continue
				}
				k := key{tool, appv1.GroupRef{Cluster: spec.Cluster, Namespace: obj.Namespace, Name: obj.Name, UID: obj.UID}}
				if decisions[k] != appv1.PermissionEffectDeny {
					decisions[k] = spec.Effect
				}
			}
		}
	}
	out := map[appv1.ToolName][]appv1.GroupRef{}
	for k, effect := range decisions {
		if effect == appv1.PermissionEffectAllow {
			out[k.tool] = append(out[k.tool], k.group)
		}
	}
	for _, groups := range out {
		sort.Slice(groups, func(i, j int) bool { return groups[i].UID < groups[j].UID })
	}
	return out
}
