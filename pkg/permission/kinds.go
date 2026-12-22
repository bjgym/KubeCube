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

package permission

import (
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/kinds"
)

// KindPolicy is a resource group's allowed/denied resource-type policy.
//
// It is the group's own boundary, so it applies to every operation a session
// carries out, not only to the baseline or to the member candidate picker. An
// environment anchor is the structural node the group holds and is exempt: the
// policy speaks about the environment's resources. The zero value allows every
// kind, which is what a group with no scope policy means.
type KindPolicy struct {
	Allowed []schema.GroupKind
	Denied  []schema.GroupKind
}

// KindPolicyOf reads a group's scope into a KindPolicy.
func KindPolicyOf(scope appv1.Scope) KindPolicy {
	return KindPolicy{
		Allowed: parseScopeKinds(scope.AllowedKinds),
		Denied:  parseScopeKinds(scope.DeniedKinds),
	}
}

func parseScopeKinds(values []string) []schema.GroupKind {
	out := make([]schema.GroupKind, 0, len(values))
	for _, value := range values {
		if gk := kinds.Parse(value); gk.Kind != "" {
			out = append(out, gk)
		}
	}
	return out
}

// Refuses reports whether a resource kind is outside the group's policy. The
// deny list wins over the allow list, which is the rule the declaration path
// used before; the policy can only narrow what an authorization grants.
func (p KindPolicy) Refuses(gvk schema.GroupVersionKind) bool {
	gk := gvk.GroupKind()
	for _, denied := range p.Denied {
		if denied == gk {
			return true
		}
	}
	if len(p.Allowed) == 0 {
		return false
	}
	for _, allowed := range p.Allowed {
		if allowed == gk {
			return false
		}
	}
	return true
}
