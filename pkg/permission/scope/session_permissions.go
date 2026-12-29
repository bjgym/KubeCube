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

package scope

import (
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// SessionOperationAllowed applies the session's own permissions object to one
// operation on one target.
//
// A nil permissions object keeps the legacy behavior: the session-level switch
// constrains nothing and the caller's normal authorization still decides.
//
// The answer has two parts and they mean different things. allowed is false
// when the type's operation switch is off or an exact restriction covers the
// object; the caller must refuse. allowed with added=false means the switch
// permits the attempt, but the operation still needs an ordinary grant or
// membership. added=true marks an exact addition for this object and operation;
// it is not a delegation ceiling by itself, so the caller must still verify the
// session owner's delegable authority before allowing the operation.
//
// Restrictions win over additions. A type switch that is closed also refuses an
// addition: turning on an object rule cannot widen a closed type operation.
func SessionOperationAllowed(p *appv1.SessionPermissions, cluster, group, kind, namespace, name, uid, operation string) (allowed, added bool) {
	if p == nil {
		return true, false
	}
	if operation == "" {
		return false, false
	}
	if !sessionOperationEnabled(p, group, kind, operation) {
		return false, false
	}

	for _, restriction := range p.Restrictions {
		if sessionObjectRuleMatches(restriction, cluster, group, kind, namespace, name, uid) &&
			containsSessionOperation(restriction.Operations, operation) {
			return false, false
		}
	}
	for _, addition := range p.Additions {
		if sessionObjectRuleMatches(addition, cluster, group, kind, namespace, name, uid) &&
			containsSessionOperation(addition.Operations, operation) {
			return true, true
		}
	}
	return true, false
}

// sessionOperationEnabled applies the per-type operation switch table. A nil
// table keeps the old behavior; a non-nil table, including an empty one, only
// enables the operations it lists.
func sessionOperationEnabled(p *appv1.SessionPermissions, group, kind, operation string) bool {
	if p.Operations == nil {
		return true
	}
	for _, entry := range *p.Operations {
		if entry.Group != group || entry.Kind != kind {
			continue
		}
		if containsSessionOperation(entry.Operations, operation) {
			return true
		}
	}
	return false
}

// sessionObjectRuleMatches checks that an object rule names the exact object
// instance. The UID is required on both sides: a rule that names no UID or an
// object read without one cannot justify an operation, and a recreated object
// with the same name must not inherit the rule.
func sessionObjectRuleMatches(rule appv1.SessionObjectPermission, cluster, group, kind, namespace, name, uid string) bool {
	if rule.Cluster == "" || cluster == "" || rule.Cluster != cluster {
		return false
	}
	target := rule.Target
	if target.UID == "" || uid == "" || target.UID != uid {
		return false
	}
	if target.APIVersion == "" || target.Kind != kind {
		return false
	}
	if target.Namespace != namespace || target.Name != name {
		return false
	}
	gv, err := schema.ParseGroupVersion(target.APIVersion)
	if err != nil || gv.Group != group {
		return false
	}
	return true
}

func containsSessionOperation(operations []string, operation string) bool {
	for _, value := range operations {
		if value == operation {
			return true
		}
	}
	return false
}

// cloneSessionPermissions copies a session permissions object so a decision
// cannot mutate the session it was read from. The nil operations pointer is
// preserved because it distinguishes the legacy behavior from an explicit
// empty table.
func cloneSessionPermissions(in *appv1.SessionPermissions) *appv1.SessionPermissions {
	return in.DeepCopy()
}
