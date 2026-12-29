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
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// ScopeBaseline describes the maximum metadata view. A live owner check and
// the target's policies still apply to each read.
type ScopeBaseline struct {
	Operations []appv1.PermissionOperation `json:"operations"`
	Kinds      []string                    `json:"kinds"`
}

var basicKinds = []schema.GroupVersionKind{
	{Version: "v1", Kind: "Pod"},
	{Version: "v1", Kind: "Service"},
	{Group: "apps", Version: "v1", Kind: "Deployment"},
}

func basicReadOperations(session *appv1.AgentSession, facts scope.Facts) []appv1.PermissionOperation {
	if !facts.Scoped || (facts.Scope.Kind != scope.KindTenant && facts.Scope.Kind != scope.KindProject) ||
		session.WantsSandbox() || session.Spec.Owner.User == "" || facts.Scope.Ref.Cluster == "" ||
		!scope.HasCapability(facts.Capabilities, scope.CapabilityKubernetes) {
		return nil
	}
	// Namespace-grain credentials cannot perform an impersonated owner read.
	if _, grain := multicluster.NamespaceGrainOf(facts.Scope.Ref.Cluster); grain {
		return nil
	}
	var operations []appv1.PermissionOperation
	for _, tool := range session.Spec.Tools {
		if tool == appv1.ToolListResources || tool == appv1.ToolGetResource {
			op, _ := OperationForTool(tool)
			operations = append(operations, op)
		}
	}
	return operations
}

// ControlPlaneScope distinguishes scoped reads from resource group membership.
func (s Set) ControlPlaneScope() bool {
	return s.Scoped && (s.Scope.Kind == scope.KindTenant || s.Scope.Kind == scope.KindProject)
}

// ScopeNamespaces returns the live namespace boundary narrowed by an explicit
// selection. No resource details or credentials are needed for discovery.
func (s Set) ScopeNamespaces() []string {
	result := make([]string, 0, len(s.Namespaces))
	for _, ns := range s.Namespaces {
		if s.selectionIncludesNamespace(ns) {
			result = append(result, ns)
		}
	}
	return result
}

func (s Set) selectionIncludesNamespace(ns string) bool {
	if s.Selection.Mode != scope.SelectionExplicit {
		return true
	}
	for _, obj := range s.Selection.Resources {
		if obj.Namespace == ns {
			return true
		}
	}
	return false
}

// ReadBoundary checks the namespace before any read, including an empty list.
func (s Set) ReadBoundary(cluster, namespace string) error {
	if !s.Scope.Valid() || cluster == "" || cluster != s.Scope.Ref.Cluster {
		return fmt.Errorf("the target cluster is outside the %s scope", s.Scope.Kind)
	}
	if namespace == "" || !contains(s.Namespaces, namespace) {
		return fmt.Errorf("the target namespace %q is outside the %s scope", namespace, s.Scope.Kind)
	}
	if !s.selectionIncludesNamespace(namespace) {
		return fmt.Errorf("the namespace is outside the session's selected resources")
	}
	return nil
}

// ReadBaseline reports the metadata ceiling, independently of stored grants.
func (s Set) ReadBaseline() ScopeBaseline {
	b := ScopeBaseline{Operations: []appv1.PermissionOperation{}, Kinds: []string{}}
	if len(s.basicReads) == 0 || len(s.ScopeNamespaces()) == 0 {
		return b
	}
	for _, k := range basicKinds {
		if s.selectionIncludesKind("", k) {
			b.Kinds = append(b.Kinds, k.GroupVersion().String()+"/"+k.Kind)
		}
	}
	if len(b.Kinds) > 0 {
		b.Operations = append(b.Operations, s.basicReads...)
	}
	return b
}

func (s Set) selectionIncludesKind(namespace string, gvk schema.GroupVersionKind) bool {
	switch s.Selection.Normalized().Mode {
	case scope.SelectionAll:
		return true
	case scope.SelectionExplicit:
		for _, object := range s.Selection.Resources {
			if (namespace == "" || object.Namespace == namespace) && contains(s.Namespaces, object.Namespace) &&
				object.APIVersion == gvk.GroupVersion().String() && object.Kind == gvk.Kind {
				return true
			}
		}
	case scope.SelectionDynamic:
		kinds := s.Selection.Kinds
		if len(kinds) == 0 && s.Selection.Dynamic != nil {
			kinds = s.Selection.Dynamic.Kinds
		}
		if len(kinds) == 0 {
			return len(s.Selection.MatchLabels) > 0 || (s.Selection.Dynamic != nil && len(s.Selection.Dynamic.MatchLabels) > 0)
		}
		parsed, err := ParseKinds(kinds)
		return err == nil && containsKind(parsed, gvk)
	}
	return false
}

func (s Set) basicReadAllows(operation appv1.PermissionOperation, target Target) bool {
	if !s.ControlPlaneScope() || target.Cluster == "" || target.Cluster != s.Scope.Ref.Cluster ||
		!containsKind(basicKinds, target.GVK) {
		return false
	}
	for _, op := range s.basicReads {
		if op == operation {
			return true
		}
	}
	return false
}

// ListAccess rules out requests that cannot match any grant, even if the
// namespace is empty. Object-specific rules still run for each returned item.
func (s Set) ListAccess(target Target) Decision {
	if err := s.ReadBoundary(target.Cluster, target.Namespace); err != nil {
		return Decision{Outcome: OutcomeDenied, Reason: err.Error()}
	}
	if d := s.PolicyAllowsTool(appv1.ToolListResources); !d.Allowed {
		return d
	}
	if s.Permissions != nil {
		allowed, _ := scope.SessionOperationAllowed(s.Permissions, target.Cluster, target.GVK.Group, target.GVK.Kind,
			target.Namespace, "", "", string(appv1.OperationList))
		if !allowed {
			return Decision{Outcome: OutcomeDenied, Reason: "the session's permissions do not allow listing this type"}
		}
	}
	if !s.selectionIncludesKind(target.Namespace, target.GVK) &&
		!sessionAdditionAllowsList(s.Permissions, target) {
		return Decision{Outcome: OutcomeDenied, Reason: "the kind is outside the session's selected resources"}
	}
	possible := target.BasicView && s.basicReadAllows(appv1.OperationList, target) ||
		sessionAdditionAllowsList(s.Permissions, target)
	now := time.Now()
	for _, g := range s.Grants {
		if g.Baseline || g.expired(now) || !g.grantsOperation(appv1.OperationList) || (g.Cluster != "" && g.Cluster != target.Cluster) {
			continue
		}
		match := g.Scope
		if g.Effect == appv1.PermissionEffectDeny {
			if len(match.Objects) == 0 && len(match.ExcludeObjects) == 0 &&
				len(match.MatchLabels) == 0 && len(match.MatchAnnotations) == 0 && match.Matches(target) {
				return Decision{Outcome: OutcomeDenied, Reason: "a session policy denies listing this kind in this namespace", Grant: g.Name, GrantUID: g.UID}
			}
			continue
		}
		// An allow constrained by an object's identity or labels may match
		// only part of a list. Never use this coarse check to return an item.
		match.MatchLabels, match.MatchAnnotations, match.Objects = nil, nil, nil
		if g.Effect == appv1.PermissionEffectAllow && match.Matches(target) {
			possible = true
		}
	}
	if !possible {
		return Decision{Outcome: OutcomePermissionRequired, Hint: true, Reason: "no session authorization allows listing this kind in this namespace"}
	}
	return Decision{Allowed: true, Outcome: OutcomeAllowed}
}

// sessionAdditionAllowsList reports whether an explicit addition names an
// object of this type in the namespace with list access. The items are still
// filtered one by one by DecideOperation, so naming the type here cannot show
// an object the session may not list.
func sessionAdditionAllowsList(p *appv1.SessionPermissions, target Target) bool {
	if p == nil {
		return false
	}
	for _, addition := range p.Additions {
		if addition.Cluster == "" || addition.Cluster != target.Cluster ||
			addition.Target.UID == "" || addition.Target.Namespace != target.Namespace {
			continue
		}
		gvk, err := ParseKind(addition.Target.APIVersion + "/" + addition.Target.Kind)
		if err != nil || gvk.Group != target.GVK.Group || gvk.Kind != target.GVK.Kind {
			continue
		}
		if contains(addition.Operations, string(appv1.OperationList)) {
			return true
		}
	}
	return false
}
