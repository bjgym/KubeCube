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
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func TestScopeMetadataBaseline(t *testing.T) {
	ctx := context.Background()
	session := scopedSession(appv1.SessionScopeKindTenant, "mesh", "tenant-uid", "pivot", "", nil,
		[]appv1.SessionCapability{appv1.SessionCapabilityKubernetes}, appv1.ToolListResources, appv1.ToolGetResource)
	loader := Loader{
		Scope: func(context.Context, *appv1.AgentSession, scope.Session) (ScopeResolution, error) {
			return ScopeResolution{Namespaces: []string{"space"}}, nil
		},
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) { return nil, nil },
	}
	resolve := func() Set {
		t.Helper()
		resolver, err := loader.Resolve(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		return resolver.(Set)
	}
	base := resolve()
	pod := Target{Cluster: "pivot", Namespace: "space", Name: "web", GVK: schema.GroupVersionKind{Version: "v1", Kind: "Pod"}, BasicView: true}
	for _, kind := range []string{"v1/Pod", "v1/Service", "apps/v1/Deployment"} {
		target := pod
		gvk, err := ParseKind(kind)
		if err != nil {
			t.Fatal(err)
		}
		target.GVK = gvk
		for _, op := range []appv1.PermissionOperation{appv1.OperationList, appv1.OperationGet} {
			d := base.DecideOperation(ctx, op, target)
			if !d.Allowed || !d.MetadataOnly || d.Grant != "scope-metadata" {
				t.Errorf("%s %s: %+v", kind, op, d)
			}
		}
	}
	for _, op := range []appv1.PermissionOperation{appv1.OperationEvents, appv1.OperationLogs, appv1.OperationExec, appv1.OperationApply, appv1.OperationDelete, appv1.OperationValidate} {
		if d := base.DecideOperation(ctx, op, pod); d.Allowed {
			t.Errorf("unexpected baseline for %s", op)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*Set, *Target)
	}{
		{"no owner read", func(_ *Set, p *Target) { p.BasicView = false }},
		{"no cluster", func(_ *Set, p *Target) { p.Cluster = "" }},
		{"other cluster", func(_ *Set, p *Target) { p.Cluster = "other" }},
		{"other namespace", func(_ *Set, p *Target) { p.Namespace = "elsewhere" }},
		{"other api group", func(_ *Set, p *Target) { p.GVK.Group = "other.io" }},
		{"configuration", func(_ *Set, p *Target) { p.GVK.Kind = "ConfigMap" }},
		{"secret", func(_ *Set, p *Target) { p.GVK.Kind = "Secret" }},
		{"no capability", func(s *Set, _ *Target) { s.Capabilities = nil }},
		{"empty dynamic selection", func(s *Set, _ *Target) {
			s.Selection = scope.Selection{Mode: scope.SelectionDynamic}
			if b := s.ReadBaseline(); len(b.Operations) > 0 {
				t.Errorf("empty selection advertised reads: %+v", b)
			}
		}},
		{"missing empty-valued label", func(s *Set, _ *Target) {
			s.Selection = scope.Selection{Mode: scope.SelectionDynamic, MatchLabels: map[string]string{"selected": ""}}
		}},
		{"dynamic filter", func(s *Set, _ *Target) {
			s.Selection = scope.Selection{Mode: scope.SelectionDynamic, MatchLabels: map[string]string{"app": "other"}}
		}},
		{"explicit deny", func(s *Set, _ *Target) {
			s.Grants = []Grant{{Name: "deny", Effect: appv1.PermissionEffectDeny, Operations: []appv1.PermissionOperation{appv1.OperationList}, Scope: Scope{Namespaces: []string{"space"}}}}
		}},
		{"target protection", func(s *Set, _ *Target) {
			s.Protection = func(context.Context, Target) (TargetProtection, error) { return TargetProtection{Denied: true}, nil }
		}},
		{"user RBAC revoked", func(s *Set, _ *Target) {
			s.Live = LiveAuthorizerFunc(func(context.Context, appv1.PermissionOperation, Target) (bool, string) { return false, "denied" })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, target := base, pod
			tc.edit(&set, &target)
			if d := set.DecideOperation(ctx, appv1.OperationList, target); d.Allowed {
				t.Fatalf("unexpected allow: %+v", d)
			}
		})
	}
	session.Spec.Tools = []appv1.ToolName{appv1.ToolGetResource}
	if d := resolve().DecideOperation(ctx, appv1.OperationList, pod); d.Allowed {
		t.Error("unselected tool gained a baseline")
	}
	session.Spec.Capabilities = nil
	if b := resolve().ReadBaseline(); len(b.Operations) > 0 {
		t.Fatalf("no Kubernetes capability: %+v", b)
	}
	base.Grants = []Grant{{Name: "approved", Effect: appv1.PermissionEffectAllow, Tools: []appv1.ToolName{appv1.ToolGetResource}, Scope: Scope{Namespaces: []string{"space"}}}}
	if d := base.DecideOperation(ctx, appv1.OperationGet, pod); !d.Allowed || d.MetadataOnly || d.Grant != "approved" {
		t.Fatalf("explicit grant lost precedence: %+v", d)
	}
}
