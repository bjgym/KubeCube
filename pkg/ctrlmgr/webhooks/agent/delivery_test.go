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

package agent

import (
	"context"
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestObserverSessionsAndGrants(t *testing.T) {
	ctx := context.Background()
	s := &appv1.AgentSession{}
	s.Spec.Owner.User = "owner"
	s.Spec.Scope = &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{Name: "orders", UID: "pid"}}
	s.Spec.Mode = appv1.SessionModeReadOnly
	s.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityPipeline}
	s.Spec.Tools = []appv1.ToolName{appv1.ToolReleaseGet}
	if err := ValidateAgentSession(ctx, nil, s); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*appv1.AgentSession){
		"mixed":  func(s *appv1.AgentSession) { s.Spec.Tools = append(s.Spec.Tools, appv1.ToolProposeChange) },
		"tenant": func(s *appv1.AgentSession) { s.Spec.Scope.Kind = appv1.SessionScopeKindTenant },
		"runtime": func(s *appv1.AgentSession) {
			s.Spec.Capabilities = append(s.Spec.Capabilities, appv1.SessionCapabilityEnvironment)
		},
		"sandbox": func(s *appv1.AgentSession) { s.Spec.Mode = appv1.SessionModeSandbox },
		"dynamic": func(s *appv1.AgentSession) {
			s.Spec.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeDynamic, Kinds: []string{"v1/Pod"}}
		},
	} {
		updated := s.DeepCopy()
		change(updated)
		if ValidateAgentSession(ctx, nil, updated) == nil || ValidateAgentSessionUpdate(ctx, nil, s, updated) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	interactive := s.DeepCopy()
	interactive.Spec.Tools = []appv1.ToolName{appv1.ToolRequestPermission}
	if ValidateAgentSessionUpdate(ctx, nil, s, interactive) == nil {
		t.Fatal("observer converted to interactive")
	}
	p := &appv1.AgentPermission{Spec: appv1.AgentPermissionSpec{Source: appv1.PermissionSourceManual, Cluster: "cube", Namespaces: []string{"a"}, Tools: s.Spec.Tools,
		SessionRef: &appv1.ObjectRef{Namespace: "project", Name: "obs", UID: "sid"}, Effect: appv1.PermissionEffectAllow,
		Target: appv1.PermissionTarget{Objects: []appv1.TargetObject{{Namespace: "a", Name: "orders", UID: "group-a", APIVersion: "app.kubecube.io/v1", Kind: "ResourceGroup"}}}}}
	if err := ValidateAgentPermission(p); err != nil {
		t.Fatal(err)
	}
	p.Spec.Target.Objects[0].UID = ""
	if ValidateAgentPermission(p) == nil {
		t.Fatal("group name without UID accepted")
	}
}
