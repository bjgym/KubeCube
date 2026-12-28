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
	"testing"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDeliveryGroupIntersection(t *testing.T) {
	now := time.Now()
	s := &appv1.AgentSession{ObjectMeta: metav1.ObjectMeta{Name: "obs", Namespace: "project", UID: "sid"}}
	s.Spec.Scope = &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{Name: "orders", UID: "pid"}}
	s.Spec.Mode = appv1.SessionModeReadOnly
	s.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityPipeline}
	s.Spec.Tools = []appv1.ToolName{appv1.ToolReleaseGet, appv1.ToolReleaseList}
	permission := func(namespace string) appv1.AgentPermission {
		return appv1.AgentPermission{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, CreationTimestamp: metav1.NewTime(now), Generation: 1},
			Spec: appv1.AgentPermissionSpec{Source: appv1.PermissionSourceManual, Cluster: "cube-" + namespace, Namespaces: []string{namespace}, Tools: s.Spec.Tools,
				SessionRef: &appv1.ObjectRef{Namespace: s.Namespace, Name: s.Name, UID: string(s.UID)}, Effect: appv1.PermissionEffectAllow,
				Target: appv1.PermissionTarget{Objects: []appv1.TargetObject{{Namespace: namespace, Name: "orders", UID: "group-" + namespace, APIVersion: "app.kubecube.io/v1", Kind: "ResourceGroup"}}}},
			Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive, ObservedGeneration: 1}}
	}
	a, b, other := permission("a"), permission("b"), permission("outside")
	deny := permission("b")
	deny.Spec.Effect = appv1.PermissionEffectDeny
	deny.Spec.Tools = []appv1.ToolName{appv1.ToolReleaseGet}
	groups := func(items ...appv1.AgentPermission) map[appv1.ToolName][]appv1.GroupRef {
		return DeliveryGroups(s, items, map[string]bool{"a": true, "b": true}, now)
	}
	out := groups(deny, a, b, a, other)
	get, list := out[appv1.ToolReleaseGet], out[appv1.ToolReleaseList]
	if len(get) != 1 || get[0].UID != "group-a" || len(list) != 2 || list[1].UID != "group-b" {
		t.Fatal("incorrect partial access")
	}
	if len(groups(a, b, deny)[appv1.ToolReleaseGet]) != 1 {
		t.Error("denial depended on order")
	}
	for name, change := range map[string]func(*appv1.AgentPermission){
		"revoked": func(p *appv1.AgentPermission) { p.Status.Phase = appv1.PermissionPhaseRevoked },
		"pending": func(p *appv1.AgentPermission) { p.Status.Phase = "" },
		"updated": func(p *appv1.AgentPermission) { p.Generation++ },
		"expired": func(p *appv1.AgentPermission) {
			p.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
			p.Spec.TTL = &metav1.Duration{Duration: time.Hour}
		},
		"other-session":   func(p *appv1.AgentPermission) { p.Spec.SessionRef.UID = "another" },
		"other-namespace": func(p *appv1.AgentPermission) { p.Spec.Namespaces = []string{"b"} },
		"wildcard":        func(p *appv1.AgentPermission) { p.Spec.Target.Objects = nil },
		"missing-uid":     func(p *appv1.AgentPermission) { p.Spec.Target.Objects[0].UID = "" },
		"other-kind":      func(p *appv1.AgentPermission) { p.Spec.Target.Objects[0].Kind = "Secret" },
		"mixed":           func(p *appv1.AgentPermission) { p.Spec.Tools = append(p.Spec.Tools, appv1.ToolGetLogs) },
		"generic-grant":   func(p *appv1.AgentPermission) { p.Spec.Tools = []appv1.ToolName{appv1.ToolGetResource} },
		"operations":      func(p *appv1.AgentPermission) { p.Spec.Operations = []appv1.PermissionOperation{appv1.OperationGet} },
	} {
		p := a.DeepCopy()
		change(p)
		if len(groups(*p)) != 0 {
			t.Errorf("accepted %s", name)
		}
	}
	s.Spec.Scope.Ref.Cluster = "cube-a"
	if got := groups(a, b)[appv1.ToolReleaseList]; len(got) != 1 || got[0].UID != "group-a" {
		t.Error("cluster boundary ignored")
	}
	s.Spec.Tools = append(s.Spec.Tools, appv1.ToolProposeChange)
	if len(groups(a)) != 0 {
		t.Error("mixed session")
	}
}
