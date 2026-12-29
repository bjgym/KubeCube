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

func sessionPermissionTestSession() *appv1.AgentSession {
	return &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Owner:    appv1.SessionOwner{User: "alice"},
		GroupRef: appv1.GroupRef{Name: "g", UID: "group-uid", Namespace: "space", Cluster: "member-a"},
		Tools:    []appv1.ToolName{appv1.ToolGetResource},
	}}
}

func sessionPermissionOperations(entries ...appv1.SessionKindPermission) *[]appv1.SessionKindPermission {
	operations := make([]appv1.SessionKindPermission, 0, len(entries))
	operations = append(operations, entries...)
	return &operations
}

func sessionPermissionRule(operations ...string) appv1.SessionObjectPermission {
	return appv1.SessionObjectPermission{
		Cluster: "member-a",
		Target: appv1.TargetObject{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  "space",
			Name:       "web-0",
			UID:        "pod-uid",
		},
		Operations: operations,
	}
}

func TestValidateAgentSessionPermissions(t *testing.T) {
	// An old session without the field keeps its behavior.
	legacy := sessionPermissionTestSession()
	if err := ValidateAgentSession(context.Background(), nil, legacy); err != nil {
		t.Fatalf("session without permissions: %v", err)
	}

	valid := sessionPermissionTestSession()
	valid.Spec.Permissions = &appv1.SessionPermissions{
		Operations: sessionPermissionOperations(
			appv1.SessionKindPermission{Group: "", Kind: "Pod", Operations: []string{"get", "logs"}},
			appv1.SessionKindPermission{Group: "app.kubecube.io", Kind: "AgentEnvironment", Operations: []string{"file_read", "browser_click"}},
		),
		Additions:    []appv1.SessionObjectPermission{sessionPermissionRule("get", "logs")},
		Restrictions: []appv1.SessionObjectPermission{sessionPermissionRule("exec")},
	}
	if err := ValidateAgentSession(context.Background(), nil, valid); err != nil {
		t.Fatalf("valid permissions: %v", err)
	}

	// A present but empty operations table is a decision to deny every
	// operation, not an omission, and must be accepted as such.
	denyAll := sessionPermissionTestSession()
	denyAll.Spec.Permissions = &appv1.SessionPermissions{Operations: sessionPermissionOperations()}
	if err := ValidateAgentSession(context.Background(), nil, denyAll); err != nil {
		t.Fatalf("explicit empty operations table: %v", err)
	}
	if denyAll.Spec.Permissions.Operations == nil || len(*denyAll.Spec.Permissions.Operations) != 0 {
		t.Fatalf("explicit empty operations table was collapsed: %+v", denyAll.Spec.Permissions.Operations)
	}

	invalid := []struct {
		name  string
		apply func(*appv1.SessionPermissions)
	}{
		{
			name: "unknown kind operation",
			apply: func(p *appv1.SessionPermissions) {
				p.Operations = sessionPermissionOperations(appv1.SessionKindPermission{Kind: "Pod", Operations: []string{"teleport"}})
			},
		},
		{
			name: "duplicate kind entry",
			apply: func(p *appv1.SessionPermissions) {
				p.Operations = sessionPermissionOperations(
					appv1.SessionKindPermission{Kind: "Pod", Operations: []string{"get"}},
					appv1.SessionKindPermission{Kind: "Pod", Operations: []string{"list"}},
				)
			},
		},
		{
			name: "duplicate kind operation",
			apply: func(p *appv1.SessionPermissions) {
				p.Operations = sessionPermissionOperations(appv1.SessionKindPermission{Kind: "Pod", Operations: []string{"get", "get"}})
			},
		},
		{
			name: "missing target UID",
			apply: func(p *appv1.SessionPermissions) {
				rule := sessionPermissionRule("get")
				rule.Target.UID = ""
				p.Additions = []appv1.SessionObjectPermission{rule}
			},
		},
		{
			name: "empty object operation set",
			apply: func(p *appv1.SessionPermissions) {
				p.Additions = []appv1.SessionObjectPermission{sessionPermissionRule()}
			},
		},
		{
			name: "unknown object operation",
			apply: func(p *appv1.SessionPermissions) {
				p.Restrictions = []appv1.SessionObjectPermission{sessionPermissionRule("teleport")}
			},
		},
		{
			name: "duplicate object operation",
			apply: func(p *appv1.SessionPermissions) {
				p.Additions = []appv1.SessionObjectPermission{sessionPermissionRule("get", "get")}
			},
		},
		{
			name: "cluster outside session scope",
			apply: func(p *appv1.SessionPermissions) {
				rule := sessionPermissionRule("get")
				rule.Cluster = "member-b"
				p.Additions = []appv1.SessionObjectPermission{rule}
			},
		},
		{
			name: "missing rule cluster",
			apply: func(p *appv1.SessionPermissions) {
				rule := sessionPermissionRule("get")
				rule.Cluster = ""
				p.Restrictions = []appv1.SessionObjectPermission{rule}
			},
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			session := sessionPermissionTestSession()
			session.Spec.Permissions = &appv1.SessionPermissions{}
			tc.apply(session.Spec.Permissions)
			if err := ValidateAgentSession(context.Background(), nil, session); err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
		})
	}
}
