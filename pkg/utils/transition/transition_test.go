/*
Copyright 2023 KubeCube Authors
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

package transition

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func TestTransBindingPrefersProjectOverParentTenant(t *testing.T) {
	subject := rbacv1.Subject{Kind: "User", Name: "li.na"}
	ref := rbacv1.RoleRef{Kind: "ClusterRole", Name: "project-admin"}
	tests := []struct {
		name          string
		labels        map[string]string
		wantScopeType string
		wantScopeName string
		wantErr       bool
	}{
		{
			name: "project with parent tenant",
			labels: map[string]string{
				constants.TenantLabel:  "digital-retail",
				constants.ProjectLabel: "online-business",
			},
			wantScopeType: constants.ClusterRoleProject,
			wantScopeName: "online-business",
		},
		{
			name:          "project only",
			labels:        map[string]string{constants.ProjectLabel: "online-business"},
			wantScopeType: constants.ClusterRoleProject,
			wantScopeName: "online-business",
		},
		{
			name:          "tenant only",
			labels:        map[string]string{constants.TenantLabel: "digital-retail"},
			wantScopeType: constants.ClusterRoleTenant,
			wantScopeName: "digital-retail",
		},
		{
			name:          "platform",
			labels:        map[string]string{constants.PlatformLabel: constants.ClusterRolePlatform},
			wantScopeType: constants.ClusterRolePlatform,
			wantScopeName: constants.ClusterRolePlatform,
		},
		{
			name:    "no scope label",
			labels:  map[string]string{constants.RbacLabel: "true"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scopeType, scopeName, role, user, err := TransBinding(tt.labels, subject, ref)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("TransBinding() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("TransBinding() error = %v", err)
			}
			if scopeType != tt.wantScopeType || scopeName != tt.wantScopeName {
				t.Fatalf("TransBinding() scope = %q/%q, want %q/%q", scopeType, scopeName, tt.wantScopeType, tt.wantScopeName)
			}
			if role != "project-admin" || user != "li.na" {
				t.Fatalf("TransBinding() role/user = %q/%q", role, user)
			}
		})
	}
}
