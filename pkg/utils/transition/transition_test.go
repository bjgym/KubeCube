/*
Copyright 2023 KubeCube Authors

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
