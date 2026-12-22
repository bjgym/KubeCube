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

package mapping

import (
	"reflect"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

var cmData = map[string]string{
	"deployment.manage": "deployments;pods;pods/log",
	"services.manage":   "services;endpoints;pods/log",
	"cxk.manage":        "sing;jump;rap",
}

func TestClusterRoleMapping(t *testing.T) {
	tests := []struct {
		name        string
		clusterRole *rbacv1.ClusterRole
		verbose     bool
		want        *RoleAuthBody
	}{
		{
			name:    "all null",
			verbose: true,
			clusterRole: &rbacv1.ClusterRole{
				Rules: nil,
			},
			want: &RoleAuthBody{
				AuthItems: map[string]AuthItem{
					"deployment.manage": {
						Verb: Null,
						Resources: map[string]VerbRepresent{
							"deployments": Null,
							"pods":        Null,
							"pods/log":    Null,
						},
					},
					"services.manage": {
						Verb: Null,
						Resources: map[string]VerbRepresent{
							"services":  Null,
							"endpoints": Null,
							"pods/log":  Null,
						},
					},
					"cxk.manage": {
						Verb: Null,
						Resources: map[string]VerbRepresent{
							"sing": Null,
							"jump": Null,
							"rap":  Null,
						},
					},
				},
			},
		},
		{
			name:    "all Read",
			verbose: true,
			clusterRole: &rbacv1.ClusterRole{
				Rules: []rbacv1.PolicyRule{
					{
						Resources: []string{"deployments", "pods", "pods/log"},
						Verbs:     []string{"get", "list", "watch"},
					},
					{
						Resources: []string{"services"},
						Verbs:     []string{"get", "list", "watch"},
					},
					{
						Resources: []string{"endpoints"},
						Verbs:     []string{"get", "list", "watch"},
					},
					{
						Resources: []string{"sing", "jump", "rap"},
						Verbs:     []string{"get", "list", "watch"},
					},
				},
			},
			want: &RoleAuthBody{
				AuthItems: map[string]AuthItem{
					"deployment.manage": {
						Verb: Read,
						Resources: map[string]VerbRepresent{
							"deployments": Read,
							"pods":        Read,
							"pods/log":    Read,
						},
					},
					"services.manage": {
						Verb: Read,
						Resources: map[string]VerbRepresent{
							"services":  Read,
							"endpoints": Read,
							"pods/log":  Read,
						},
					},
					"cxk.manage": {
						Verb: Read,
						Resources: map[string]VerbRepresent{
							"sing": Read,
							"jump": Read,
							"rap":  Read,
						},
					},
				},
			},
		},
		{
			name:    "all All",
			verbose: true,
			clusterRole: &rbacv1.ClusterRole{
				Rules: []rbacv1.PolicyRule{
					{
						Resources: []string{"deployments", "pods", "pods/log"},
						Verbs:     []string{"create", "delete", "patch", "update", "deletecollection", "get", "list", "watch"},
					},
					{
						Resources: []string{"services"},
						Verbs:     []string{"create", "delete", "patch", "update", "deletecollection", "get", "list", "watch"},
					},
					{
						Resources: []string{"endpoints"},
						Verbs:     []string{"create", "delete", "patch", "update", "deletecollection", "get", "list", "watch"},
					},
					{
						Resources: []string{"sing", "jump", "rap"},
						Verbs:     []string{"create", "delete", "patch", "update", "deletecollection", "get", "list", "watch"},
					},
				},
			},
			want: &RoleAuthBody{
				AuthItems: map[string]AuthItem{
					"deployment.manage": {
						Verb: All,
						Resources: map[string]VerbRepresent{
							"deployments": All,
							"pods":        All,
							"pods/log":    All,
						},
					},
					"services.manage": {
						Verb: All,
						Resources: map[string]VerbRepresent{
							"services":  All,
							"endpoints": All,
							"pods/log":  All,
						},
					},
					"cxk.manage": {
						Verb: All,
						Resources: map[string]VerbRepresent{
							"sing": All,
							"jump": All,
							"rap":  All,
						},
					},
				},
			},
		},
		{
			name:    "complex",
			verbose: true,
			clusterRole: &rbacv1.ClusterRole{
				Rules: []rbacv1.PolicyRule{
					{
						Resources: []string{"deployments"},
						Verbs:     []string{"get", "list", "watch"},
					},
					{
						Resources: []string{"pods"},
						Verbs:     []string{"create", "delete", "patch", "update", "deletecollection"},
					},
					{
						Resources: []string{"services", "pods/log"},
						Verbs:     []string{"create", "delete", "patch", "update", "deletecollection", "get", "list", "watch"},
					},
					{
						Resources: []string{"endpoints"},
						Verbs:     []string{"create", "delete", "patch", "update", "deletecollection"},
					},
					{
						Resources: []string{"sing", "jump", "rap"},
						Verbs:     []string{"get", "list", "watch", "create", "delete"},
					},
				},
			},
			want: &RoleAuthBody{
				AuthItems: map[string]AuthItem{
					"deployment.manage": {
						Verb: Null,
						Resources: map[string]VerbRepresent{
							"deployments": Read,
							"pods":        Write,
							"pods/log":    All,
						},
					},
					"services.manage": {
						Verb: Write,
						Resources: map[string]VerbRepresent{
							"services":  All,
							"endpoints": Write,
							"pods/log":  All,
						},
					},
					"cxk.manage": {
						Verb: Read,
						Resources: map[string]VerbRepresent{
							"sing": Read,
							"jump": Read,
							"rap":  Read,
						},
					},
				},
			},
		},
		{
			name:    "all Read",
			verbose: false,
			clusterRole: &rbacv1.ClusterRole{
				Rules: []rbacv1.PolicyRule{
					{
						Resources: []string{"deployments", "pods", "pods/log"},
						Verbs:     []string{"get", "list", "watch"},
					},
					{
						Resources: []string{"services"},
						Verbs:     []string{"get", "list", "watch"},
					},
					{
						Resources: []string{"endpoints"},
						Verbs:     []string{"get", "list", "watch"},
					},
					{
						Resources: []string{"sing", "jump", "rap"},
						Verbs:     []string{"get", "list", "watch"},
					},
				},
			},
			want: &RoleAuthBody{
				AuthItems: map[string]AuthItem{
					"deployment.manage": {
						Verb: Read,
					},
					"services.manage": {
						Verb: Read,
					},
					"cxk.manage": {
						Verb: Read,
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClusterRoleMapping(tt.clusterRole, cmData, tt.verbose); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ClusterRoleMapping() = %v, want %v", got, tt.want)
			}
		})
	}
}

//func TestRoleAuthMapping(t *testing.T) {
//	tests := []struct {
//		name      string
//		roleAuths *RoleAuthBody
//		want      *rbacv1.ClusterRole
//	}{
//		{
//			name: "normal",
//			roleAuths: &RoleAuthBody{
//				AuthItems: map[string]AuthItem{
//					"cxk.manage": {Verb: Read},
//					"deployment.manage": {Verb: Write},
//				},
//			},
//			want: &rbacv1.ClusterRole{
//				Rules: []rbacv1.PolicyRule{
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"deployments"},
//						Verbs:     writeVerbs.List(),
//					},
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"pods"},
//						Verbs:     writeVerbs.List(),
//					},
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"pods/log"},
//						Verbs:     bothVerbs.List(),
//					},
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"services"},
//						Verbs:     bothVerbs.List(),
//					},
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"endpoints"},
//						Verbs:     bothVerbs.List(),
//					},
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"sing"},
//						Verbs:     readVerbs.List(),
//					},
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"jump"},
//						Verbs:     readVerbs.List(),
//					},
//					{
//						APIGroups: []string{"*"},
//						Resources: []string{"rap"},
//						Verbs:     readVerbs.List(),
//					},
//				},
//			},
//		},
//	}
//	for _, tt := range tests {
//		t.Run(tt.name, func(t *testing.T) {
//			if got := RoleAuthMapping(tt.roleAuths, cmData); !reflect.DeepEqual(got.Rules, tt.want.Rules) {
//				t.Errorf("RoleAuthMapping() = %v, want %v", got.Rules, tt.want.Rules)
//			}
//		})
//	}
//}
