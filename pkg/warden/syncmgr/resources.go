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

package syncmgr

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	v1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	cluster "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	extension "github.com/kubecube-io/kubecube/pkg/apis/extension/v1"
	hotplug "github.com/kubecube-io/kubecube/pkg/apis/hotplug/v1"
	quota "github.com/kubecube-io/kubecube/pkg/apis/quota/v1"
	tenant "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	user "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
)

// syncResources define resources need be sync
var syncResources = []client.Object{
	// k8s resources
	&v1.RoleBinding{},
	&v1.ClusterRoleBinding{},
	&v1.Role{},
	&v1.ClusterRole{},

	// kubecube resources
	&hotplug.Hotplug{},
	&tenant.Tenant{},
	&tenant.Project{},
	&user.User{},
	&extension.ExternalResource{},
	&quota.CubeResourceQuota{},
}

var syncListResources = []client.ObjectList{
	// k8s resources
	&v1.RoleBindingList{},
	&v1.ClusterRoleBindingList{},
	&v1.RoleList{},
	&v1.ClusterRoleList{},

	// kubecube resources
	&hotplug.HotplugList{},
	&tenant.TenantList{},
	&tenant.ProjectList{},
	&user.UserList{},
	&extension.ExternalResourceList{},
	&quota.CubeResourceQuotaList{},
}

type GenericObjFunc func(obj client.Object) (client.Object, error)

// newGenericObj new a struct point implemented client.Object
func newGenericObj(obj client.Object) (client.Object, error) {
	switch obj.(type) {
	case *v1.Role:
		return &v1.Role{}, nil
	case *v1.RoleBinding, nil:
		return &v1.RoleBinding{}, nil
	case *v1.ClusterRole:
		return &v1.ClusterRole{}, nil
	case *v1.ClusterRoleBinding:
		return &v1.ClusterRoleBinding{}, nil
	case *user.User:
		return &user.User{}, nil
	case *cluster.Cluster:
		return &cluster.Cluster{}, nil
	case *tenant.Project:
		return &tenant.Project{}, nil
	case *tenant.Tenant:
		return &tenant.Tenant{}, nil
	case *quota.CubeResourceQuota:
		return &quota.CubeResourceQuota{}, nil
	case *corev1.Namespace:
		return &corev1.Namespace{}, nil
	case *hotplug.Hotplug:
		return &hotplug.Hotplug{}, nil
	case *extension.ExternalResource:
		return &extension.ExternalResource{}, nil
	default:
		return nil, fmt.Errorf("unsupport sync resource: %v", obj.GetObjectKind().GroupVersionKind().String())
	}
}
