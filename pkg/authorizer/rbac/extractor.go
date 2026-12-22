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

package rbac

import (
	"context"

	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"sigs.k8s.io/controller-runtime/pkg/client"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/cache"
)

type RoleExtractor interface {
	GetUser(name string) (userv1.User, error)
	ListUser() ([]userv1.User, error)

	GetRole(namespace, name string) (rbacv1.Role, error)
	ListRoleBindings(namespace string) ([]rbacv1.RoleBinding, error)

	GetClusterRole(name string) (rbacv1.ClusterRole, error)
	ListClusterRoleBindings() ([]rbacv1.ClusterRoleBinding, error)
}

// DefaultResolver resolve rules of rbac
type DefaultResolver struct {
	// resources get or list from cache
	// sync by informer
	cache.Cache
}

func NewDefaultResolver(cluster string) *DefaultResolver {
	c := clients.Interface().Kubernetes(cluster)
	if c == nil {
		c = clients.Interface().Kubernetes(constants.LocalCluster)
	}
	return &DefaultResolver{Cache: c.Cache()}
}

func (r *DefaultResolver) GetUser(name string) (userv1.User, error) {
	key := types.NamespacedName{
		Name: name,
	}
	user := userv1.User{}
	err := r.Get(context.Background(), key, &user)

	return user, err
}

func (r *DefaultResolver) ListUser() ([]userv1.User, error) {
	ul := userv1.UserList{}
	err := r.List(context.Background(), &ul)
	if err != nil {
		return nil, err
	}
	return ul.Items, err
}

func (r *DefaultResolver) GetRole(namespace, name string) (rbacv1.Role, error) {
	key := types.NamespacedName{
		Name:      name,
		Namespace: namespace,
	}
	role := rbacv1.Role{}
	err := r.Get(context.Background(), key, &role)

	return role, err
}

func (r *DefaultResolver) GetClusterRole(name string) (rbacv1.ClusterRole, error) {
	key := types.NamespacedName{Name: name}
	clusterRole := rbacv1.ClusterRole{}
	err := r.Get(context.Background(), key, &clusterRole)

	return clusterRole, err
}

func (r *DefaultResolver) ListRoleBindings(namespace string) ([]rbacv1.RoleBinding, error) {
	rb := rbacv1.RoleBindingList{}
	err := r.List(context.Background(), &rb, &client.ListOptions{Namespace: namespace})
	if err != nil {
		return nil, err
	}
	return rb.Items, nil
}

func (r *DefaultResolver) ListClusterRoleBindings() ([]rbacv1.ClusterRoleBinding, error) {
	crb := rbacv1.ClusterRoleBindingList{}
	err := r.List(context.Background(), &crb)
	if err != nil {
		return nil, err
	}
	return crb.Items, err
}
