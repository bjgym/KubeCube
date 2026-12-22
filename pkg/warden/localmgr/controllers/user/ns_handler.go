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

package controllers

import (
	"context"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"

	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var namespacePredicateFn = builder.WithPredicates(predicate.Funcs{
	CreateFunc: func(e event.CreateEvent) bool {
		return allowedPaas(e.Object.GetLabels())
	},
	UpdateFunc: func(e event.UpdateEvent) bool {
		return allowedPaas(e.ObjectNew.GetLabels())
	},
	DeleteFunc: func(event.DeleteEvent) bool {
		return false
	},
	GenericFunc: func(event.GenericEvent) bool {
		return false
	},
})

func (r *UserReconciler) namespaceHandleFunc() handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		var requests []reconcile.Request

		// paas filter it sure there must be tenant and project
		tenant, project := extraTenantAndProject(obj.GetLabels())

		users, err := r.toFindRelatedUsers(tenant, project)
		if err != nil {
			clog.Error("find related users failed, tenant: (%v), project: (%v), err: %v", tenant, project, err)
			return requests
		}

		for _, user := range users {
			requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: user}})
		}

		// enqueue all users we found related, and refresh them.
		return requests
	}
}

// toFindRelatedUsers will find users which belongs to given tenant or project.
func (r *UserReconciler) toFindRelatedUsers(tenant, project string) ([]string, error) {
	userList := userv1.UserList{}
	err := r.List(context.TODO(), &userList)
	if err != nil {
		return nil, err
	}

	relatedUsers := []string{}

	for _, user := range userList.Items {
		tenantSet := sets.NewString(user.Status.BelongTenants...)
		if tenantSet.Has(tenant) {
			relatedUsers = append(relatedUsers, user.Name)
			continue
		}
		for _, info := range user.Status.BelongProjectInfos {
			if info.Project == project {
				relatedUsers = append(relatedUsers, user.Name)
			}
		}
	}

	return relatedUsers, nil
}

// extraTenantAndProject extracts the tenant and the project a namespace belongs
// to, from whichever labels express them.
func extraTenantAndProject(ls map[string]string) (string, string) {
	tenant, _ := ownership.TenantOfLabels(ls)

	project := ""
	if kind, name, ok := ownership.OfLabels(ls); ok && kind == ownership.KindProject {
		project = name
	}

	return tenant, project
}

// allowedPaas reports whether a namespace is one the platform manages, which is
// what decides if a user's bindings have to be spread into it. It needs both
// facts: a namespace with no tenant belongs to nobody, and one with no project
// is not something a project or tenant binding reaches.
func allowedPaas(ls map[string]string) bool {
	tenant, project := extraTenantAndProject(ls)
	return len(tenant) > 0 && len(project) > 0
}
