/*
Copyright 2022 KubeCube Authors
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

package binding

import (
	"context"

	v1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/transition"
)

type RoleBindingReconciler struct {
	client.Client
}

func newRoleBindingReconciler(mgr manager.Manager) (*RoleBindingReconciler, error) {
	return &RoleBindingReconciler{
		Client: mgr.GetClient(),
	}, nil
}

func (r *RoleBindingReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	clog.Debug("Reconcile RoleBinding(%v/%v)", req.Name, req.Namespace)
	roleBinding := &v1.RoleBinding{}
	if err := r.Get(ctx, req.NamespacedName, roleBinding); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	return r.syncUserOnCreate(ctx, roleBinding)
}

func (r *RoleBindingReconciler) syncUserOnCreate(ctx context.Context, roleBinding *v1.RoleBinding) (ctrl.Result, error) {
	userName, tenant, project, err := parseUserInRoleBinding(roleBinding.Name, roleBinding.Namespace)
	if err != nil {
		clog.Warn("parse RoleBinding(%s/%s) failed: %v", roleBinding.Name, roleBinding.Namespace, err)
		return ctrl.Result{}, nil
	}

	if len(userName+tenant+project) == 0 {
		// do nothing if name and namespace not matched
		return ctrl.Result{}, nil
	}

	user := &userv1.User{}
	err = r.Get(ctx, types.NamespacedName{Name: userName}, user)
	if err != nil {
		if errors.IsNotFound(err) {
			clog.Warn(err.Error())
			return ctrl.Result{}, nil
		}
		clog.Error("get user %v failed: %v", userName, err)
		return ctrl.Result{}, err
	}

	// add user scope bindings
	if len(tenant) > 0 {
		transition.AddUserScopeBindings(user, string(userv1.TenantScope), tenant, roleBinding.RoleRef.Name)
	} else if len(project) > 0 {
		transition.AddUserScopeBindings(user, string(userv1.ProjectScope), project, roleBinding.RoleRef.Name)
	}
	err = transition.UpdateUserSpec(ctx, r.Client, user)
	if err != nil {
		return ctrl.Result{}, err
	}

	// add user relationship label to RoleBinding
	roleBinding.Labels = setBindingUserLabel(roleBinding.Labels, user.Name)
	return ctrl.Result{}, updateRoleBinding(ctx, r.Client, roleBinding)
}

func SetupRoleBindingReconcilerWithManager(mgr ctrl.Manager, _ *options.Options) error {
	r, err := newRoleBindingReconciler(mgr)
	if err != nil {
		return err
	}

	predicateFunc := predicate.Funcs{
		CreateFunc: func(event event.CreateEvent) bool {
			//_, ok := event.Object.GetLabels()[constants.LabelRelationship]
			//if ok {
			//	// do not handle bindings that has processed
			//	return false
			//}
			v, ok := event.Object.GetLabels()[constants.RbacLabel]
			if ok && v == "true" {
				return true
			}
			return false
		},
		UpdateFunc: func(updateEvent event.UpdateEvent) bool {
			// binding relationship can not be modified by update action, so ignore it.
			return false
		},
		DeleteFunc: func(deleteEvent event.DeleteEvent) bool {
			return false
		},
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&v1.RoleBinding{}).
		WithEventFilter(predicateFunc).
		Complete(r)
}
