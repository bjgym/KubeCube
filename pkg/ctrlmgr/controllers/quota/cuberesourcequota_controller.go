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

package quota

import (
	"context"
	"reflect"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	quotav1 "github.com/kubecube-io/kubecube/pkg/apis/quota/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/quota"
	"github.com/kubecube-io/kubecube/pkg/quota/cube"
)

// CubeResourceQuotaReconciler reconciles a CubeResourceQuota object
type CubeResourceQuotaReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

func newReconciler(mgr manager.Manager) (reconcile.Reconciler, error) {
	r := &CubeResourceQuotaReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}
	return r, nil
}

//+kubebuilder:rbac:groups=quota.kubecube.io,resources=cuberesourcequota,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=quota.kubecube.io,resources=cuberesourcequota/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=quota.kubecube.io,resources=cuberesourcequota/finalizers,verbs=update

// Reconcile of cube resource quota only used for initializing status of cube resource quota
func (r *CubeResourceQuotaReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	clog.Info("Reconcile CubeResourceQuota %v", req.Name)

	cubeQuota := &quotav1.CubeResourceQuota{}
	err := r.Get(ctx, req.NamespacedName, cubeQuota)
	if err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	quotaOperator := cube.NewQuotaOperator(r.Client, cubeQuota, nil, ctx)

	if cubeQuota.DeletionTimestamp == nil {
		if err := r.ensureFinalizer(ctx, cubeQuota); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		if err := r.removeFinalizer(ctx, cubeQuota, quotaOperator); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	// init status of cube resource cubeQuota when create
	err = r.initCubeQuotaStatus(ctx, cubeQuota)
	if err != nil {
		return ctrl.Result{}, err
	}

	err = r.ensureSpecAndStatusConsistent(ctx, cubeQuota)
	if err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, quotaOperator.UpdateParentStatus(false)
}

func (r *CubeResourceQuotaReconciler) ensureFinalizer(ctx context.Context, cubeQuota *quotav1.CubeResourceQuota) error {
	if !controllerutil.ContainsFinalizer(cubeQuota, quota.Finalizer) {
		controllerutil.AddFinalizer(cubeQuota, quota.Finalizer)
		if err := r.Update(ctx, cubeQuota); err != nil {
			clog.Warn("add finalizer to CubeResourceQuota %v failed: %v", cubeQuota.Name, err)
			return err
		}
	}
	return nil
}

func (r *CubeResourceQuotaReconciler) removeFinalizer(ctx context.Context, cubeQuota *quotav1.CubeResourceQuota, quotaOperator quota.Interface) error {
	if !controllerutil.ContainsFinalizer(cubeQuota, quota.Finalizer) {
		return nil
	}

	clog.Info("delete CubeResourceQuota %v", cubeQuota.Name)

	// Same ordering hazard as the warden ResourceQuota controller: the parent
	// CubeResourceQuota can be deleted first, so Parent() returns NotFound and
	// the flush fails. This finalizer guards this object's own deletion and this
	// reconcile is the only place that can drop it, so a failed flush must not
	// skip the removal — otherwise the CubeResourceQuota stays in Terminating
	// forever. The flush stays best effort; the parent's status is rebuilt from
	// its remaining sub quotas on the next reconcile.
	if err := quotaOperator.UpdateParentStatus(true); err != nil {
		clog.Warn("update parent status of deleting CubeResourceQuota %v failed, removing the finalizer anyway: %v", cubeQuota.Name, err)
	}

	controllerutil.RemoveFinalizer(cubeQuota, quota.Finalizer)
	if err := r.Update(ctx, cubeQuota); err != nil {
		clog.Warn("delete finalizer to CubeResourceQuota %v failed: %v", cubeQuota.Name, err)
		return err
	}

	return nil
}

func (r *CubeResourceQuotaReconciler) initCubeQuotaStatus(ctx context.Context, cubeQuota *quotav1.CubeResourceQuota) error {
	if cubeQuota.Status.Used != nil && cubeQuota.Status.Hard != nil {
		return nil
	}

	cube.InitStatus(cubeQuota)

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		newQuota := &quotav1.CubeResourceQuota{}
		err := r.Get(ctx, types.NamespacedName{Name: cubeQuota.Name}, newQuota)
		if err != nil {
			return err
		}
		newQuota.Status = cubeQuota.Status
		err = r.Status().Update(ctx, newQuota, &client.SubResourceUpdateOptions{})
		if err != nil {
			return err
		}
		return nil
	})
}

func (r *CubeResourceQuotaReconciler) ensureSpecAndStatusConsistent(ctx context.Context, cubeQuota *quotav1.CubeResourceQuota) error {
	needUpdate := false

	// ensure used field
	used, updateUsed := r.ifUpdateUsed(cubeQuota.Spec.Hard, cubeQuota.Status.Used)
	if updateUsed {
		cubeQuota.Status.Used = used
		needUpdate = true
	}

	// ensure status hard
	if !reflect.DeepEqual(cubeQuota.Spec.Hard, cubeQuota.Status.Hard) {
		cubeQuota.Status.Hard = cubeQuota.Spec.Hard
		needUpdate = true
	}

	if needUpdate {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			newQuota := &quotav1.CubeResourceQuota{}
			err := r.Get(ctx, types.NamespacedName{Name: cubeQuota.Name}, newQuota)
			if err != nil {
				return err
			}
			newQuota.Status = cubeQuota.Status
			err = r.Status().Update(ctx, newQuota, &client.SubResourceUpdateOptions{})
			if err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
	}

	return nil
}

// ifUpdateUsed keep resource of hard and used same
func (r *CubeResourceQuotaReconciler) ifUpdateUsed(hard, used v1.ResourceList) (v1.ResourceList, bool) {
	needUpdate := false
	for rsName := range hard {
		if _, ok := used[rsName]; !ok {
			needUpdate = true
			used[rsName] = quota.ZeroQ()
		}
	}
	return used, needUpdate
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager, _ *options.Options) error {
	r, err := newReconciler(mgr)
	if err != nil {
		return err
	}

	// filter update event
	predicateFunc := predicate.Funcs{
		CreateFunc: func(event event.CreateEvent) bool {
			return true
		},
		UpdateFunc: func(updateEvent event.UpdateEvent) bool {
			oldObj, ok := updateEvent.ObjectOld.(*quotav1.CubeResourceQuota)
			if !ok {
				return false
			}
			newObj, ok := updateEvent.ObjectNew.(*quotav1.CubeResourceQuota)
			if !ok {
				return false
			}
			if oldObj.DeletionTimestamp != nil || newObj.DeletionTimestamp != nil {
				return true
			}
			if reflect.DeepEqual(oldObj.Spec, newObj.Spec) {
				return false
			}
			return true
		},
		DeleteFunc: func(deleteEvent event.DeleteEvent) bool {
			return true
		},
		GenericFunc: func(genericEvent event.GenericEvent) bool {
			return true
		},
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&quotav1.CubeResourceQuota{}).
		WithEventFilter(predicateFunc).
		Complete(r)
}
