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

package controllers

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	v1 "github.com/kubecube-io/kubecube/pkg/apis/quota/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/tree"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

var _ reconcile.Reconciler = &TenantReconciler{}

const (
	// Default timeouts to be used in TimeoutContext
	waitInterval = 2 * time.Second
	waitTimeout  = 120 * time.Second
)

// TenantReconciler reconciles a Tenant object
type TenantReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

func newReconciler(mgr manager.Manager) (*TenantReconciler, error) {
	r := &TenantReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}
	return r, nil
}

//+kubebuilder:rbac:groups=tenant.kubecube.io,resources=tenants,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=tenant.kubecube.io,resources=tenants/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=tenant.kubecube.io,resources=tenants/finalizers,verbs=update

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// the Tenant object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.7.0/pkg/reconcile
func (r *TenantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := clog.WithName("reconcile").WithValues("tenant", req.NamespacedName)

	// get tenant info
	tenant := tenantv1.Tenant{}
	err := r.Client.Get(ctx, req.NamespacedName, &tenant)
	if err != nil {
		if errors.IsNotFound(err) {
			return r.deleteTenant(req.Name)
		}
		log.Warn("get tenant fail, %v", err)
		return ctrl.Result{}, nil
	}

	needUpdate := false

	// if .spec.namespace not equal the standard name
	nsName := constants.TenantNsPrefix + req.Name
	if tenant.Spec.Namespace != nsName {
		tenant.Spec.Namespace = nsName
		needUpdate = true
	}

	// if annotation not content kubecube.io/sync, add it
	ano := tenant.Annotations
	if ano == nil {
		ano = make(map[string]string)
	}
	if _, ok := ano[constants.SyncAnnotation]; !ok {
		ano[constants.SyncAnnotation] = "1"
		tenant.Annotations = ano
		needUpdate = true
	}

	if needUpdate {
		err = r.Client.Update(ctx, &tenant)
		if err != nil {
			log.Error("update tenant fail, %v", err)
			return ctrl.Result{}, err
		}
	}

	// The tenant's namespace is the root of the tree. HNC used to materialise it
	// from an anchor, so this sat behind a flag that nothing set; with HNC gone
	// the platform has to create it.
	//
	// It creates it only the first time. A namespace that was built before and is
	// now gone is somebody's deletion, and rebuilding it silently would replace a
	// namespace whose contents are unrecoverable with an empty one that looks
	// healthy — the operator would learn about the loss from a missing resource
	// rather than from the platform. That case is recorded on the Tenant instead,
	// and waits for a person to choose between rebuilding and deleting.
	_, err = tree.Reconcile(ctx, r.Client, &tenant, constants.TenantNsPrefix+tenant.Name, ownership.TenantLabels(tenant.Name))
	if err != nil {
		clog.Error(err.Error())
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}
func (r *TenantReconciler) deleteTenant(tenantName string) (ctrl.Result, error) {
	// get projects in tenant
	// delete namespace of tenant
	if err := r.deleteNSofTenant(tenantName); err != nil {
		return ctrl.Result{}, err
	}
	// delete cubeResourceQuota of tenant
	err := r.deleteCubeResourceQuotaOfTenant(tenantName)
	return ctrl.Result{}, err
}

func (r *TenantReconciler) deleteNSofTenant(tenantName string) error {
	namespace := &corev1.Namespace{}
	name := constants.TenantNsPrefix + tenantName
	ctx := context.Background()
	if err := r.Client.Get(ctx, types.NamespacedName{Name: name}, namespace); err != nil {
		if errors.IsNotFound(err) {
			return nil
		} else {
			clog.Error("get namespace of tenant err: %s", err.Error())
			return fmt.Errorf("get namespace of tenant err")
		}
	}
	if err := r.Client.Delete(ctx, namespace); err != nil {
		clog.Error("delete namespace of tenant err: %s", err.Error())
		return err
	}
	err := wait.PollUntilContextTimeout(ctx, waitInterval, waitTimeout, false,
		func(ctx context.Context) (bool, error) {
			e := r.Client.Get(ctx, types.NamespacedName{Name: name}, namespace)
			if errors.IsNotFound(e) {
				return true, nil
			} else {
				return false, nil
			}
		})
	if err != nil {
		clog.Error("wait for delete namespace of tenant err: %s", err.Error())
		return err
	}
	return nil
}

func (r *TenantReconciler) deleteCubeResourceQuotaOfTenant(tenantName string) error {
	quota := v1.CubeResourceQuota{}
	err := r.Client.DeleteAllOf(context.TODO(), &quota, client.MatchingLabels{constants.TenantLabel: tenantName})
	if err != nil && !errors.IsNotFound(err) {
		clog.Error("delete cube resource quota error， tenant name: %s, error: %s", tenantName, err.Error())
		return err
	}
	return nil
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager) error {
	r, err := newReconciler(mgr)
	if err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&tenantv1.Tenant{}).
		// Deleting the namespace is the event this controller has to act on, and
		// nothing else reports it: a namespace that disappears does not touch its
		// Tenant, so without this watch the loss would be recorded only the next
		// time somebody happened to edit the tenant — which may be never.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.namespaceToTenant)).
		Complete(r)
}

// namespaceToTenant maps a tenant's own namespace back to the tenant that owns
// it, so a namespace event reaches the reconcile that cares about it.
//
// Only the namespace a tenant's tree is rooted at is mapped. Every other
// namespace — a space, a project's own namespace, a system namespace, a sandbox
// — belongs to something else, and enqueueing a tenant for it would make one
// deletion reconcile every tenant in the cluster.
func (r *TenantReconciler) namespaceToTenant(_ context.Context, obj client.Object) []reconcile.Request {
	ns, ok := obj.(*corev1.Namespace)
	if !ok {
		return nil
	}
	tenant, ok := strings.CutPrefix(ns.GetName(), constants.TenantNsPrefix)
	if !ok || tenant == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: tenant}}}
}
