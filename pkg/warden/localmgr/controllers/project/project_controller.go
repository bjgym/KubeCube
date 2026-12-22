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
	v1 "k8s.io/api/core/v1"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/tree"
)

var _ reconcile.Reconciler = &ProjectReconciler{}

// ProjectReconciler reconciles a Project object
type ProjectReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

func newReconciler(mgr manager.Manager) (*ProjectReconciler, error) {
	r := &ProjectReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}
	return r, nil
}

//+kubebuilder:rbac:groups=tenant.kubecube.io,resources=projects,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=tenant.kubecube.io,resources=projects/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=tenant.kubecube.io,resources=projects/finalizers,verbs=update

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// the Project object against the actual cluster state, and then
// perform operations to make the cluster state reflect the state specified by
// the user.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.7.0/pkg/reconcile
func (r *ProjectReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := clog.WithName("reconcile").WithValues("project", req.NamespacedName)

	// find project info, if the project-namespace is not exist, create one
	project := tenantv1.Project{}
	err := r.Client.Get(ctx, req.NamespacedName, &project)
	if err != nil {
		if errors.IsNotFound(err) {
			return r.deleteProject(req.Name)
		}
		log.Warn("get project fail, %v", err)
		return ctrl.Result{}, nil
	}

	needUpdate := false

	// if .spec.namespace is nil, add .spec.namespace
	nsName := constants.ProjectNsPrefix + req.Name
	if project.Spec.Namespace != nsName {
		project.Spec.Namespace = nsName
		needUpdate = true
	}

	// if annotation not content kubecube.io/sync, add it
	ano := project.Annotations
	if ano == nil {
		ano = make(map[string]string)
	}
	if _, ok := ano[constants.SyncAnnotation]; !ok {
		ano[constants.SyncAnnotation] = "1"
		project.Annotations = ano
		needUpdate = true
	}

	if needUpdate {
		err = r.Client.Update(ctx, &project)
		if err != nil {
			log.Error("update project fail, %v", err)
			return ctrl.Result{}, err
		}
	}

	// according to kubecube.io/tenant label get user
	labels := project.ObjectMeta.Labels
	tenantName, ok := labels[constants.TenantLabel]
	if !ok {
		// A project without a tenant is not a transient state: the platform sets
		// this label when it creates the project, so its absence is a real
		// misconfiguration and worth reporting as one.
		log.Error("project %s does not carry the tenant label %s", req.NamespacedName, constants.TenantLabel)
		return ctrl.Result{}, fmt.Errorf("project %s does not carry the tenant label %s", req.NamespacedName, constants.TenantLabel)
	}
	tenant := tenantv1.Tenant{}
	err = r.Client.Get(ctx, types.NamespacedName{Name: tenantName}, &tenant)
	if err != nil {
		log.Error("get tenant by project labels fail, %v", err)
		return ctrl.Result{}, err
	}
	if tenant.Spec.Namespace == "" {
		// The tenant controller may not have recorded the tenant's namespace yet:
		// a project can be reconciled first, and the two are independent objects
		// with independent work queues. Returning an error here logs a reconciler
		// error with a stack trace and then waits out an exponential backoff,
		// which is why a freshly created project used to wait minutes for its
		// namespace instead of seconds. Ask for this project again shortly.
		clog.Info("tenant %s has no namespace yet, requeueing project %s", tenantName, req.NamespacedName)
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}

	// The project's namespace is what the spaces live in. HNC used to
	// materialise it from an anchor, so this sat behind a flag that nothing set;
	// with HNC gone the platform has to create it.
	//
	// It creates it only the first time. A project namespace that was built
	// before and is now gone is somebody's deletion: rebuilding it silently would
	// detach the spaces created under it and replace an unrecoverable
	// configuration with an empty one that looks healthy. That case is recorded on
	// the Project instead, and waits for a person to choose between rebuilding and
	// deleting.
	_, err = tree.Reconcile(ctx, r.Client, &project, constants.ProjectNsPrefix+project.Name, ownership.ProjectLabels(tenantName, project.Name))
	if err != nil {
		clog.Error(err.Error())
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

func (r *ProjectReconciler) deleteProject(projectName string) (ctrl.Result, error) {
	// delete subNamespace of project
	err := r.deleteSubNSOfProject(projectName)
	if err != nil {
		clog.Error(err.Error())
		return ctrl.Result{}, err
	}

	projectNs := &v1.Namespace{}
	projectNs.Name = constants.ProjectNsPrefix + projectName

	err = r.Delete(context.Background(), projectNs)
	if err != nil && errors.IsNotFound(err) {
		clog.Error(err.Error())
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

func (r *ProjectReconciler) deleteSubNSOfProject(projectName string) error {
	// the project's spaces, not the project's own namespace: the caller deletes
	// that one after its children
	lbSelector := ownership.SpaceSelector(projectName)

	nsList := &v1.NamespaceList{}
	err := r.List(context.TODO(), nsList, &client.ListOptions{LabelSelector: lbSelector})
	if err != nil {
		return err
	}

	errs := []error{}

	for _, ns := range nsList.Items {
		err = r.Delete(context.TODO(), ns.DeepCopy())
		if err != nil && !errors.IsNotFound(err) {
			err = fmt.Errorf("delete ns %v under project %v failed: %v", ns.Name, projectName, err)
			errs = append(errs, err)
			continue
		}
	}

	if len(errs) > 0 {
		return utilerrors.NewAggregate(errs)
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
		For(&tenantv1.Project{}).
		// Deleting the namespace is the event this controller has to act on, and
		// nothing else reports it: a namespace that disappears does not touch its
		// Project, so without this watch the loss would be recorded only the next
		// time somebody happened to edit the project — which may be never.
		Watches(&v1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.namespaceToProject)).
		Complete(r)
}

// namespaceToProject maps a project's own namespace back to the project whose
// tree is rooted at it, so a namespace event reaches the reconcile that cares.
//
// A space's namespace is deliberately not mapped: a space has no CR of its own,
// so a space losing its namespace is not this controller's business, and
// enqueueing the project for it would make every space deletion reconcile its
// whole project.
func (r *ProjectReconciler) namespaceToProject(_ context.Context, obj client.Object) []reconcile.Request {
	ns, ok := obj.(*v1.Namespace)
	if !ok {
		return nil
	}
	project, ok := strings.CutPrefix(ns.GetName(), constants.ProjectNsPrefix)
	if !ok || project == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: project}}}
}
