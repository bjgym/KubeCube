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
	stderrors "errors"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
)

var (
	log clog.CubeLogger

	_ reconcile.Reconciler = &ClusterReconciler{}
)

const clusterFinalizer = "cluster.finalizers.kubecube.io"

// dependenceJobRequeueInterval is how long the reconciler waits before looking
// at a member cluster's bootstrap job again. It is short enough that a job which
// finishes in seconds is picked up promptly, and it costs one read per pass.
const dependenceJobRequeueInterval = 10 * time.Second

// ClusterReconciler deploy warden to member cluster
// when create event trigger
type ClusterReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// recorder reports bootstrap progress on the Cluster object, so an operator
	// can see why a cluster is not ready without reading the controller log.
	recorder record.EventRecorder
	// todo: remove this field in the future
	pivotCluster *clusterv1.Cluster
	// retryQueue holds all retrying cluster that has the way to stop retrying
	retryQueue sync.Map
	// Affected is a channel of event.GenericEvent (see "Watching Channels" in
	// https://book-v1.book.kubebuilder.io/beyond_basics/controller_watches.html) that is used to
	// enqueue additional objects that need updating.
	Affected chan event.GenericEvent
	// WaitTimeoutSeconds that heartbeat not receive timeout
	ScoutWaitTimeoutSeconds int
	// InitialDelaySeconds the time that wait for warden start
	ScoutInitialDelaySeconds int
}

func newReconciler(mgr manager.Manager, opts *options.Options) (*ClusterReconciler, error) {
	log = clog.WithName("cluster")

	r := &ClusterReconciler{
		Client:                   mgr.GetClient(),
		Scheme:                   mgr.GetScheme(),
		recorder:                 mgr.GetEventRecorderFor("cluster-controller"),
		Affected:                 make(chan event.GenericEvent),
		ScoutWaitTimeoutSeconds:  opts.ScoutWaitTimeoutSeconds,
		ScoutInitialDelaySeconds: opts.ScoutInitialDelaySeconds,
	}
	return r, nil
}

//+kubebuilder:rbac:groups=cluster.kubecube.io,resources=clusters,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=cluster.kubecube.io,resources=clusters/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=cluster.kubecube.io,resources=clusters/finalizers,verbs=update

func (r *ClusterReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log.Info("Reconcile cluster %v", req.Name)

	cluster := clusterv1.Cluster{}

	// get cr ensure current cluster cr exist
	if err := r.Get(ctx, req.NamespacedName, &cluster); err != nil {
		if errors.IsNotFound(err) {
			log.Debug("current cluster %v has deleted, skip", req.Name)
			return ctrl.Result{}, nil
		}
		log.Error("get current cluster %v cr failed: %v", req.Name, err)
		return ctrl.Result{}, err
	}

	// no need lock cause write by one at same time
	if !cluster.Spec.IsMemberCluster {
		r.pivotCluster = &cluster
	}

	// examine DeletionTimestamp to determine if object is under deletion
	if cluster.ObjectMeta.DeletionTimestamp == nil {
		// ensure finalizer
		if err := r.ensureFinalizer(ctx, &cluster); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		// relation remove
		if err := r.removeFinalizer(ctx, &cluster); err != nil {
			return ctrl.Result{}, err
		}
		// Stop reconciliation as the item is being deleted
		return ctrl.Result{}, nil
	}

	return r.syncCluster(ctx, cluster)
}

func (r *ClusterReconciler) syncCluster(ctx context.Context, cluster clusterv1.Cluster) (ctrl.Result, error) {
	// The grain decides the path before any state is written. A
	// namespace-grain member owns one namespace of a cluster the platform does
	// not manage; running the cluster-grain takeover against it would loop on
	// Forbidden forever (that is the sit-98 failure this fork exists to
	// prevent), so its capability ladder is a different function entirely.
	if cluster.Spec.AccessScope == clusterv1.NamespaceScope {
		return r.syncNamespaceGrain(ctx, &cluster)
	}

	// update cluster status to processing
	err := utils.UpdateClusterStatusByState(ctx, r.Client, &cluster, clusterv1.ClusterProcessing)
	if err != nil {
		return ctrl.Result{}, err
	}
	log.Info("Cluster %v is processing", cluster.Name)

	// try connect to cluster, tempClient will be GC after function down
	tempClient, err := tryConnectCluster(cluster)
	if err != nil {
		// todo: what if kubeconfig is wrong
		log.Error(err.Error())
		_ = utils.UpdateClusterStatusByState(ctx, r.Client, &cluster, clusterv1.ClusterInitFailed)
		r.enqueue(cluster)
		return ctrl.Result{}, nil
	}
	log.Info("Handshake with cluster %v success", cluster.Name)

	// deploy resources to cluster
	err = deployResources(ctx, tempClient, &cluster, r.pivotCluster)
	if err != nil {
		if stderrors.Is(err, errDependenceJobRunning) {
			// Not a failure. The bootstrap job is still running, so come back
			// instead of holding this reconcile open for it; the cluster stays
			// in its processing state until the job reports a result.
			r.recorder.Event(&cluster, corev1.EventTypeNormal, "BootstrapInProgress",
				"waiting for the install-dependence job in the member cluster")
			return ctrl.Result{RequeueAfter: dependenceJobRequeueInterval}, nil
		}
		log.Error("deploy resource failed: %v", err)
		r.recorder.Event(&cluster, corev1.EventTypeWarning, "BootstrapFailed", err.Error())
		_ = utils.UpdateClusterStatusByState(ctx, r.Client, &cluster, clusterv1.ClusterInitFailed)
		return ctrl.Result{}, err
	}
	log.Info("Ensure resources in cluster %v success", cluster.Name)

	// generate internal cluster for current cluster and add
	// it to the cache of multi cluster manager
	err = multicluster.AddInternalClusterWithScoutOpts(cluster, r.ScoutInitialDelaySeconds, r.ScoutWaitTimeoutSeconds)
	if err != nil {
		log.Error(err.Error())
		_ = utils.UpdateClusterStatusByState(ctx, r.Client, &cluster, clusterv1.ClusterInitFailed)
		r.enqueue(cluster)
		return ctrl.Result{}, nil
	}
	log.Info("Ensure cluster %v in internal clusters success", cluster.Name)

	// start to scout loop for memberCluster warden, non-block
	// status convert to normal after receive birth cry from scout
	err = multicluster.Interface().ScoutFor(context.Background(), cluster.Name)
	if err != nil {
		log.Error("start scout for cluster %v failed", cluster.Name)
		_ = utils.UpdateClusterStatusByState(ctx, r.Client, &cluster, clusterv1.ClusterInitFailed)
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

// It enqueues a cluster for later reconciliation. This occurs in a goroutine
// so the caller doesn't block; since the reconciler is never garbage-collected, this is safe.
func (r *ClusterReconciler) enqueue(cluster clusterv1.Cluster) {
	const (
		// todo(weilaaa): add args for those
		retryInterval = 7 * time.Second
		retryTimeout  = 12 * time.Hour
	)

	config, _ := kubeconfig.LoadKubeConfigFromBytes(cluster.Spec.KubeConfig)

	// set retry timeout is 12 hours
	ctx, cancel := context.WithTimeout(context.Background(), retryTimeout)

	_, loaded := r.retryQueue.LoadOrStore(cluster.Name, cancel)
	if loaded {
		// directly return if this cluster was already in retry queue
		return
	}

	// try to reconnect with cluster api server, requeue if every is ok
	go func() {
		log.Info("cluster %v init failed, keep retry background", cluster.Name)

		// pop from retry queue when reconnected or context exceed or context canceled
		defer r.retryQueue.Delete(cluster.Name)
		ticker := time.NewTicker(retryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_, err := client.New(config, client.Options{Scheme: r.Scheme})
				if err == nil {
					log.Info("enqueuing cluster %v for reconciliation", cluster.Name)
					r.Affected <- event.GenericEvent{Object: &cluster}
					return
				}
			case <-ctx.Done():
				log.Info("cluster %v retry task stopped: %v", cluster.Name, ctx.Err())

				// retrying timeout need update status
				// todo(weilaaa): to allow user reconnect cluster manually
				if ctx.Err().Error() == "context deadline exceeded" {
					_ = utils.UpdateClusterStatusByState(ctx, r.Client, &cluster, clusterv1.ClusterReconnectedFailed)
				}

				return
			}
		}
	}()
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager, opts *options.Options) error {
	r, err := newReconciler(mgr, opts)
	if err != nil {
		return err
	}

	// filter update event
	predicateFunc := predicate.Funcs{
		CreateFunc: func(event event.CreateEvent) bool {
			return true
		},
		UpdateFunc: func(updateEvent event.UpdateEvent) bool {
			if !updateEvent.ObjectNew.GetDeletionTimestamp().IsZero() {
				return true
			}
			return false
		},
		DeleteFunc: func(deleteEvent event.DeleteEvent) bool {
			return false
		},
		GenericFunc: func(genericEvent event.GenericEvent) bool {
			// we use generic event to process init failed cluster
			return true
		},
	}

	if err := ctrl.NewControllerManagedBy(mgr).
		For(&clusterv1.Cluster{}).
		WatchesRawSource(&source.Channel{Source: r.Affected}, &handler.EnqueueRequestForObject{}).
		WithEventFilter(predicateFunc).
		Complete(r); err != nil {
		return err
	}

	// A member that was already onboarded before the environment anchor CRD
	// existed will not receive a Cluster create event after the platform is
	// upgraded. Ensure the one member-hosted app CRD directly once caches are
	// populated; this does not re-run the rest of cluster onboarding.
	return mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return nil
		}
		clusters := &clusterv1.ClusterList{}
		if err := mgr.GetClient().List(ctx, clusters); err != nil {
			log.Error("listing clusters to distribute the environment anchor CRD: %v", err)
			return nil
		}
		for i := range clusters.Items {
			cluster := &clusters.Items[i]
			if !cluster.Spec.IsMemberCluster || cluster.Spec.AccessScope == clusterv1.NamespaceScope {
				continue
			}
			cli, err := tryConnectCluster(*cluster)
			if err != nil {
				log.Warn("connect to cluster %s to distribute %s: %v", cluster.Name, agentEnvironmentCRDName, err)
				continue
			}
			if err := deployAgentEnvironmentCRD(ctx, cli, cluster.Name); err != nil {
				log.Warn("distribute %s to cluster %s: %v", agentEnvironmentCRDName, cluster.Name, err)
			}
		}
		return nil
	}))
}
