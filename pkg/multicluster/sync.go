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

package multicluster

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apis"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/informer"
	"github.com/kubecube-io/kubecube/pkg/utils/keys"
	"github.com/kubecube-io/kubecube/pkg/utils/worker"
)

// SyncMgr only running when process as subsidiary
type SyncMgr struct {
	cache       cache.Cache
	Informer    cache.Informer
	Worker      worker.Interface
	isWithScout bool
	// ScoutWaitTimeoutSeconds that heartbeat not receive timeout
	ScoutWaitTimeoutSeconds int
	// ScoutInitialDelaySeconds the time that wait for warden start
	ScoutInitialDelaySeconds int
}

func NewSyncMgr(config *rest.Config, isWithScout bool, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds int) (*SyncMgr, error) {
	scheme := runtime.NewScheme()
	utilruntime.Must(apis.AddToScheme(scheme))

	c, err := cache.New(config, cache.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}

	cluster := clusterv1.Cluster{}
	im, err := c.GetInformer(context.Background(), &cluster)
	if err != nil {
		return nil, err
	}

	return &SyncMgr{cache: c, Informer: im, isWithScout: isWithScout, ScoutInitialDelaySeconds: scoutInitialDelaySeconds, ScoutWaitTimeoutSeconds: scoutWaitTimeoutSeconds}, nil
}

func NewSyncMgrWithDefaultSetting(config *rest.Config, isWithScout bool) (*SyncMgr, error) {
	m, err := NewSyncMgr(config, isWithScout, 0, 0)
	if err != nil {
		return nil, err
	}

	m.Informer.AddEventHandler(informer.NewHandlerOnEvents(m.OnClusterAdd, m.OnClusterUpdate, m.OnClusterDelete))
	m.Worker = worker.New("cluster", 0, ClusterWideKeyFunc, m.ReconcileCluster)
	return m, nil
}

func NewSyncMgrWithScoutSetting(config *rest.Config, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds int) (*SyncMgr, error) {
	m, err := NewSyncMgr(config, true, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds)
	if err != nil {
		return nil, err
	}

	m.Informer.AddEventHandler(informer.NewHandlerOnEvents(m.OnClusterAdd, m.OnClusterUpdate, m.OnClusterDelete))
	m.Worker = worker.New("cluster", 0, ClusterWideKeyFunc, m.ReconcileCluster)
	return m, nil
}

// Start keep sync cluster change by informer
func (m *SyncMgr) Start(ctx context.Context) error {
	stopCh := ctx.Done()

	m.Worker.Run(1, stopCh)

	go func() {
		err := m.cache.Start(ctx)
		if err != nil {
			clog.Fatal("start cluster sync cache failed")
		}
		clog.Info("sync manager exit")
	}()

	if !m.cache.WaitForCacheSync(ctx) {
		return fmt.Errorf("cluster sync cache can not wait for sync")
	}

	// list all clusters and process at first
	clusters := clusterv1.ClusterList{}
	if err := m.cache.List(ctx, &clusters); err != nil {
		return err
	}

	for _, cluster := range clusters.Items {
		obj := cluster
		key, err := ClusterWideKeyFunc(&obj)
		if err != nil {
			return err
		}
		if err = m.ReconcileCluster(key); err != nil {
			// ignore cluster init error and keep retry background.
			// discarded cluster should be cleaned up manually.
			clog.Warn("reconcile cluster %v failed %v", key, err)
			continue
		}
	}

	clog.Info("sync manager is running")
	return nil
}

// ClusterWideKeyFunc generates a ClusterWideKey for object.
func ClusterWideKeyFunc(obj interface{}) (worker.QueueKey, error) {
	return keys.ClusterWideKeyFunc(obj)
}

func (m *SyncMgr) OnClusterAdd(obj interface{}) {
	key, err := ClusterWideKeyFunc(obj)
	if err != nil {
		return
	}

	m.Worker.AddRateLimited(key)
}

func (m *SyncMgr) OnClusterDelete(obj interface{}) {
	m.OnClusterAdd(obj)
}

func (m *SyncMgr) OnClusterUpdate(oldObj, newObj interface{}) {
	oldCluster := oldObj.(*clusterv1.Cluster)
	newCluster := newObj.(*clusterv1.Cluster)

	// A namespace-grain member changes manager state with its capability level:
	// L1 needs a client but no scout, while L2 attaches and starts one. The
	// leader runs that transition; a subsidiary instance follows the level
	// written on the record so its own manager makes the same L1/L2 choice.
	if oldCluster.Spec.AccessScope == clusterv1.NamespaceScope || newCluster.Spec.AccessScope == clusterv1.NamespaceScope {
		if oldCluster.Status.VerifiedLevel != newCluster.Status.VerifiedLevel {
			key, err := ClusterWideKeyFunc(newObj)
			if err != nil {
				return
			}
			m.Worker.AddRateLimited(key)
		}
		return
	}

	initFailedState, ProcessingState := clusterv1.ClusterInitFailed, clusterv1.ClusterProcessing
	if oldCluster.Status.State == &initFailedState &&
		newCluster.Status.State == &ProcessingState {
		key, err := ClusterWideKeyFunc(newObj)
		if err != nil {
			return
		}

		m.Worker.AddRateLimited(key)
	}
}

// ReconcileCluster sync cluster during multi KubeCube instance
func (m *SyncMgr) ReconcileCluster(key worker.QueueKey) error {
	ckey, ok := key.(keys.ClusterWideKey)
	if !ok {
		clog.Error("found invalid key when reconciling resource cluster")
		return fmt.Errorf("invalid key")
	}

	cluster := &clusterv1.Cluster{}
	err := m.cache.Get(context.Background(), client.ObjectKey{Name: ckey.Name}, cluster)
	if err != nil {
		// delete internal cluster if cluster was deleted
		if errors.IsNotFound(err) {
			err = ManagerImpl.Del(ckey.Name)
			if err != nil {
				clog.Warn(err.Error())
			}
			return nil
		}
		return err
	}

	// A namespace-grain member follows its capability level. Below L2 there is
	// no warden to heartbeat, so attaching a scout would mark a working L1
	// member abnormal after the wait timeout. L2 attaches the scout to the
	// existing client (AddInternalClusterWithScoutOpts supports that transition)
	// and starts it.
	if cluster.Spec.AccessScope == clusterv1.NamespaceScope {
		if cluster.Status.VerifiedLevel != clusterv1.LevelOperational || !m.isWithScout {
			if err := AddInternalCluster(*cluster); err != nil {
				clog.Error("add namespace-grain internal cluster %v failed: %v", cluster.Name, err)
				return err
			}
			return nil
		}
		if err := AddInternalClusterWithScoutOpts(*cluster, m.ScoutInitialDelaySeconds, m.ScoutWaitTimeoutSeconds); err != nil {
			clog.Error("add namespace-grain internal cluster %v failed: %v", cluster.Name, err)
			return err
		}
		if err := ManagerImpl.ScoutFor(context.Background(), cluster.Name); err != nil {
			clog.Error("scout for namespace-grain cluster %v failed: %v", cluster.Name, err)
			return err
		}
		return nil
	}

	if m.isWithScout {
		err = AddInternalClusterWithScoutOpts(*cluster, m.ScoutInitialDelaySeconds, m.ScoutWaitTimeoutSeconds)
		if err != nil {
			clog.Error("add internal cluster %v failed: %v", cluster.Name, err)
			return err
		}

		// start to scout for warden
		err = ManagerImpl.ScoutFor(context.Background(), cluster.Name)
		if err != nil {
			clog.Error("scout for %v warden failed: %v", cluster.Name, err)
			return err
		}
	} else {
		err = AddInternalCluster(*cluster)
		if err != nil {
			clog.Error("add internal cluster %v failed: %v", cluster.Name, err)
			return err
		}
	}

	return nil
}
