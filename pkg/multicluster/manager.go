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
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/multicluster/scout"
	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/exit"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
)

// clusterType indicates the internal cluster type
type clusterType int

const (
	LocalCluster clusterType = iota
	PivotCluster
	MemberCluster
	AllCluster
)

// Open the local client after parsing and validating the command line. A
// help/version request or an invalid configuration must not contact Kubernetes.
var ManagerImpl *MultiClustersMgr

func InitializeLocalCluster() error {
	if ManagerImpl == nil {
		ManagerImpl = newMultiClusterMgr()
	}
	if ManagerImpl == nil {
		return fmt.Errorf("local Kubernetes client unavailable: check KUBECONFIG or the in-cluster service account")
	}
	return nil
}

// newMultiClusterMgr init MultiClustersMgr with local cluster.
// local cluster has no raw config neither scout.
func newMultiClusterMgr() *MultiClustersMgr {
	m := &MultiClustersMgr{Clusters: make(map[string]*InternalCluster)}

	// init local cluster at first
	config, err := ctrl.GetConfig()
	if err != nil {
		clog.Warn("get kubeconfig failed: %v, only allowed when testing", err)
		return nil
	}
	ts, err := rest.TransportFor(config)
	if err != nil {
		clog.Warn("load RoundTripper failed: %v", err)
		return nil
	}

	c := new(InternalCluster)
	c.StopCh = make(chan struct{})
	c.Config = config
	c.transport = ts
	c.Type = LocalCluster
	c.Client, err = client.NewClientFor(exit.SetupCtxWithStop(context.Background(), c.StopCh), config)
	if err != nil {
		// early exit when connect to the k8s apiserver of control plane failed
		return initFailure("make client for local cluster failed", err)
	}
	c.Version, err = c.Client.Discovery().ServerVersion()
	if err != nil {
		return initFailure("discovery cluster version failed", err)
	}

	err = m.Add(constants.LocalCluster, c)
	if err != nil {
		return initFailure("init multi cluster mgr failed", err)
	}

	return m
}

// initFailure is what the three failures after the kubeconfig has loaded do: exit the
// process in the platform, and hand back no manager in a test binary.
//
// The two checks above already say "only allowed when testing" and return nil, but the
// ones below used to exit unconditionally. This package used to initialise at import time, so
// that exit happened before any test ran: a machine whose ~/.kube/config points at some
// other cluster turned every suite that reaches this package into a process that dies
// with a stack trace and no assertion output at all.
func initFailure(msg string, err error) *MultiClustersMgr {
	if runningUnderTest() {
		clog.Warn("%v: %v (continuing because this is a test binary)", msg, err)
		return nil
	}
	clog.Fatal("%v: %v", msg, err)
	return nil
}

// runningUnderTest reports whether this process is a test binary.
//
// The name is the signal, not the flags: the testing package registers -test.v when Run is
// called, which is after every init function has run, so a flag lookup here would always
// say no. A test binary is named <package>.test (with .exe on Windows).
func runningUnderTest() bool {
	return strings.Contains(filepath.Base(os.Args[0]), ".test")
}

// InternalCluster represent a cluster runtime contains
// client and internal warden.
type InternalCluster struct {
	// Name the cluster name
	Name string

	// Type of cluster
	Type clusterType

	// Client holds all the clients needed
	Client client.Client

	// Scout knows the health status of cluster and keep watch
	Scout *scout.Scout

	// Config bind to a real cluster
	Config *rest.Config

	// Transport bind to a real cluster round tripper
	transport http.RoundTripper

	// Version the k8s Version about internal cluster
	Version *version.Info

	// RawCluster holds raw cluster
	RawCluster *clusterv1.Cluster

	// StopCh for closing channel when delete cluster, goroutine
	// of cache and scout will exit gracefully.
	StopCh chan struct{}
}

func NewInternalCluster(cluster clusterv1.Cluster) (*InternalCluster, error) {
	config, err := kubeconfig.LoadKubeConfigFromBytes(cluster.Spec.KubeConfig)
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig failed: %v", err)
	}
	ts, err := rest.TransportFor(config)
	if err != nil {
		return nil, fmt.Errorf("load RoundTripper failed: %v", err)
	}
	// allocate mem address to avoid nil
	cluster.Status.State = new(clusterv1.ClusterState)

	var clusterType clusterType
	if cluster.Spec.IsMemberCluster {
		clusterType = MemberCluster
	} else {
		clusterType = PivotCluster
	}

	c := new(InternalCluster)
	c.Name = cluster.Name
	c.StopCh = make(chan struct{})
	c.Config = config
	c.transport = ts
	c.Type = clusterType
	c.RawCluster = cluster.DeepCopy()
	c.Client, err = client.NewClientFor(exit.SetupCtxWithStop(context.Background(), c.StopCh), config)
	if err != nil {
		return nil, err
	}
	c.Version, err = c.Client.Discovery().ServerVersion()
	if err != nil {
		return nil, err
	}

	return c, nil
}

// MultiClustersMgr a memory cache for runtime cluster.
type MultiClustersMgr struct {
	sync.RWMutex
	Clusters map[string]*InternalCluster
}

func (m *MultiClustersMgr) Add(cluster string, c *InternalCluster) error {
	m.Lock()
	defer m.Unlock()

	_, ok := m.Clusters[cluster]
	if ok {
		return fmt.Errorf("add: internal cluster %s aready exist", cluster)
	}

	m.Clusters[cluster] = c

	clog.Info("add cluster %v into multi cluster manager", cluster)

	return nil
}

func (m *MultiClustersMgr) Get(cluster string) (*InternalCluster, error) {
	m.RLock()
	defer m.RUnlock()

	c, ok := m.Clusters[cluster]
	if !ok {
		return nil, fmt.Errorf("get: internal cluster %s not found", cluster)
	}

	// ignore cluster health if there is no scout
	if c.Scout == nil {
		return c, nil
	}

	if c.Scout.ClusterHealth() == clusterv1.ClusterAbnormal {
		return c, fmt.Errorf("internal cluster %v is abnormal, wait for recover", cluster)
	}

	return c, nil
}

// get returns the internal cluster regardless of its scout's health. Request
// paths use Get, which hides a cluster whose scout has gone abnormal; the
// registration path must still find the entry, otherwise a later reconcile
// tries to add a second copy and fails with "already exist" instead of
// attaching the scout or letting the pull loop recover it.
func (m *MultiClustersMgr) get(cluster string) *InternalCluster {
	m.RLock()
	defer m.RUnlock()
	return m.Clusters[cluster]
}

func (m *MultiClustersMgr) Del(cluster string) error {
	m.Lock()
	defer m.Unlock()

	internalCluster, ok := m.Clusters[cluster]
	if !ok {
		return fmt.Errorf("delete: internal cluster %s not found", cluster)
	}

	// stop goroutines inside internal cluster
	close(internalCluster.StopCh)

	delete(m.Clusters, cluster)

	return nil
}

func (m *MultiClustersMgr) GetClient(cluster string) (client.Client, error) {
	c, err := m.Get(cluster)
	if err != nil {
		return nil, err
	}

	return c.Client, err
}

func (m *MultiClustersMgr) GetTransport(cluster string) (http.RoundTripper, error) {
	c, err := m.Get(cluster)
	if err != nil {
		return nil, err
	}
	return c.transport, err
}

func (m *MultiClustersMgr) Version(cluster string) (*version.Info, error) {
	c, err := m.Get(cluster)
	if err != nil {
		return nil, err
	}

	return c.Version, nil
}

// ScoutFor starts watch for warden intelligence
func (m *MultiClustersMgr) ScoutFor(ctx context.Context, cluster string) error {
	c, err := m.Get(cluster)
	if err != nil {
		return err
	}

	// The scout sees the version change first — its heartbeat carries the
	// profile — but the converter cache lives here in the parent, which the
	// scout cannot import. Hand the arrow in once: the hook is a package var
	// because every scout shares the one cache.
	scout.VersionChangeHook = InvalidateVersionConverter

	// internal cluster without scout will do nothing
	if c.Scout == nil {
		return nil
	}

	c.Scout.Once.Do(func() {
		clog.Info("cluster %s awaiting warden, heartbeat monitoring starts at %s", c.Scout.Cluster, time.Now().Add(time.Duration(c.Scout.InitialDelaySeconds)*time.Second).UTC().Format(time.RFC3339))

		ctx = exit.SetupCtxWithStop(ctx, c.Scout.StopCh)

		time.AfterFunc(time.Duration(c.Scout.InitialDelaySeconds)*time.Second, func() {
			go c.Scout.Collect(ctx)
		})
	})

	return nil
}

// ListClustersByType get clusters by given type
// return nil if found no clusters with type.
func (m *MultiClustersMgr) ListClustersByType(t clusterType) []*InternalCluster {
	m.RLock()
	defer m.RUnlock()

	var clusters []*InternalCluster
	for _, v := range m.Clusters {
		if v.Type == t || (t == AllCluster && v.Type != LocalCluster) {
			clusters = append(clusters, v)
		}
	}

	return clusters
}

// ListClustersNameByType get cluster names by given type
// return nil if found no clusters with type.
func (m *MultiClustersMgr) ListClustersNameByType(t clusterType) []string {
	m.RLock()
	defer m.RUnlock()

	var clusterNames []string
	for _, v := range m.Clusters {
		if v.Type == t || (t == AllCluster && v.Type != LocalCluster) {
			clusterNames = append(clusterNames, v.Name)
		}
	}

	return clusterNames
}

// FuzzyCluster be exported for test
type FuzzyCluster struct {
	Name       string
	Config     *rest.Config
	Client     client.Client
	RawCluster *clusterv1.Cluster
}

// FuzzyCopy copy all internal clusters when runtime except local cluster
func (m *MultiClustersMgr) FuzzyCopy() map[string]*FuzzyCluster {
	m.RLock()
	defer m.RUnlock()

	clusters := make(map[string]*FuzzyCluster)
	for name, v := range m.Clusters {
		if name == constants.LocalCluster {
			continue
		}
		// we must new *rest.Config just like deep copy
		cfg, _ := kubeconfig.LoadKubeConfigFromBytes(v.RawCluster.Spec.KubeConfig)
		clusters[name] = &FuzzyCluster{
			Name:       name,
			Config:     cfg,
			Client:     v.Client,
			RawCluster: v.RawCluster,
		}
	}

	return clusters
}

// AddInternalClusterWithScout build internal cluster of cluster and add it
// to multi cluster manager with scout by default opts.
func AddInternalClusterWithScout(cluster clusterv1.Cluster) error {
	return addInternalCluster(cluster, true, 0, 0)
}

// AddInternalClusterWithScoutOpts build internal cluster of cluster and add it
// to multi cluster manager with scout opts.
func AddInternalClusterWithScoutOpts(cluster clusterv1.Cluster, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds int) error {
	return addInternalCluster(cluster, true, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds)
}

// AddInternalCluster build internal cluster of cluster and add it
// to multi cluster manager without scout.
func AddInternalCluster(cluster clusterv1.Cluster) error {
	return addInternalCluster(cluster, false, 0, 0)
}

func addInternalCluster(cluster clusterv1.Cluster, withScout bool, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds int) error {
	if existing := ManagerImpl.get(cluster.Name); existing != nil {
		// An existing cluster keeps its client; a later grain change may still
		// ask for a scout it did not have, which is the L1 -> L2 transition of a
		// namespace-grain member. Attach it rather than returning as if the
		// request had been served by the original add.
		if withScout && existing.Scout == nil {
			return ManagerImpl.attachScout(cluster.Name, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds)
		}
		return nil
	}

	c, err := NewInternalCluster(cluster)
	if err != nil {
		return err
	}

	if withScout {
		localCluster, err := ManagerImpl.Get(constants.LocalCluster)
		if err != nil {
			return err
		}
		c.Scout = scout.NewScout(cluster.Name, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds, localCluster.Client.Direct(), c.StopCh)
		configureNamespaceGrainScout(c, cluster)
	}

	err = ManagerImpl.Add(cluster.Name, c)
	if err != nil {
		clog.Warn("add internal cluster failed: %v", err)
	}

	return nil
}

// attachScout gives an existing internal cluster the scout it did not have.
//
// L1 of a namespace-grain member is recorded as the client being available;
// asking for a scout is L2 and happens on a later reconcile, when the original
// add has already returned. The lock is held across the check and the
// assignment because readers take the same read lock through Get.
func (m *MultiClustersMgr) attachScout(cluster string, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds int) error {
	m.Lock()
	defer m.Unlock()

	c, ok := m.Clusters[cluster]
	if !ok {
		return fmt.Errorf("add: internal cluster %s does not exist", cluster)
	}
	if c.Scout != nil {
		return nil
	}
	localCluster, ok := m.Clusters[constants.LocalCluster]
	if !ok || localCluster.Client == nil {
		return fmt.Errorf("add: the local cluster is not available for the scout of %s", cluster)
	}
	c.Scout = scout.NewScout(cluster, scoutInitialDelaySeconds, scoutWaitTimeoutSeconds, localCluster.Client.Direct(), c.StopCh)
	if c.RawCluster != nil {
		configureNamespaceGrainScout(c, *c.RawCluster)
	}
	return nil
}

// configureNamespaceGrainScout wires a namespace-grain scout to the heartbeat
// the namespace warden publishes into its managed namespace.
//
// The submitted credential guarantees the pivot can reach the member; the
// member is not guaranteed a route back to the pivot's HTTP API (sit-98 sits
// behind a VPN the pivot joins while the member has no route to the pivot's
// private address). The agent therefore writes one ConfigMap through its own
// ServiceAccount Role, and the scout reads it with the stored credential.
//
// Liveness is measured on the pivot's clock: the payload changes every beat
// because it carries ReportTime, and only a changed payload advances lastSeen.
// A halted agent leaves the last payload in place, so it ages out exactly like
// a missing HTTP heartbeat.
func configureNamespaceGrainScout(c *InternalCluster, cluster clusterv1.Cluster) {
	if c == nil || c.Scout == nil || c.Client == nil {
		return
	}
	spec := cluster.Spec
	if spec.AccessScope != clusterv1.NamespaceScope || spec.ManagedNamespace == "" {
		return
	}
	namespace := spec.ManagedNamespace
	memberClient := c.Client

	var mu sync.Mutex
	var lastPayload string
	var lastSeen time.Time

	c.Scout.PullHeartbeat = func(ctx context.Context) (*scout.WardenInfo, error) {
		cm := &corev1.ConfigMap{}
		key := types.NamespacedName{Namespace: namespace, Name: namespacegrain.HeartbeatConfigMapName}
		if err := memberClient.Direct().Get(ctx, key, cm); err != nil {
			return nil, fmt.Errorf("read heartbeat configmap %v: %w", key, err)
		}
		payload := cm.Data[namespacegrain.HeartbeatDataKey]
		if payload == "" {
			return nil, fmt.Errorf("heartbeat configmap %v has no %q entry", key, namespacegrain.HeartbeatDataKey)
		}
		info := &scout.WardenInfo{}
		if err := json.Unmarshal([]byte(payload), info); err != nil {
			return nil, fmt.Errorf("decode heartbeat from %v: %w", key, err)
		}

		mu.Lock()
		if payload != lastPayload {
			lastPayload = payload
			lastSeen = time.Now()
		}
		seen := lastSeen
		mu.Unlock()
		if !seen.IsZero() {
			info.ReportTime = seen
		}
		return info, nil
	}
}

// NamespaceGrainOf names the managed namespace when the named cluster is a
// namespace-grain member.
//
// It reads the membership record through the unfiltered cluster list on purpose:
// the health check in Get would make a grain disappear from the guards and the
// authorization maps the moment its heartbeat stops, which is exactly when a
// request must still be refused at the pivot. An unknown cluster, or one with
// the default cluster grain, answers false.
func NamespaceGrainOf(cluster string) (string, bool) {
	mgr := Interface()
	if mgr == nil || cluster == "" {
		return "", false
	}
	for _, internal := range mgr.ListClustersByType(AllCluster) {
		if internal == nil || internal.Name != cluster || internal.RawCluster == nil {
			continue
		}
		spec := internal.RawCluster.Spec
		if spec.AccessScope != clusterv1.NamespaceScope || spec.ManagedNamespace == "" {
			return "", false
		}
		return spec.ManagedNamespace, true
	}
	return "", false
}
