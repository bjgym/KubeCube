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

package scout

import (
	"context"
	"fmt"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils"
)

const (
	defaultInitialDelaySeconds = 10
	defaultWaitTimeoutSeconds  = 10
)

// VersionChangeHook is what the parent package hands in so a heartbeat that
// shows a changed GitVersion can turn the version converter cache over. The
// scout cannot import pkg/multicluster — the parent imports this package — so
// the arrow is wired at construction time instead. Nil is legal: a warden runs
// scouts without any converter cache to invalidate.
var VersionChangeHook func(cluster string)

// Scout collects information from warden
type Scout struct {
	// LastHeartbeat record last heartbeat form warden reporter
	LastHeartbeat time.Time

	// WaitTimeoutSeconds that heartbeat not receive timeout
	WaitTimeoutSeconds int

	// InitialDelaySeconds the time that wait for warden start
	InitialDelaySeconds int

	// Cluster the cluster where the warden watch for
	Cluster string

	// Receiver receive warden info form api
	Receiver chan WardenInfo

	// PullHeartbeat fetches the warden's heartbeat when the member publishes it
	// somewhere the pivot can read (namespace-grain members write it into their
	// managed namespace). It is nil for cluster-grain scouts, which receive
	// heartbeats over the HTTP endpoint. The returned ReportTime is when the
	// heartbeat was last observed, in the pivot's clock.
	PullHeartbeat func(ctx context.Context) (*WardenInfo, error)

	// StopCh use to stop scout for
	StopCh chan struct{}

	// Once ensure scout for be called once
	Once *sync.Once

	// client k8s client
	client client.Client

	// clusterState shows the real-time status for cluster
	clusterState v1.ClusterState
}

// WardenInfo contains intelligence within communication
type WardenInfo struct {
	// Cluster is cluster name the warden reported
	Cluster string `json:"cluster"`

	// ReportTime the time warden start to report
	ReportTime time.Time `json:"reportTime"`

	// CapabilityProfile is what this cluster's own discovery answered when the
	// warden last sampled it. It is a snapshot carried by the heartbeat that
	// proves it is current — a profile whose heartbeat has stopped is exactly
	// as stale as the cluster state the heartbeat covers. Nil on a heartbeat
	// whose warden could not collect one; nil is "no answer", never "empty
	// answer".
	//
	// +optional
	CapabilityProfile *v1.CapabilityProfile `json:"capabilityProfile,omitempty"`
}

func NewScout(cluster string, initialDelay, waitTimeoutSeconds int, cli client.Client, stopCh chan struct{}) *Scout {
	if initialDelay == 0 {
		initialDelay = defaultInitialDelaySeconds
	}
	if waitTimeoutSeconds == 0 {
		waitTimeoutSeconds = defaultWaitTimeoutSeconds
	}

	s := &Scout{
		Cluster:             cluster,
		Receiver:            make(chan WardenInfo),
		InitialDelaySeconds: initialDelay,
		WaitTimeoutSeconds:  waitTimeoutSeconds,
		client:              cli,
		StopCh:              stopCh,
		Once:                &sync.Once{},
	}

	// cluster processing means all things ready wait for warden startup
	s.clusterState = v1.ClusterProcessing

	return s
}

func (s *Scout) ClusterHealth() v1.ClusterState {
	return s.clusterState
}

// Collect will scout a specified warden of cluster
func (s *Scout) Collect(ctx context.Context) {
	clog.Info("cluster %s waiting for heartbeat, next check %s", s.Cluster, s.nextCheck(time.Now()))

	ticker := time.NewTicker(time.Duration(s.WaitTimeoutSeconds) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case info := <-s.Receiver:
			s.healthWardenAt(ctx, info, time.Now())

		case tick := <-ticker.C:
			if info, ok := s.pullHeartbeat(ctx); ok {
				s.healthWardenAt(ctx, *info, info.ReportTime)
				continue
			}
			s.illWarden(ctx)
			clog.Debug("cluster %s heartbeat state %s, next check %s", s.Cluster, s.clusterState, s.nextCheck(tick))

		case <-ctx.Done():
			clog.Warn("scout of %v warden stopped: %v", s.Cluster, ctx.Err())
			return
		}
	}
}

// pullHeartbeat asks the configured pull source for a fresh heartbeat. An
// absent source, a read error or a heartbeat older than the wait timeout all
// mean "no heartbeat this tick" and leave the caller to illWarden.
func (s *Scout) pullHeartbeat(ctx context.Context) (*WardenInfo, bool) {
	if s.PullHeartbeat == nil {
		return nil, false
	}
	info, err := s.PullHeartbeat(ctx)
	if err != nil {
		clog.Debug("pull heartbeat for cluster %v failed: %v", s.Cluster, err)
		return nil, false
	}
	if info == nil {
		return nil, false
	}
	at := info.ReportTime
	if at.IsZero() {
		return nil, false
	}
	if time.Since(at) > time.Duration(s.WaitTimeoutSeconds)*time.Second {
		clog.Debug("pull heartbeat for cluster %v is stale: reported %v", s.Cluster, at)
		return nil, false
	}
	return info, true
}

// healthWarden do callback when receive heartbeat first
// todo(weilaaa): populate network delay with watden info
func (s *Scout) healthWardenAt(ctx context.Context, info WardenInfo, at time.Time) {
	cluster := &v1.Cluster{}
	err := s.client.Get(ctx, types.NamespacedName{Name: s.Cluster}, cluster)
	if err != nil {
		clog.Error(err.Error())
		return
	}

	if s.clusterState != v1.ClusterNormal {
		clog.Info("cluster %v connected, monitoring every %ds", cluster.Name, s.WaitTimeoutSeconds)
	}

	if at.IsZero() {
		at = time.Now()
	}
	s.LastHeartbeat = at

	// The profile rides on the heartbeat, so this is where "the cluster
	// answered something" becomes a durable record. Version versions change
	// on member upgrades; recording the old and new versions side by side is
	// what makes a converter cache something that can be invalidated by fact
	// rather than by clock.
	previousVersion := ""
	if cluster.Status.CapabilityProfile != nil && cluster.Status.CapabilityProfile.ServerVersion != nil {
		previousVersion = cluster.Status.CapabilityProfile.ServerVersion.GitVersion
	}
	currentVersion := ""
	if info.CapabilityProfile != nil && info.CapabilityProfile.ServerVersion != nil {
		currentVersion = info.CapabilityProfile.ServerVersion.GitVersion
	}
	versionChanged := currentVersion != "" && previousVersion != "" && currentVersion != previousVersion

	updateFn := func(obj *v1.Cluster) {
		state := v1.ClusterNormal
		obj.Status.State = &state
		obj.Status.Reason = fmt.Sprintf("receive heartbeat from cluster %s", s.Cluster)
		obj.Status.LastHeartbeat = &metav1.Time{Time: s.LastHeartbeat}
		if info.CapabilityProfile != nil {
			obj.Status.CapabilityProfile = info.CapabilityProfile
		}
	}

	err = utils.UpdateClusterStatus(ctx, s.client, cluster, updateFn)
	if err != nil {
		clog.Error(err.Error())
		return
	}

	// Do it after the status is durable: a cache invalidated before a save
	// that fails leaves the two out of order until the next beat.
	if versionChanged {
		clog.Info("cluster %v kubernetes version changed %v -> %v, invalidating the version converter cache",
			s.Cluster, previousVersion, currentVersion)
		if VersionChangeHook != nil {
			VersionChangeHook(s.Cluster)
		}
	}

	s.clusterState = v1.ClusterNormal
}

// illWarden do callback when warden ill
func (s *Scout) illWarden(ctx context.Context) {
	cluster := &v1.Cluster{}
	err := s.client.Get(ctx, types.NamespacedName{Name: s.Cluster}, cluster)
	if err != nil {
		clog.Error(err.Error())
		return
	}

	if cluster.Status.LastHeartbeat != nil {
		s.LastHeartbeat = cluster.Status.LastHeartbeat.Time
	}

	if !isDisconnected(cluster, s.WaitTimeoutSeconds) {
		// going here means cluster heartbeat is normal

		if s.clusterState != v1.ClusterNormal {
			clog.Info("cluster %v connected", cluster.Name)
		}

		s.clusterState = v1.ClusterNormal
		return
	}

	if s.clusterState != v1.ClusterAbnormal {
		reason := fmt.Sprintf("cluster %s disconnected", s.Cluster)

		updateFn := func(obj *v1.Cluster) {
			state := v1.ClusterAbnormal
			obj.Status.State = &state
			obj.Status.Reason = reason
		}

		clog.Warn("%v, last heartbeat: %v, next check %s", reason, cluster.Status.LastHeartbeat, s.nextCheck(time.Now()))

		err := utils.UpdateClusterStatus(ctx, s.client, cluster, updateFn)
		if err != nil {
			clog.Error(err.Error())
		}
	}

	s.clusterState = v1.ClusterAbnormal
}

// isDisconnected determines the health of the cluster
// todo: consider use release do that
func isDisconnected(cluster *v1.Cluster, waitTimeoutSecond int) bool {
	state := ""
	if cluster.Status.State != nil {
		state = string(*cluster.Status.State)
	}
	clog.Debug("cluster %v, status: %v, time now: %v", cluster.Name, state, time.Now().String())

	// has no LastHeartbeat return directly
	if cluster.Status.LastHeartbeat == nil {
		return true
	}

	// if sub time less than timeout setting, we consider the cluster is healthy
	v := time.Now().Sub(cluster.Status.LastHeartbeat.Time)
	if v.Milliseconds() < (time.Duration(waitTimeoutSecond) * time.Second).Milliseconds() {
		return false
	}

	return true
}

func (s *Scout) nextCheck(from time.Time) string {
	return from.Add(time.Duration(s.WaitTimeoutSeconds) * time.Second).UTC().Format(time.RFC3339)
}
