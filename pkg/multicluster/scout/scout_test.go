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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
)

func scoutTestClient(t *testing.T, name string) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	if err := clusterv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cluster scheme: %v", err)
	}
	state := clusterv1.ClusterProcessing
	cluster := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     clusterv1.ClusterStatus{State: &state},
	}
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&clusterv1.Cluster{}).
		WithObjects(cluster).
		Build()
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestPullHeartbeatRequiresFreshReportTime(t *testing.T) {
	ctx := context.Background()
	s := NewScout("sit-98", 1, 1, nil, make(chan struct{}))

	s.PullHeartbeat = func(context.Context) (*WardenInfo, error) {
		return &WardenInfo{Cluster: "sit-98", ReportTime: time.Now()}, nil
	}
	if info, ok := s.pullHeartbeat(ctx); !ok || info == nil {
		t.Fatal("fresh pull must be accepted")
	}

	s.PullHeartbeat = func(context.Context) (*WardenInfo, error) {
		return &WardenInfo{Cluster: "sit-98", ReportTime: time.Now().Add(-5 * time.Second)}, nil
	}
	if _, ok := s.pullHeartbeat(ctx); ok {
		t.Fatal("a heartbeat older than the wait timeout must not count as fresh")
	}

	s.PullHeartbeat = func(context.Context) (*WardenInfo, error) {
		return &WardenInfo{Cluster: "sit-98"}, nil
	}
	if _, ok := s.pullHeartbeat(ctx); ok {
		t.Fatal("a heartbeat with no report time cannot prove liveness")
	}

	s.PullHeartbeat = func(context.Context) (*WardenInfo, error) {
		return nil, fmt.Errorf("configmap read failed")
	}
	if _, ok := s.pullHeartbeat(ctx); ok {
		t.Fatal("a failed pull must not count as a heartbeat")
	}
}

// TestCollectPullHeartbeatTurnsNormalThenAbnormal drives the scout through the
// same Collect path the controller starts. A fresh pulled heartbeat must make
// the cluster normal (and stamp LastHeartbeat), and once the source goes stale
// the next tick must mark it abnormal. This is the live sit-98 path: the
// member cannot POST to the pivot, so the pivot pulls the namespace ConfigMap.
func TestCollectPullHeartbeatTurnsNormalThenAbnormal(t *testing.T) {
	const name = "sit-98"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli := scoutTestClient(t, name)

	var mu sync.Mutex
	fresh := true
	s := NewScout(name, 1, 1, cli, make(chan struct{}))
	s.PullHeartbeat = func(context.Context) (*WardenInfo, error) {
		mu.Lock()
		defer mu.Unlock()
		at := time.Now()
		if !fresh {
			at = at.Add(-5 * time.Second)
		}
		return &WardenInfo{Cluster: name, ReportTime: at}, nil
	}

	go s.Collect(ctx)

	stateOf := func() (clusterv1.ClusterState, *metav1.Time) {
		c := &clusterv1.Cluster{}
		if err := cli.Get(ctx, types.NamespacedName{Name: name}, c); err != nil {
			return "", nil
		}
		if c.Status.State == nil {
			return "", c.Status.LastHeartbeat
		}
		return *c.Status.State, c.Status.LastHeartbeat
	}

	waitFor(t, "cluster normal after a fresh pull", 6*time.Second, func() bool {
		state, heartbeat := stateOf()
		return state == clusterv1.ClusterNormal && heartbeat != nil
	})

	mu.Lock()
	fresh = false
	mu.Unlock()

	waitFor(t, "cluster abnormal after heartbeats stop", 6*time.Second, func() bool {
		state, _ := stateOf()
		return state == clusterv1.ClusterAbnormal
	})
}

func TestInitialHeartbeatTimeoutAndRecovery(t *testing.T) {
	ctx := context.Background()
	client := scoutTestClient(t, "slow-member")
	scout := NewScout("slow-member", 10, 20, client, make(chan struct{}))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := scout.nextCheck(now); got != "2026-01-01T00:00:20Z" {
		t.Fatal(got)
	}
	for i := 0; i < 2; i++ {
		scout.illWarden(ctx)
	}
	cluster := &clusterv1.Cluster{}
	key := types.NamespacedName{Name: "slow-member"}
	if err := client.Get(ctx, key, cluster); err != nil {
		t.Fatal(err)
	}
	if cluster.Status.State == nil || *cluster.Status.State != clusterv1.ClusterAbnormal {
		t.Fatal("first missing heartbeat not surfaced")
	}
	scout.healthWardenAt(ctx, WardenInfo{}, time.Now())
	if err := client.Get(ctx, key, cluster); err != nil {
		t.Fatal(err)
	}
	if cluster.Status.State == nil || *cluster.Status.State != clusterv1.ClusterNormal {
		t.Fatal("heartbeat failed to restore normal state")
	}
}
