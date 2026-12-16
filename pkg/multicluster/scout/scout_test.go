/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
