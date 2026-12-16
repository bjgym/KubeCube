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

package multicluster

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/multicluster/scout"
	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
)

func namespaceGrainScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatalf("scheme: %v", err)
	}
	if err := clusterv1.AddToScheme(s); err != nil {
		t.Fatalf("cluster scheme: %v", err)
	}
	return s
}

func heartbeatConfigMap(t *testing.T, info scout.WardenInfo) *corev1.ConfigMap {
	t.Helper()
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: namespacegrain.HeartbeatConfigMapName, Namespace: "gym"},
		Data:       map[string]string{namespacegrain.HeartbeatDataKey: string(raw)},
	}
}

// TestConfigureNamespaceGrainScoutPullsHeartbeatConfigMap covers the transport
// that lets a member without a route to the pivot stay healthy: the scout reads
// the ConfigMap the agent wrote, measures liveness on the pivot's clock and
// refreshes only when the payload changes.
func TestConfigureNamespaceGrainScoutPullsHeartbeatConfigMap(t *testing.T) {
	scheme := namespaceGrainScheme(t)
	oldMemberTime := time.Unix(10, 0).UTC()
	cm := heartbeatConfigMap(t, scout.WardenInfo{
		Cluster:           "sit-98",
		ReportTime:        oldMemberTime,
		CapabilityProfile: &clusterv1.CapabilityProfile{Source: "discovery"},
	})
	member := fake.NewFakeClients(&fake.Options{Scheme: scheme, Objs: []client.Object{cm}})
	local := fake.NewFakeClients(&fake.Options{Scheme: scheme})

	internal := &InternalCluster{
		Name:   "sit-98",
		Client: member,
		Scout:  scout.NewScout("sit-98", 1, 1, local.Direct(), make(chan struct{})),
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "sit-98"},
			Spec: clusterv1.ClusterSpec{
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: "gym",
			},
		},
	}
	configureNamespaceGrainScout(internal, *internal.RawCluster)
	if internal.Scout.PullHeartbeat == nil {
		t.Fatal("namespace-grain scout must pull the heartbeat ConfigMap")
	}

	first, err := internal.Scout.PullHeartbeat(context.Background())
	if err != nil {
		t.Fatalf("pull heartbeat: %v", err)
	}
	if first.Cluster != "sit-98" {
		t.Fatalf("cluster = %q, want sit-98", first.Cluster)
	}
	if first.CapabilityProfile == nil || first.CapabilityProfile.Source != "discovery" {
		t.Fatalf("capability profile must survive the ConfigMap transport; got %+v", first.CapabilityProfile)
	}
	if first.ReportTime.Equal(oldMemberTime) {
		t.Fatal("pull must stamp pivot arrival time, not trust the member's clock")
	}

	// The same payload is not a new beat.
	second, err := internal.Scout.PullHeartbeat(context.Background())
	if err != nil {
		t.Fatalf("second pull: %v", err)
	}
	if !second.ReportTime.Equal(first.ReportTime) {
		t.Fatalf("an unchanged payload must not refresh liveness: %v then %v", first.ReportTime, second.ReportTime)
	}

	// A new payload is a new beat.
	next := heartbeatConfigMap(t, scout.WardenInfo{Cluster: "sit-98", ReportTime: time.Unix(20, 0).UTC()})
	fresh := &corev1.ConfigMap{}
	if err := member.Direct().Get(context.Background(), client.ObjectKeyFromObject(next), fresh); err != nil {
		t.Fatalf("read heartbeat ConfigMap: %v", err)
	}
	fresh.Data = next.Data
	if err := member.Direct().Update(context.Background(), fresh); err != nil {
		t.Fatalf("update heartbeat ConfigMap: %v", err)
	}
	third, err := internal.Scout.PullHeartbeat(context.Background())
	if err != nil {
		t.Fatalf("third pull: %v", err)
	}
	if !third.ReportTime.After(first.ReportTime) {
		t.Fatalf("a changed payload must advance lastSeen: %v then %v", first.ReportTime, third.ReportTime)
	}

	// Removing the ConfigMap is a pull failure, which the scout turns into an
	// absent heartbeat and eventually an abnormal cluster.
	if err := member.Direct().Delete(context.Background(), next); err != nil {
		t.Fatalf("delete heartbeat ConfigMap: %v", err)
	}
	if _, err := internal.Scout.PullHeartbeat(context.Background()); err == nil {
		t.Fatal("a missing heartbeat ConfigMap must not be treated as a heartbeat")
	}
}

func TestConfigureNamespaceGrainScoutLeavesClusterGrainAlone(t *testing.T) {
	scheme := namespaceGrainScheme(t)
	member := fake.NewFakeClients(&fake.Options{Scheme: scheme})
	local := fake.NewFakeClients(&fake.Options{Scheme: scheme})
	internal := &InternalCluster{
		Name:   "member-cluster",
		Client: member,
		Scout:  scout.NewScout("member-cluster", 1, 1, local.Direct(), make(chan struct{})),
	}
	configureNamespaceGrainScout(internal, clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: "member-cluster"},
		Spec:       clusterv1.ClusterSpec{AccessScope: clusterv1.ClusterScope},
	})
	if internal.Scout.PullHeartbeat != nil {
		t.Fatal("cluster-grain scout must keep using the HTTP heartbeat")
	}
}
