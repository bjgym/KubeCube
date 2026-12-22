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

package reporter

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/multicluster/scout"
	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
)

func readHeartbeat(t *testing.T, client *fake.Clientset, namespace, name string) scout.WardenInfo {
	t.Helper()
	cm, err := client.CoreV1().ConfigMaps(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get heartbeat configmap: %v", err)
	}
	raw, ok := cm.Data[namespacegrain.HeartbeatDataKey]
	if !ok {
		t.Fatalf("heartbeat configmap has no %q entry", namespacegrain.HeartbeatDataKey)
	}
	info := scout.WardenInfo{}
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		t.Fatalf("decode heartbeat: %v", err)
	}
	return info
}

// TestConfigMapHeartbeatWriterPublishesAndUpdates pins the namespace-grain
// heartbeat channel: the agent can create its ConfigMap with the Role's
// ConfigMap grant, a new beat replaces the payload, and the payload parses back
// to the same WardenInfo the scout consumes.
func TestConfigMapHeartbeatWriterPublishesAndUpdates(t *testing.T) {
	const namespace = "gym"
	client := fake.NewSimpleClientset()
	writer := newConfigMapHeartbeatWriter(client, namespace, namespacegrain.HeartbeatConfigMapName)

	firstAt := time.Unix(100, 0).UTC()
	first := scout.WardenInfo{
		Cluster:    "sit-98",
		ReportTime: firstAt,
		CapabilityProfile: &clusterv1.CapabilityProfile{
			ServerVersion: nil,
			Source:        "discovery",
		},
	}
	if err := writer.Write(context.Background(), first); err != nil {
		t.Fatalf("first heartbeat write: %v", err)
	}
	got := readHeartbeat(t, client, namespace, namespacegrain.HeartbeatConfigMapName)
	if got.Cluster != "sit-98" || !got.ReportTime.Equal(firstAt) {
		t.Fatalf("heartbeat did not round-trip: %+v", got)
	}
	if got.CapabilityProfile == nil || got.CapabilityProfile.Source != "discovery" {
		t.Fatalf("capability profile must ride the heartbeat; got %+v", got.CapabilityProfile)
	}

	second := first
	secondAt := firstAt.Add(3 * time.Second)
	second.ReportTime = secondAt
	if err := writer.Write(context.Background(), second); err != nil {
		t.Fatalf("second heartbeat write: %v", err)
	}
	got = readHeartbeat(t, client, namespace, namespacegrain.HeartbeatConfigMapName)
	if !got.ReportTime.Equal(secondAt) {
		t.Fatalf("a newer beat must replace the payload; got report time %v, want %v", got.ReportTime, secondAt)
	}
}

// TestReporterUsesConfigMapChannelInsteadOfHTTP proves the reporter's heartbeat
// choice is exclusive: with a ConfigMap writer configured it must not attempt
// the HTTP POST (which in the sit-98 network would fail every beat).
func TestReporterUsesConfigMapChannelInsteadOfHTTP(t *testing.T) {
	client := fake.NewSimpleClientset()
	r := &Reporter{
		Cluster:             "sit-98",
		PeriodSecond:        3,
		PivotCubeHost:       "https://192.0.2.1:30443",
		capabilityCollector: newTestCollector(fakeDiscovery("28")),
		heartbeatWriter:     newConfigMapHeartbeatWriter(client, "gym", namespacegrain.HeartbeatConfigMapName),
	}

	if !r.report() {
		t.Fatal("report with a healthy ConfigMap writer must succeed")
	}
	got := readHeartbeat(t, client, "gym", namespacegrain.HeartbeatConfigMapName)
	if got.Cluster != "sit-98" {
		t.Fatalf("heartbeat cluster = %q, want sit-98", got.Cluster)
	}
	if got.CapabilityProfile == nil || got.CapabilityProfile.ServerVersion == nil {
		t.Fatalf("capability profile should be collected and carried; got %+v", got.CapabilityProfile)
	}
}
