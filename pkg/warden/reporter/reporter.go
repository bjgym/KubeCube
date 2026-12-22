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
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/kubecube-io/kubecube/pkg/clog"
	multiclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/ctls"
)

var log clog.CubeLogger

const (
	// waitPeriod default wait timeout
	waitPeriod = 500 * time.Millisecond
)

// Reporter reports local cluster info to pivot cluster scout
type Reporter struct {
	// Cluster current cluster name
	Cluster string

	// IsMemberCluster indicate if current cluster is member cluster
	IsMemberCluster bool

	// IsWritable indicate if current cluster is writable
	IsWritable bool

	// PivotCubeHost the target warden to reporting
	PivotCubeHost string

	// PeriodSecond is interval time to reporting info
	PeriodSecond int

	// WaitSecond is readyz wait timeout
	WaitSecond int

	// SkipReadyWait tells the reporter to start reporting without waiting for
	// local components to register a readiness check. A namespace-grain warden
	// runs no local manager, webhook/auth server or sync manager, so nothing
	// would register such a check; its readiness is the reporter being up.
	SkipReadyWait bool

	// LocalClusterKubeConfig is used for register cluster
	LocalClusterKubeConfig string

	// HeartbeatConfigMapName, when non-empty, makes the reporter publish each
	// heartbeat into this ConfigMap in the Pod's own namespace instead of
	// posting it to PivotCubeHost. Namespace-grain members use it because the
	// submitted credential guarantees the pivot can reach the member, not the
	// member the pivot.
	HeartbeatConfigMapName string

	// heartbeatWriter is the resolved ConfigMap writer for
	// HeartbeatConfigMapName; nil for the HTTP heartbeat every cluster-grain
	// warden uses.
	heartbeatWriter *configMapHeartbeatWriter

	// PivotClient used to connect to pivot cluster k8s-apiserver
	PivotClient multiclient.Client

	// rawLocalKubeConfig is load from LocalClusterKubeConfig
	rawLocalKubeConfig []byte

	// pivotHealthy the pivot cluster healthy status
	pivotHealthy bool

	// capabilityCollector samples this cluster's discovery and answers the
	// profile each heartbeat carries. Nil when the local config could not be
	// turned into a discovery client, which turns collection off without
	// turning the heartbeat off.
	capabilityCollector *collector

	// http.Client used to reporting heartbeat
	*http.Client
}

func (r *Reporter) Initialize() error {
	log = clog.WithName("reporter")

	// todo:(vela) support tls
	r.Client = &http.Client{
		Transport: ctls.MakeInsecureTransport(),
		Timeout:   5 * time.Second,
	}

	b, err := os.ReadFile(r.LocalClusterKubeConfig)
	if err != nil {
		return err
	}

	r.rawLocalKubeConfig = b

	r.capabilityCollector = newCollector(b, DefaultCollectEvery)

	if r.HeartbeatConfigMapName != "" {
		writer, err := newInClusterHeartbeatWriter(r.HeartbeatConfigMapName)
		if err != nil {
			return err
		}
		r.heartbeatWriter = writer
	}

	return nil
}

// Run of reporter will block the goroutine util received stop signal
func (r *Reporter) Run(stop <-chan struct{}) {
	if r.SkipReadyWait {
		log.Info("namespace-grain warden: no local components to wait for")
	} else {
		err := r.waitForReady()
		if err != nil {
			log.Fatal("warden start failed: %v", err)
		}
		log.Info("all components ready, try to connect with pivot cluster")
	}

	// A namespace-grain member is created on the pivot by the push onboarding
	// path; its warden must not try to create the record again, and it does not
	// receive a pivot credential at all (one in the managed namespace would be
	// readable by the namespace owner). Heartbeats are the unauthenticated
	// outbound channel and do not need the pivot client.
	if r.PivotClient == nil {
		log.Info("warden runs without a pivot client; cluster %v is registered by the pivot, skipping self-registration", r.Cluster)
	} else {
		err := r.registerIfNeed(context.Background())
		if err != nil {
			log.Fatal("warden registerIfNeed failed: %v", err)
		}
		log.Info("ensure cluster %v in control plane success", r.Cluster)
	}

	r.reporting(stop)
}

// waitForReady wait all components of warden ready
func (r *Reporter) waitForReady() error {
	counts := len(checkFuncs)
	if counts < 1 {
		return fmt.Errorf("less 1 components to check ready")
	}

	// wait all components ready in specified time
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.WaitSecond)*time.Second)
	defer cancel()

	readyzCh := make(chan struct{})

	for _, fn := range checkFuncs {
		go readyzCheck(ctx, readyzCh, fn)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-readyzCh:
			counts--
			if counts < 1 {
				return nil
			}
		}
	}
}
