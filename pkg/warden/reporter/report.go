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
	"bytes"
	"context"
	"net/http"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/json"
	"k8s.io/apimachinery/pkg/util/wait"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster/scout"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
)

// reporting do real report loop
func (r *Reporter) reporting(stop <-chan struct{}) {
	ticker := time.NewTicker(time.Duration(r.PeriodSecond) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			healthy := r.report()
			if r.heartbeatWriter == nil {
				if healthy {
					r.healPivotCluster()
				} else {
					r.illPivotCluster()
				}
			}
		case <-stop:
			return
		}
	}
}

// registerIfNeed register current cluster to pivot cluster if need
func (r *Reporter) registerIfNeed(ctx context.Context) error {
	// todo: remove it when we dont need KubernetesAPIEndpoint anymore
	cfg, err := kubeconfig.LoadKubeConfigFromBytes(r.rawLocalKubeConfig)
	if err != nil {
		return err
	}

	clog.Info("pivot kubecube address is %v", r.PivotCubeHost)

	return wait.PollUntilContextTimeout(ctx, 3*time.Second, 15*time.Second, false, func(ctx context.Context) (done bool, err error) {
		cluster := &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: r.Cluster},
			Spec: clusterv1.ClusterSpec{
				KubeConfig:            r.rawLocalKubeConfig,
				IsMemberCluster:       r.IsMemberCluster,
				IsWritable:            r.IsWritable,
				KubernetesAPIEndpoint: cfg.Host,
			},
		}

		// This is where self-registration actually happens, and it is not the
		// pivot's HTTP API: the warden holds a credential for the pivot's
		// apiserver and creates the Cluster object there, so no endpoint receives
		// the registration. The mode is stamped here because there is nowhere
		// else that sees it — the pivot only ever sees an object appear.
		//
		// The pivot's own warden runs this same code with inMemberCluster=false.
		// It is not a member that joined, it is the control plane, so it gets no
		// mode: marking it `register` would tell a reader the platform holds a
		// limited token for its own cluster, which is not true.
		if r.IsMemberCluster {
			if cluster.Annotations == nil {
				cluster.Annotations = make(map[string]string)
			}
			cluster.Annotations[constants.CubeOnboardAnnotation] = constants.OnboardByRegister
		}

		err = r.PivotClient.Direct().Create(ctx, cluster)
		if err != nil {
			if errors.IsAlreadyExists(err) {
				log.Debug("cluster cr %v is already exist", cluster.Name)
				return true, nil
			}
			log.Warn("create cluster %v failed: %v", err)
			return false, nil
		}
		return true, nil
	})
}

func (r *Reporter) report() bool {
	w := scout.WardenInfo{Cluster: r.Cluster, ReportTime: time.Now()}

	// The capability profile rides on the same beat: the heartbeat already
	// proves the warden is alive, and the profile needs the same outbound
	// channel. A nil profile means collection is off or this cluster has
	// never answered discovery — the heartbeat itself stays valid.
	if r.capabilityCollector != nil {
		if p := r.capabilityCollector.profile(); p != nil {
			w.CapabilityProfile = p
		}
	}

	// A namespace-grain warden publishes the same WardenInfo into its
	// namespace; the pivot pulls it with the submitted credential. This is the
	// channel that works when the member has no route to the pivot's API.
	if r.heartbeatWriter != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.heartbeatWriter.Write(ctx, w); err != nil {
			log.Warn("publish namespace-grain heartbeat failed: %v", err)
			return false
		}
		return true
	}

	resp, err := r.do(w)
	if err != nil {
		log.Debug("warden report failed: %v", err)
		return false
	}

	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Debug("kubecube is unhealthy with resp code: %v", resp.StatusCode)
		return false
	}

	return true
}

func (r *Reporter) do(info scout.WardenInfo) (*http.Response, error) {
	data, err := json.Marshal(info)
	if err != nil {
		return nil, err
	}

	reader := bytes.NewReader(data)

	url := r.PivotCubeHost
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		// default, use https as scheme
		url = "https://" + url
	}
	if !strings.HasSuffix(url, "/") {
		url = url + "/"
	}

	url = url + "api/v1/cube/scout/heartbeat"

	resp, err := r.Client.Post(url, "application/json", reader)
	if err != nil {
		return nil, err
	}

	_ = resp.Body.Close()

	return resp, nil
}

// illPivotCluster logs when pivot cluster ill
func (r *Reporter) illPivotCluster() {
	if r.pivotHealthy {
		log.Info("disconnect with pivot cluster")
	}
	r.pivotHealthy = false
}

// healPivotCluster logs when reconnected
func (r *Reporter) healPivotCluster() {
	if !r.pivotHealthy {
		log.Info("connected with pivot cluster")
	}
	r.pivotHealthy = true
}
