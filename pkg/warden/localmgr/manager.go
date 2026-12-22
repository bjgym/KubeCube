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

package localmgr

import (
	"context"
	"fmt"
	"net/http"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"

	"github.com/kubecube-io/kubecube/pkg/apis"
	"github.com/kubecube-io/kubecube/pkg/clog"
	multiclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/utils/exit"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/service"
	"github.com/kubecube-io/kubecube/pkg/warden/reporter"
)

const healthProbeAddr = "0.0.0.0:9778"

var (
	log clog.CubeLogger

	scheme = runtime.NewScheme()
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(apis.AddToScheme(scheme))
	utilruntime.Must(apiextensionsv1.AddToScheme(scheme))
}

// LocalManager is used to list and watch the resource of local
// cluster, also has the way to register webhook
type LocalManager struct {
	AllowPrivileged   bool
	LeaderElect       bool
	WebhookCert       string
	WebhookServerPort int
	IsMemberCluster   bool
	Cluster           string
	PivotClient       multiclient.Client
	EnableControllers string

	NginxNamespace           string
	NginxTcpServiceConfigMap string
	NginxUdpServiceConfigMap string
	ctrl.Manager
	ServiceReconciler *service.Reconciler
}

func (m *LocalManager) Initialize() error {
	log = clog.WithName("localmgr")

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                  scheme,
		CertDir:                 m.WebhookCert,
		Port:                    m.WebhookServerPort,
		LeaderElection:          m.LeaderElect,
		LeaderElectionID:        "kube-cube-warden-local-manager",
		LeaderElectionNamespace: env.CubeNamespace(),
		HealthProbeBindAddress:  healthProbeAddr,
		MetricsBindAddress:      "0",
	})

	if err != nil {
		return err
	}

	m.Manager = mgr

	r, err := service.SetupWithManager(m.Manager, &service.NginxConfig{
		NginxNamespace:           m.NginxNamespace,
		NginxTcpServiceConfigMap: m.NginxTcpServiceConfigMap,
		NginxUdpServiceConfigMap: m.NginxUdpServiceConfigMap,
	})
	if err != nil {
		return err
	}
	m.ServiceReconciler = r

	err = setupControllersWithManager(m, m.EnableControllers)
	if err != nil {
		return err
	}

	setupWithWebhooks(m)
	err = m.Manager.AddReadyzCheck("readyz", healthz.Ping)
	if err != nil {
		return err
	}

	reporter.RegisterCheckFunc(m.readyzCheck)

	return nil
}

func (m *LocalManager) readyzCheck() bool {
	path := fmt.Sprintf("http://%s/readyz", healthProbeAddr)

	resp, err := http.Get(path)
	if err != nil {
		log.Debug("local controller manager not ready: %v", err)
		return false
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	log.Info("local controller manager ready")

	return true
}

func (m *LocalManager) Run(stop <-chan struct{}) {
	ctx := exit.SetupCtxWithStop(context.Background(), stop)
	err := m.ServiceReconciler.Start(ctx)
	if err != nil {
		log.Fatal("start service controller failed: %s", err)
	}
	err = m.Manager.Start(ctx)
	if err != nil {
		log.Fatal("start local controller manager failed: %s", err)
	}
}
