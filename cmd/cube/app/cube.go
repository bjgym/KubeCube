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

package app

import (
	"github.com/kubecube-io/kubecube/cmd/cube/app/options"
	"github.com/kubecube-io/kubecube/cmd/cube/app/options/flags"
	"github.com/kubecube-io/kubecube/pkg/apiserver"
	_ "github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/resources/register"
	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/authentication/identityprovider/generic"
	"github.com/kubecube-io/kubecube/pkg/authentication/identityprovider/ldap"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers"
	"github.com/kubecube-io/kubecube/pkg/cube"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/international"
	"github.com/urfave/cli/v2"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/klog/v2"
	"k8s.io/sample-controller/pkg/signals"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

var (
	Before = func(c *cli.Context) error {
		auth := flags.CubeOpts.AuthMgrOpts
		auth.JwtConfig, auth.LdapConfig, auth.GenericConfig = jwt.Config, ldap.Config, generic.Config
		if c.Bool("use-config-file") || c.IsSet("config-file") {
			if err := flags.CubeOpts.Load(c.String("config-file")); err != nil {
				return err
			}
			jwt.Config, ldap.Config, generic.Config = auth.JwtConfig, auth.LdapConfig, auth.GenericConfig
		}
		return nil
	}

	Start = func(c *cli.Context) error {
		if errs := flags.CubeOpts.Validate(); len(errs) > 0 {
			return utilerrors.NewAggregate(errs)
		}

		if err := multicluster.InitializeLocalCluster(); err != nil {
			return err
		}
		run(flags.CubeOpts, signals.SetupSignalHandler())

		return nil
	}
)

func run(s *options.CubeOptions, stop <-chan struct{}) {
	// init cube logger first
	clog.InitCubeLoggerWithOpts(flags.CubeOpts.CubeLoggerOpts)

	a, mgr := s.APIServerOpts, s.CtrlMgrOpts
	if a.SecurePort != 0 {
		clog.Info("API https://%s:%d (--secure-port)", a.BindAddr, a.SecurePort)
	} else {
		clog.Info("API http://%s:%d (--insecure-port)", a.BindAddr, a.InsecurePort)
	}
	clog.Info("Diagnostics http://%s:%d/healthz and /log/level, Swagger=%t (--enable-swag for /swagger/index.html)", a.BindAddr, a.GenericPort, a.SwagEnable)
	selected, _ := controllers.Selected(mgr.EnableControllers)
	clog.Info("HTTPS webhook port %d, selected controllers %v, heartbeat initial delay %ds, timeout %ds", mgr.WebhookServerPort, selected, mgr.ScoutInitialDelaySeconds, mgr.ScoutWaitTimeoutSeconds)
	clog.Info("Ingress --ingress-nginx-namespace=%s --ingress-nginx-tcp-configmap=%s --ingress-nginx-udp-configmap=%s", a.NginxNamespace, a.NginxTcpServiceConfigMap, a.NginxUdpServiceConfigMap)

	// init setting klog level
	var klogLevel klog.Level
	if err := klogLevel.Set(flags.CubeOpts.GenericCubeOpts.KlogLevel); err != nil {
		clog.Fatal("klog level set failed: %v", err)
	}

	log.SetLogger(klog.NewKlogr())
	// initialize cube client set
	clients.InitCubeClientSetWithOpts(s.ClientMgrOpts)

	// initialize language managers
	m, err := international.InitGi18nManagers()
	if err != nil {
		clog.Fatal("cube initialized gi18n managers failed: %v", err)
	}
	s.APIServerOpts.Gi18nManagers = m

	c := cube.New(s.GenericCubeOpts)
	c.IntegrateWith("cube-controller-manager", ctrlmgr.NewCtrlMgrWithOpts(s.CtrlMgrOpts))
	c.IntegrateWith("cube-apiserver", apiserver.NewAPIServerWithOpts(s.APIServerOpts))

	err = c.Initialize()
	if err != nil {
		clog.Fatal("cube initialized failed: %v", err)
	}

	c.Run(stop)
}
