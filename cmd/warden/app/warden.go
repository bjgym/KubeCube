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
	"fmt"
	"github.com/kubecube-io/kubecube/cmd/warden/app/options"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/warden"

	"github.com/urfave/cli/v2"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/klog/v2"
	"k8s.io/sample-controller/pkg/signals"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

var (
	Start = func(c *cli.Context) error {
		if errs := options.WardenOpts.Validate(); len(errs) > 0 {
			return utilerrors.NewAggregate(errs)
		}

		if options.WardenOpts.GenericWardenOpts.PeriodSecond == 0 {
			return fmt.Errorf("--period-second must be positive")
		}
		if !options.WardenOpts.GenericWardenOpts.NamespaceScope() {
			if err := multicluster.InitializeLocalCluster(); err != nil {
				return err
			}
		}
		run(options.WardenOpts, signals.SetupSignalHandler())

		return nil
	}
)

func run(s *options.WardenOptions, stop <-chan struct{}) {
	// init cube logger first
	clog.InitCubeLoggerWithOpts(s.CubeLoggerOpts)

	c := s.GenericWardenOpts
	clog.Info("Warden cluster=%s writable=%t heartbeat every %ds", c.Cluster, c.IsWritable, c.PeriodSecond)
	if c.NamespaceScope() {
		clog.Info("Namespace scope: heartbeat and capabilities only. No self-registration, auth proxy, webhook, local or sync controllers.")
	} else {
		selected, _ := c.SelectedControllers()
		clog.Info("Cluster scope: selected controllers %v, HTTPS webhook %d, readiness timeout %ds", selected, c.WebhookServerPort, c.WaitSecond)
		clog.Info("Ingress --ingress-nginx-namespace=%s --ingress-nginx-tcp-configmap=%s --ingress-nginx-udp-configmap=%s", c.NginxNamespace, c.NginxTcpServiceConfigMap, c.NginxUdpServiceConfigMap)
	}

	// init setting klog level
	var klogLevel klog.Level
	if err := klogLevel.Set(s.GenericWardenOpts.KlogLevel); err != nil {
		clog.Fatal("klog level set failed: %v", err)
	}

	log.SetLogger(klog.NewKlogr())
	w := warden.NewWardenWithOpts(s.GenericWardenOpts)

	err := w.Initialize()
	if err != nil {
		clog.Fatal("warden initialized failed: %v", err)
	}

	w.Run(stop)
}
