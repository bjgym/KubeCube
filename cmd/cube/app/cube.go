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
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr"
	"github.com/kubecube-io/kubecube/pkg/cube"
	"github.com/kubecube-io/kubecube/pkg/utils/international"
	"github.com/urfave/cli/v2"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/klog/v2"
	"k8s.io/sample-controller/pkg/signals"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

var (
	Before = func(c *cli.Context) error {
		if !c.Bool("useConfigFile") {
			return nil
		}

		var err error
		flags.CubeOpts, err = options.LoadConfigFromDisk()
		if err != nil {
			return err
		}

		return nil
	}

	Start = func(c *cli.Context) error {
		if errs := flags.CubeOpts.Validate(); len(errs) > 0 {
			return utilerrors.NewAggregate(errs)
		}

		run(flags.CubeOpts, signals.SetupSignalHandler())

		return nil
	}
)

func run(s *options.CubeOptions, stop <-chan struct{}) {
	// init cube logger first
	clog.InitCubeLoggerWithOpts(flags.CubeOpts.CubeLoggerOpts)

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
