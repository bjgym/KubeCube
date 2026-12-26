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

package flags

import "github.com/urfave/cli/v2"

// controller manager flags
func init() {
	Flags = append(Flags, []cli.Flag{
		&cli.BoolFlag{
			Name:        "leader-elect",
			Usage:       "Elect a controller manager leader among replicas.",
			Value:       false,
			Destination: &CubeOpts.CtrlMgrOpts.LeaderElect,
		},
		&cli.StringFlag{
			Name:        "webhook-cert",
			Usage:       "Admission webhook certificate directory.",
			Destination: &CubeOpts.CtrlMgrOpts.WebhookCert,
		},
		&cli.IntFlag{
			Name:        "webhook-server-port",
			Usage:       "HTTPS admission webhook port.",
			Destination: &CubeOpts.CtrlMgrOpts.WebhookServerPort,
		},
		&cli.BoolFlag{
			Name:        "allow-privileged",
			Usage:       "Allow privileged workloads.",
			Destination: &CubeOpts.CtrlMgrOpts.AllowPrivileged,
		},
		&cli.StringFlag{
			Name:        "enable-controllers",
			Usage:       "Controllers separated by semicolons. Use '*' for all or '*;-name' to exclude one.",
			Value:       "*",
			Destination: &CubeOpts.CtrlMgrOpts.EnableControllers,
		},
		&cli.IntFlag{
			Name:        "scout-wait-timeout-seconds",
			Usage:       "Heartbeat check interval and timeout in seconds.",
			Destination: &CubeOpts.CtrlMgrOpts.ScoutWaitTimeoutSeconds,
			Value:       20,
		},
		&cli.IntFlag{
			Name:        "scout-initial-delay-seconds",
			Usage:       "Seconds before the pivot starts checking member heartbeats.",
			Destination: &CubeOpts.CtrlMgrOpts.ScoutInitialDelaySeconds,
			Value:       10,
		},
	}...)
}
