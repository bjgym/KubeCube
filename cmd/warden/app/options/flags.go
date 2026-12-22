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

package options

import (
	"github.com/kubecube-io/kubecube/pkg/warden"
	"github.com/urfave/cli/v2"
)

var (
	WardenOpts = NewWardenOptions()

	Flags = []cli.Flag{
		// generic
		&cli.BoolFlag{
			Name:        "in-member-cluster",
			Value:       true,
			Destination: &WardenOpts.GenericWardenOpts.InMemberCluster,
		},
		&cli.BoolFlag{
			Name:        "is-cluster-writable",
			Value:       true,
			Destination: &WardenOpts.GenericWardenOpts.IsWritable,
		},
		&cli.StringFlag{
			Name:        "local-cluster-kubeconfig",
			Destination: &WardenOpts.GenericWardenOpts.LocalClusterKubeConfig,
		},
		&cli.StringFlag{
			Name:        "pivot-cluster-kubeconfig",
			Destination: &WardenOpts.GenericWardenOpts.PivotClusterKubeConfig,
		},
		&cli.StringFlag{
			Name:        "cluster",
			Destination: &WardenOpts.GenericWardenOpts.Cluster,
		},
		// AccessScope selects what this warden manages: "cluster" (the
		// default, and every deployment before namespace-grain membership)
		// runs the full member; "namespace" runs registration, heartbeat and
		// capability collection only. See warden.Config.AccessScope.
		&cli.StringFlag{
			Name:        "access-scope",
			Value:       warden.ClusterScopeValue,
			Destination: &WardenOpts.GenericWardenOpts.AccessScope,
		},
		&cli.StringFlag{
			Name:        "klog-level",
			Value:       "3",
			Destination: &WardenOpts.GenericWardenOpts.KlogLevel,
		},

		// api server
		&cli.StringFlag{
			Name:        "addr",
			Value:       "0.0.0.0",
			Destination: &WardenOpts.GenericWardenOpts.Addr,
		},
		&cli.IntFlag{
			Name:        "port",
			Value:       7443,
			Destination: &WardenOpts.GenericWardenOpts.Port,
		},
		&cli.StringFlag{
			Name:        "tls-cert",
			Destination: &WardenOpts.GenericWardenOpts.TlsCert,
		},
		&cli.StringFlag{
			Name:        "tls-key",
			Destination: &WardenOpts.GenericWardenOpts.TlsKey,
		},

		// reporter
		&cli.StringFlag{
			Name:        "pivot-cube-host",
			Destination: &WardenOpts.GenericWardenOpts.PivotCubeHost,
		},
		&cli.IntFlag{
			Name:        "period-second",
			Value:       3,
			Destination: &WardenOpts.GenericWardenOpts.PeriodSecond,
		},
		&cli.IntFlag{
			Name:        "wait-second",
			Value:       7,
			Destination: &WardenOpts.GenericWardenOpts.WaitSecond,
		},

		// local manager
		&cli.BoolFlag{
			Name:        "leader-elect",
			Value:       false,
			Destination: &WardenOpts.GenericWardenOpts.LeaderElect,
		},
		&cli.StringFlag{
			Name:        "webhook-cert",
			Value:       "/etc/tls",
			Destination: &WardenOpts.GenericWardenOpts.WebhookCert,
		},
		&cli.IntFlag{
			Name:        "webhook-server-port",
			Value:       8443,
			Destination: &WardenOpts.GenericWardenOpts.WebhookServerPort,
		},
		&cli.BoolFlag{
			Name:        "allow-privileged",
			Value:       true,
			Destination: &WardenOpts.GenericWardenOpts.AllowPrivileged,
		},
		&cli.StringFlag{
			Name:        "enable-controllers",
			Value:       "*",
			Destination: &WardenOpts.GenericWardenOpts.EnableControllers,
		},

		// rotate flags
		&cli.StringFlag{
			Name:        "log-file",
			Value:       "/etc/logs/warden.log",
			Destination: &WardenOpts.CubeLoggerOpts.LogFile,
		},
		&cli.IntFlag{
			Name:        "max-size",
			Value:       1000,
			Destination: &WardenOpts.CubeLoggerOpts.MaxSize,
		},
		&cli.IntFlag{
			Name:        "max-backups",
			Value:       7,
			Destination: &WardenOpts.CubeLoggerOpts.MaxBackups,
		},
		&cli.IntFlag{
			Name:        "max-age",
			Value:       1,
			Destination: &WardenOpts.CubeLoggerOpts.MaxAge,
		},
		&cli.BoolFlag{
			Name:        "compress",
			Value:       true,
			Destination: &WardenOpts.CubeLoggerOpts.Compress,
		},

		// logger flags
		&cli.StringFlag{
			Name:        "log-level",
			Value:       "info",
			Destination: &WardenOpts.CubeLoggerOpts.LogLevel,
		},
		&cli.BoolFlag{
			Name:        "json-encode",
			Value:       false,
			Destination: &WardenOpts.CubeLoggerOpts.JsonEncode,
		},
		&cli.StringFlag{
			Name:        "stacktrace-level",
			Value:       "error",
			Destination: &WardenOpts.CubeLoggerOpts.StacktraceLevel,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-namespace",
			Value:       "ingress-nginx",
			Destination: &WardenOpts.GenericWardenOpts.NginxNamespace,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-tcp-configmap",
			Value:       "tcp-services",
			Destination: &WardenOpts.GenericWardenOpts.NginxTcpServiceConfigMap,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-udp-configmap",
			Value:       "udp-services",
			Destination: &WardenOpts.GenericWardenOpts.NginxUdpServiceConfigMap,
		},
	}
)
