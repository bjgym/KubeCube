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
			Usage:       "Run on a member cluster instead of the pivot.",
			Value:       true,
			Destination: &WardenOpts.GenericWardenOpts.InMemberCluster,
		},
		&cli.BoolFlag{
			Name:        "is-cluster-writable",
			Usage:       "Report member writability. Does not expand --access-scope.",
			Value:       true,
			Destination: &WardenOpts.GenericWardenOpts.IsWritable,
		},
		&cli.StringFlag{
			Name:        "local-cluster-kubeconfig",
			Usage:       "Local member kubeconfig path.",
			Destination: &WardenOpts.GenericWardenOpts.LocalClusterKubeConfig,
		},
		&cli.StringFlag{
			Name:        "pivot-cluster-kubeconfig",
			Usage:       "Pivot kubeconfig for cluster registration and synchronization.",
			Destination: &WardenOpts.GenericWardenOpts.PivotClusterKubeConfig,
		},
		&cli.StringFlag{
			Name:        "cluster",
			Usage:       "Exact cluster name on the pivot.",
			Destination: &WardenOpts.GenericWardenOpts.Cluster,
		},
		// AccessScope selects what this warden manages: "cluster" (the
		// default, and every deployment before namespace-grain membership)
		// runs the full member; "namespace" runs heartbeat and
		// capability collection only. See warden.Config.AccessScope.
		&cli.StringFlag{
			Name:        "access-scope",
			Usage:       "cluster runs controllers and webhooks. namespace reports heartbeat and capabilities only. The pivot owns registration.",
			Value:       warden.ClusterScopeValue,
			Destination: &WardenOpts.GenericWardenOpts.AccessScope,
		},
		&cli.StringFlag{
			Name:        "klog-level",
			Usage:       "Kubernetes client verbosity, independent of application logs.",
			Value:       "3",
			Destination: &WardenOpts.GenericWardenOpts.KlogLevel,
		},

		// api server
		&cli.StringFlag{
			Name:        "addr",
			Usage:       "Listen address for the warden API.",
			Value:       "0.0.0.0",
			Destination: &WardenOpts.GenericWardenOpts.Addr,
		},
		&cli.IntFlag{
			Name:        "port",
			Usage:       "Warden API port.",
			Value:       7443,
			Destination: &WardenOpts.GenericWardenOpts.Port,
		},
		&cli.StringFlag{
			Name:        "tls-cert",
			Usage:       "TLS serving certificate file (pair with --tls-key).",
			Destination: &WardenOpts.GenericWardenOpts.TlsCert,
		},
		&cli.StringFlag{
			Name:        "tls-key",
			Usage:       "TLS serving private key file.",
			Destination: &WardenOpts.GenericWardenOpts.TlsKey,
		},

		// reporter
		&cli.StringFlag{
			Name:        "pivot-cube-host",
			Usage:       "Pivot API host:port for heartbeat reports.",
			Destination: &WardenOpts.GenericWardenOpts.PivotCubeHost,
		},
		&cli.IntFlag{
			Name:        "period-second",
			Usage:       "Heartbeat report interval in seconds.",
			Value:       3,
			Destination: &WardenOpts.GenericWardenOpts.PeriodSecond,
		},
		&cli.IntFlag{
			Name:        "wait-second",
			Usage:       "Seconds to wait for the member readiness check.",
			Value:       7,
			Destination: &WardenOpts.GenericWardenOpts.WaitSecond,
		},

		// local manager
		&cli.BoolFlag{
			Name:        "leader-elect",
			Usage:       "Elect a controller manager leader among replicas.",
			Value:       false,
			Destination: &WardenOpts.GenericWardenOpts.LeaderElect,
		},
		&cli.StringFlag{
			Name:        "webhook-cert",
			Usage:       "Admission webhook certificate directory.",
			Value:       "/etc/tls",
			Destination: &WardenOpts.GenericWardenOpts.WebhookCert,
		},
		&cli.IntFlag{
			Name:        "webhook-server-port",
			Usage:       "HTTPS admission webhook port.",
			Value:       8443,
			Destination: &WardenOpts.GenericWardenOpts.WebhookServerPort,
		},
		&cli.BoolFlag{
			Name:        "allow-privileged",
			Usage:       "Allow privileged workloads.",
			Value:       true,
			Destination: &WardenOpts.GenericWardenOpts.AllowPrivileged,
		},
		&cli.StringFlag{
			Name:        "enable-controllers",
			Usage:       "Controllers separated by semicolons. Use '*' for all or '*;-name' to exclude one.",
			Value:       "*",
			Destination: &WardenOpts.GenericWardenOpts.EnableControllers,
		},

		// rotate flags
		&cli.StringFlag{
			Name:        "log-file",
			Usage:       "Application log path.",
			Value:       "/etc/logs/warden.log",
			Destination: &WardenOpts.CubeLoggerOpts.LogFile,
		},
		&cli.IntFlag{
			Name:        "max-size",
			Usage:       "Maximum size per log file in MB.",
			Value:       1000,
			Destination: &WardenOpts.CubeLoggerOpts.MaxSize,
		},
		&cli.IntFlag{
			Name:        "max-backups",
			Usage:       "Rotated log files to retain.",
			Value:       7,
			Destination: &WardenOpts.CubeLoggerOpts.MaxBackups,
		},
		&cli.IntFlag{
			Name:        "max-age",
			Usage:       "Days to retain rotated logs.",
			Value:       1,
			Destination: &WardenOpts.CubeLoggerOpts.MaxAge,
		},
		&cli.BoolFlag{
			Name:        "compress",
			Usage:       "Compress rotated log files.",
			Value:       true,
			Destination: &WardenOpts.CubeLoggerOpts.Compress,
		},

		// logger flags
		&cli.StringFlag{
			Name:        "log-level",
			Usage:       "Warden application log threshold.",
			Value:       "info",
			Destination: &WardenOpts.CubeLoggerOpts.LogLevel,
		},
		&cli.BoolFlag{
			Name:        "json-encode",
			Usage:       "Write structured JSON log records.",
			Value:       false,
			Destination: &WardenOpts.CubeLoggerOpts.JsonEncode,
		},
		&cli.StringFlag{
			Name:        "stacktrace-level",
			Usage:       "Minimum application log severity for stack traces.",
			Value:       "error",
			Destination: &WardenOpts.CubeLoggerOpts.StacktraceLevel,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-namespace",
			Usage:       "Namespace containing the ingress TCP and UDP ConfigMaps.",
			Value:       "ingress-nginx",
			Destination: &WardenOpts.GenericWardenOpts.NginxNamespace,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-tcp-configmap",
			Usage:       "TCP port mapping ConfigMap in --ingress-nginx-namespace.",
			Value:       "tcp-services",
			Destination: &WardenOpts.GenericWardenOpts.NginxTcpServiceConfigMap,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-udp-configmap",
			Usage:       "UDP port mapping ConfigMap in --ingress-nginx-namespace.",
			Value:       "udp-services",
			Destination: &WardenOpts.GenericWardenOpts.NginxUdpServiceConfigMap,
		},
	}
)
