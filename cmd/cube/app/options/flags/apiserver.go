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

// api-server flags
func init() {
	Flags = append(Flags, []cli.Flag{
		// Server flags
		&cli.StringFlag{
			Name:        "bind-addr",
			Usage:       "Listen address shared by the API and diagnostics listeners.",
			Value:       "0.0.0.0",
			Destination: &CubeOpts.APIServerOpts.BindAddr,
		},
		&cli.IntFlag{
			Name:        "insecure-port",
			Usage:       "HTTP API port used when --secure-port=0.",
			Destination: &CubeOpts.APIServerOpts.InsecurePort,
		},
		&cli.IntFlag{
			Name:        "secure-port",
			Usage:       "HTTPS API port. Set to 0 to use --insecure-port.",
			Value:       7443,
			Destination: &CubeOpts.APIServerOpts.SecurePort,
		},
		&cli.IntFlag{
			Name:        "generic-port",
			Usage:       "HTTP diagnostics port for /healthz, /log/level and optional Swagger.",
			Value:       7777,
			Destination: &CubeOpts.APIServerOpts.GenericPort,
		},
		&cli.BoolFlag{
			Name:        "enable-swag",
			Usage:       "Serve /swagger/index.html on --generic-port.",
			Value:       false,
			Destination: &CubeOpts.APIServerOpts.SwagEnable,
		},
		&cli.StringFlag{
			Name:        "tls-cert",
			Usage:       "TLS serving certificate file (pair with --tls-key).",
			Destination: &CubeOpts.APIServerOpts.TlsCert,
		},
		&cli.StringFlag{
			Name:        "tls-key",
			Usage:       "TLS serving private key file.",
			Destination: &CubeOpts.APIServerOpts.TlsKey,
		},
		&cli.StringFlag{
			Name:        "ca-cert",
			Usage:       "CA certificate file.",
			Destination: &CubeOpts.APIServerOpts.CaCert,
		},
		&cli.StringFlag{
			Name:        "ca-key",
			Usage:       "CA private key file.",
			Destination: &CubeOpts.APIServerOpts.CaKey,
		},
		// todo(weilaaa): move this flag to suitable place
		&cli.BoolFlag{
			Name:        "enable-version-conversion",
			Usage:       "Translate supported Kubernetes API versions for member requests.",
			Value:       false,
			Destination: &CubeOpts.APIServerOpts.EnableVersionConversion,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-namespace",
			Usage:       "Namespace containing the ingress TCP and UDP ConfigMaps.",
			Value:       "ingress-nginx",
			Destination: &CubeOpts.APIServerOpts.NginxNamespace,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-tcp-configmap",
			Usage:       "TCP port mapping ConfigMap in --ingress-nginx-namespace.",
			Value:       "tcp-services",
			Destination: &CubeOpts.APIServerOpts.NginxTcpServiceConfigMap,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-udp-configmap",
			Usage:       "UDP port mapping ConfigMap in --ingress-nginx-namespace.",
			Value:       "udp-services",
			Destination: &CubeOpts.APIServerOpts.NginxUdpServiceConfigMap,
		},
	}...)
}
