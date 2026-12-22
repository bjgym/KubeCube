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
			Value:       "0.0.0.0",
			Destination: &CubeOpts.APIServerOpts.BindAddr,
		},
		&cli.IntFlag{
			Name:        "insecure-port",
			Destination: &CubeOpts.APIServerOpts.InsecurePort,
		},
		&cli.IntFlag{
			Name:        "secure-port",
			Value:       7443,
			Destination: &CubeOpts.APIServerOpts.SecurePort,
		},
		&cli.IntFlag{
			Name:        "generic-port",
			Value:       7777,
			Destination: &CubeOpts.APIServerOpts.GenericPort,
		},
		&cli.BoolFlag{
			Name:        "enable-swag",
			Value:       false,
			Destination: &CubeOpts.APIServerOpts.SwagEnable,
		},
		&cli.StringFlag{
			Name:        "tls-cert",
			Destination: &CubeOpts.APIServerOpts.TlsCert,
		},
		&cli.StringFlag{
			Name:        "tls-key",
			Destination: &CubeOpts.APIServerOpts.TlsKey,
		},
		&cli.StringFlag{
			Name:        "ca-cert",
			Destination: &CubeOpts.APIServerOpts.CaCert,
		},
		&cli.StringFlag{
			Name:        "ca-key",
			Destination: &CubeOpts.APIServerOpts.CaKey,
		},
		// todo(weilaaa): move this flag to suitable place
		&cli.BoolFlag{
			Name:        "enable-version-conversion",
			Value:       false,
			Destination: &CubeOpts.APIServerOpts.EnableVersionConversion,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-namespace",
			Value:       "ingress-nginx",
			Destination: &CubeOpts.APIServerOpts.NginxNamespace,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-tcp-configmap",
			Value:       "tcp-services",
			Destination: &CubeOpts.APIServerOpts.NginxTcpServiceConfigMap,
		},
		&cli.StringFlag{
			Name:        "ingress-nginx-udp-configmap",
			Value:       "udp-services",
			Destination: &CubeOpts.APIServerOpts.NginxUdpServiceConfigMap,
		},
	}...)
}
