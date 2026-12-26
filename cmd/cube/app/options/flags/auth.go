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

import (
	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/jwt"
	"github.com/kubecube-io/kubecube/pkg/authentication/identityprovider/generic"
	"github.com/kubecube-io/kubecube/pkg/authentication/identityprovider/ldap"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/urfave/cli/v2"
)

func init() {
	Flags = append(Flags, []cli.Flag{
		// Ldap pivotClient
		&cli.BoolFlag{
			Name:        "ldap-is-enable",
			Usage:       "Enable LDAP login. Provide --ldap-server and directory settings.",
			Value:       false,
			Destination: &ldap.Config.LdapIsEnable,
		},
		&cli.StringFlag{
			Name:        "ldap-object-class",
			Usage:       "LDAP user object class.",
			Value:       "person",
			Destination: &ldap.Config.LdapObjectClass,
		},
		&cli.StringFlag{
			Name:        "ldap-login-name-config",
			Usage:       "LDAP attribute used as login name.",
			Value:       "uid",
			Destination: &ldap.Config.LdapLoginNameConfig,
		},
		&cli.StringFlag{
			Name:        "ldap-object-category",
			Usage:       "LDAP user object category.",
			Destination: &ldap.Config.LdapObjectCategory,
		},
		&cli.StringFlag{
			Name:        "ldap-server",
			Usage:       "LDAP server address, required for LDAP login.",
			Destination: &ldap.Config.LdapServer,
		},
		&cli.StringFlag{
			Name:        "ldap-port",
			Usage:       "Directory service port.",
			Value:       "389",
			Destination: &ldap.Config.LdapPort,
		},
		&cli.StringFlag{
			Name:        "ldap-base",
			Usage:       "Base DN for LDAP user lookups.",
			Destination: &ldap.Config.LdapBaseDN,
		},
		&cli.StringFlag{
			Name:        "ldap-admin-user-account",
			Usage:       "Directory account used to search for users.",
			Destination: &ldap.Config.LdapAdminUserAccount,
		},
		&cli.StringFlag{
			Name:        "ldap-admin-password",
			Usage:       "Directory account password. Prefer a protected configuration file.",
			Destination: &ldap.Config.LdapAdminPassword,
		},

		// jwt
		&cli.Int64Flag{
			Name:        "token-expire-duration",
			Usage:       "JWT and login cookie lifetime in seconds.",
			Value:       constants.DefaultTokenExpireDuration,
			Destination: &jwt.Config.TokenExpireDuration,
		},
		&cli.StringFlag{
			Name:        "jwt-issuer",
			Usage:       "Issuer for platform JWTs.",
			Destination: &jwt.Config.JwtIssuer,
		},

		// generic
		&cli.BoolFlag{
			Name:        "generic-auth-is-enable",
			Usage:       "Enable the external identity provider. Requires --generic-auth-url.",
			Value:       false,
			Destination: &generic.Config.GenericAuthIsEnable,
		},
		&cli.StringFlag{
			Name:        "generic-auth-url",
			Usage:       "External identity provider endpoint.",
			Value:       "http://127.0.0.1:8888/api/v1/cube-ultimate/auth",
			Destination: &generic.Config.URL,
		},
		&cli.StringFlag{
			Name:        "generic-auth-method",
			Usage:       "HTTP method for the identity check.",
			Destination: &generic.Config.Method,
		},
		&cli.StringFlag{
			Name:        "generic-auth-scheme",
			Usage:       "External identity provider transport scheme.",
			Destination: &generic.Config.Scheme,
		},
		&cli.BoolFlag{
			Name:        "generic-auth-insecure-skip-verify",
			Usage:       "Skip TLS peer verification for the external identity provider.",
			Destination: &generic.Config.InsecureSkipVerify,
		},
		&cli.StringFlag{
			Name:        "generic-auth-ca-cert",
			Usage:       "CA certificate for the external identity provider.",
			Destination: &generic.Config.CACert,
		},
		&cli.StringFlag{
			Name:        "generic-auth-ca-key",
			Usage:       "CA key for the external identity provider.",
			Destination: &generic.Config.CAKey,
		},
		&cli.StringFlag{
			Name:        "generic-auth-tls-cert",
			Usage:       "Client certificate for external authentication, requires --generic-auth-tls-key.",
			Destination: &generic.Config.TLSCert,
		},
		&cli.StringFlag{
			Name:        "generic-auth-tls-key",
			Usage:       "Private key paired with --generic-auth-tls-cert.",
			Destination: &generic.Config.TLSKey,
		},
	}...)
}
