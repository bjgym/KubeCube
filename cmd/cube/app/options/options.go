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
	"fmt"

	"github.com/spf13/viper"

	"github.com/kubecube-io/kubecube/pkg/apiserver"
	"github.com/kubecube-io/kubecube/pkg/authentication"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers"
	"github.com/kubecube-io/kubecube/pkg/cube"
)

const (
	defaultConfiguration = "kubecube"
	defaultConfigPath    = "/etc/kubecube"
)

type CubeOptions struct {
	GenericCubeOpts *cube.Config
	APIServerOpts   *apiserver.Config
	CtrlMgrOpts     *ctrlmgr.Config
	ClientMgrOpts   *clients.Config
	CubeLoggerOpts  *clog.Config
	AuthMgrOpts     *authentication.Config
}

func NewCubeOptions() *CubeOptions {
	cubeOpts := &CubeOptions{
		GenericCubeOpts: &cube.Config{},
		APIServerOpts:   &apiserver.Config{},
		CtrlMgrOpts:     &ctrlmgr.Config{},
		ClientMgrOpts:   &clients.Config{},
		CubeLoggerOpts:  &clog.Config{},
		AuthMgrOpts:     &authentication.Config{},
	}

	return cubeOpts
}

func LoadConfigFromDisk() (*CubeOptions, error) {
	conf := NewCubeOptions()
	return conf, conf.Load("")
}

// Load overlays only supplied settings, preserving defaults populated by CLI flags.
func (s *CubeOptions) Load(path string) error {
	v := viper.New()
	if path != "" {
		v.SetConfigFile(path)
	} else {
		v.SetConfigName(defaultConfiguration)
		v.AddConfigPath(defaultConfigPath)
		v.AddConfigPath(".")
	}
	v.SetConfigType("yaml")
	if err := v.ReadInConfig(); err != nil {
		if path == "" {
			path = "/etc/kubecube/kubecube.yaml or ./kubecube.yaml"
		}
		return fmt.Errorf("cannot read configuration %s: check path, permissions and YAML syntax", path)
	}
	if err := v.Unmarshal(s); err != nil {
		return fmt.Errorf("invalid field type in %s", v.ConfigFileUsed())
	}
	return nil
}

// Validate verify options for every component
func (s *CubeOptions) Validate() []error {
	var errs []error

	errs = append(errs, s.APIServerOpts.Validate()...)
	errs = append(errs, s.ClientMgrOpts.Validate()...)
	errs = append(errs, s.CtrlMgrOpts.Validate()...)
	a, mgr := s.APIServerOpts, s.CtrlMgrOpts
	port, flag := a.SecurePort, "--secure-port"
	if port == 0 {
		port, flag = a.InsecurePort, "--insecure-port"
	}
	ports := make(map[int]string)
	for _, endpoint := range []struct {
		name string
		port int
	}{{flag, port}, {"--generic-port", a.GenericPort}, {"--webhook-server-port", mgr.WebhookServerPort}} {
		if endpoint.port < 0 || endpoint.port > 65535 {
			errs = append(errs, fmt.Errorf("%s must be between 0 and 65535", endpoint.name))
		}
		if endpoint.port == 0 {
			continue
		}
		if other, exists := ports[endpoint.port]; exists {
			errs = append(errs, fmt.Errorf("%s conflicts with %s on port %d", endpoint.name, other, endpoint.port))
		}
		ports[endpoint.port] = endpoint.name
	}
	if (a.TlsCert == "") != (a.TlsKey == "") {
		errs = append(errs, fmt.Errorf("set --tls-cert and --tls-key together"))
	}
	auth := s.AuthMgrOpts
	if auth.LdapIsEnable && auth.LdapServer == "" {
		errs = append(errs, fmt.Errorf("--ldap-is-enable requires --ldap-server"))
	}
	if auth.GenericAuthIsEnable && auth.URL == "" {
		errs = append(errs, fmt.Errorf("--generic-auth-is-enable requires --generic-auth-url"))
	}
	if (auth.TLSCert == "") != (auth.TLSKey == "") {
		errs = append(errs, fmt.Errorf("set --generic-auth-tls-cert and --generic-auth-tls-key together"))
	}
	if mgr.ScoutInitialDelaySeconds < 0 || mgr.ScoutWaitTimeoutSeconds < 0 {
		errs = append(errs, fmt.Errorf("--scout-initial-delay-seconds and --scout-wait-timeout-seconds must be nonnegative"))
	}
	if _, err := controllers.Selected(mgr.EnableControllers); err != nil {
		errs = append(errs, err)
	}

	return errs
}

func (s *CubeOptions) NewCube() *cube.Cube {
	return &cube.Cube{}
}
