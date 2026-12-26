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
	"github.com/kubecube-io/kubecube/cmd/cube/app/options"
	"github.com/kubecube-io/kubecube/cmd/cube/app/options/flags"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/urfave/cli/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadLocalConfiguration(t *testing.T) {
	dir := t.TempDir()
	current, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(current)
	config := filepath.Join(dir, "kubecube.yaml")
	run := func(args ...string) error {
		app := cli.NewApp()
		app.Flags = flags.Flags
		app.Before = Before
		app.Action = func(*cli.Context) error { return nil }
		return app.Run(append([]string{"cube"}, args...))
	}
	if err := run("--config-file", config); err == nil {
		t.Fatal("missing config accepted")
	}
	if err := os.WriteFile(config, []byte("authMgrOpts: [private-value"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run("--config-file", config); err == nil || strings.Contains(err.Error(), "private-value") {
		t.Fatalf("malformed config: %v", err)
	}
	for i, flag := range []string{"--use-config-file", "-c", "-C"} {
		port := 8340 + i
		data := fmt.Sprintf("apiServerOpts:\n  httpConfig:\n    securePort: %d\nauthMgrOpts:\n  ldapConfig:\n    ldapServer: directory\n", port)
		if err := os.WriteFile(config, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := run(flag, "--secure-port", "8123"); err != nil {
			t.Fatal(err)
		}
		api := flags.CubeOpts.APIServerOpts
		if api.SecurePort != port || api.GenericPort != 7777 || flags.CubeOpts.AuthMgrOpts.LdapServer != "directory" {
			t.Fatalf("flag %s failed to overlay config and preserve defaults", flag)
		}
	}
	if multicluster.ManagerImpl != nil {
		t.Fatal("config parsing opened a cluster client")
	}
}

func TestValidationDiagnostics(t *testing.T) {
	o := options.NewCubeOptions()
	o.APIServerOpts.SecurePort = 7443
	o.APIServerOpts.GenericPort = 7443
	o.AuthMgrOpts.LdapIsEnable = true
	o.AuthMgrOpts.LdapAdminPassword = "private-value"
	o.AuthMgrOpts.TLSKey = "private-value"
	o.CtrlMgrOpts.EnableControllers = "bad-controller"
	got := fmt.Sprint(o.Validate())
	for _, name := range []string{"--secure-port", "--generic-port", "--ldap-server", "--generic-auth-tls-cert", "--enable-controllers"} {
		if !strings.Contains(got, name) {
			t.Fatalf("missing diagnostic %s in %s", name, got)
		}
	}
	if strings.Contains(got, "private-value") {
		t.Fatal("credentials leaked in validation")
	}
}
