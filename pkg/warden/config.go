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

package warden

import (
	"fmt"
	"github.com/kubecube-io/kubecube/pkg/utils/ctrlopts"
)

type Config struct {
	// generic
	Cluster                string
	InMemberCluster        bool
	IsWritable             bool
	LocalClusterKubeConfig string
	PivotClusterKubeConfig string
	KlogLevel              string

	// AccessScope decides what this warden manages, mirroring the Cluster
	// record's spec.accessScope. "cluster" (the empty value's meaning, and
	// every deployment before namespace-grain membership) runs the full
	// member: local controllers, webhooks, the sync manager. "namespace"
	// runs heartbeat and capability collection only — no webhook/auth serving,
	// no pivot client and no self-registration (the pivot creates the record),
	// no tenant/project sync, no namespace adoption — because its cluster-grain
	// counterparts are cluster-grain behaviors by definition, and a
	// namespace-grain credential holds no cluster-scoped verbs to run them with.
	AccessScope string

	// report
	PivotCubeHost string
	PeriodSecond  int
	WaitSecond    int
	RetryCounts   int

	// api server
	JwtSecret string
	Addr      string
	Port      int
	TlsCert   string
	TlsKey    string

	// local manager
	AllowPrivileged   bool
	LeaderElect       bool
	WebhookCert       string
	WebhookServerPort int
	EnableControllers string

	// nginx ingress controller param
	NginxNamespace           string
	NginxTcpServiceConfigMap string
	NginxUdpServiceConfigMap string
}

func (c *Config) Validate() []error {
	var errs []error
	switch c.AccessScope {
	case "", ClusterScopeValue, NamespaceScopeValue:
	default:
		errs = append(errs, fmt.Errorf("access-scope must be %q or %q, got %q", ClusterScopeValue, NamespaceScopeValue, c.AccessScope))
	}
	if c.PeriodSecond < 0 || c.WaitSecond < 0 {
		errs = append(errs, fmt.Errorf("--period-second and --wait-second must be nonnegative"))
	}
	if !c.NamespaceScope() {
		if c.Port > 0 && c.Port == c.WebhookServerPort {
			errs = append(errs, fmt.Errorf("--port and --webhook-server-port conflict on port %d", c.Port))
		}
		if _, err := c.SelectedControllers(); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// ClusterScopeValue is the access-scope value for the full member warden.
const ClusterScopeValue = "cluster"

// NamespaceScopeValue is the access-scope value for a warden that manages one
// namespace: heartbeat and capability collection only.
const NamespaceScopeValue = "namespace"

// NamespaceScope reports whether this warden runs in namespace mode. The empty
// AccessScope is cluster scope — every pre-existing deployment and chart value
// means cluster — so the default reads as today's behavior, not as a new mode.
func (c *Config) NamespaceScope() bool {
	return c.AccessScope == NamespaceScopeValue
}

func (c *Config) SelectedControllers() ([]string, error) {
	if c.NamespaceScope() {
		return nil, nil
	}
	return ctrlopts.Selected(c.EnableControllers, []string{"hotplug", "tenant", "project", "namespace", "crd", "alertconfig", "quota", "user"})
}
