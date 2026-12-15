/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package warden

import "fmt"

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
