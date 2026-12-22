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

package install

import (
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes"
	"k8s.io/metrics/pkg/client/clientset/versioned"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	mcclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
)

// The chart's default `global.nodeIP` is `x.x.x.x`, and treating it as an
// address is what published a command whose credential pointed at nothing. The
// symptom on the target host is "the member never appeared", which is the
// symptom of a dozen unrelated failures, so this check has to be right.
func TestIsConfiguredAddress(t *testing.T) {
	tests := []struct {
		name string
		host string
		want bool
	}{
		{"empty is not an address", "", false},
		{"whitespace is not an address", "   ", false},
		{"the chart's placeholder is not an address", "x.x.x.x", false},
		{"the placeholder with a port is not an address", "x.x.x.x:30443", false},
		{"uppercase placeholder is not an address", "X.X.X.X", false},
		{"a placeholder with a scheme is not an address", "https://x.x.x.x:30443", false},
		{"a real IPv4 address is an address", "192.0.2.10:30443", true},
		{"a bare IPv4 address is an address", "192.0.2.10", true},
		{"a hostname is an address", "pivot.corp:30443", true},
		{"a hostname that starts with x is an address", "xray.corp", true},
		{"a scheme is stripped before checking", "https://192.0.2.10:30443", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isConfiguredAddress(tt.host); got != tt.want {
				t.Errorf("isConfiguredAddress(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}
}

// The command and the registration credential must name the same pivot. They did
// not once: the command used the browser's host, the credential used
// PIVOT_CUBE_HOST, and an unconfigured pivot published a command carrying a
// credential for x.x.x.x. One resolver is what keeps them from disagreeing.
func TestPivotAddressPrefersTheConfiguredHost(t *testing.T) {
	// A configured host wins over the origin, because it is what an operator
	// set deliberately for exactly this purpose.
	t.Setenv("PIVOT_CUBE_HOST", "192.0.2.10:30443")
	if got := PivotAddress("https://console.corp:30444"); got != "192.0.2.10:30443" {
		t.Errorf("PivotAddress = %q, want the configured pivot host", got)
	}
}

// An unconfigured pivot must not publish the chart's placeholder. Falling back to
// the host the operator reached the console at is the address proven reachable
// from where they are standing.
func TestPivotAddressFallsBackToTheConsoleHost(t *testing.T) {
	t.Setenv("PIVOT_CUBE_HOST", "x.x.x.x:30443")
	if got := PivotAddress("https://192.0.2.10:30444"); got != "192.0.2.10:30443" {
		t.Errorf("PivotAddress = %q, want the console host on the API NodePort", got)
	}
}

// With neither a configured host nor an origin — a local run outside a chart —
// the answer is empty rather than a placeholder, and the caller reports it. An
// empty answer is a refusal someone can act on; a placeholder is a command that
// runs and fails later.
func TestPivotAddressAnswersNothingRatherThanAPlaceholder(t *testing.T) {
	t.Setenv("PIVOT_CUBE_HOST", "x.x.x.x:30443")
	for _, origin := range []string{"", "   "} {
		if got := PivotAddress(origin); got != "" {
			t.Errorf("PivotAddress(%q) = %q, want no address at all", origin, got)
		}
	}
}

// hostOf is what turns a console origin into a host, and the port handling is the
// part that goes wrong on an address that is not a plain host name.
func TestHostOf(t *testing.T) {
	tests := []struct {
		origin string
		want   string
	}{
		{"https://192.0.2.10:30444", "192.0.2.10"},
		{"http://192.0.2.10:30080", "192.0.2.10"},
		{"192.0.2.10:30444", "192.0.2.10"},
		{"console.corp", "console.corp"},
		{"  https://console.corp/  ", "console.corp"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := hostOf(tt.origin); got != tt.want {
			t.Errorf("hostOf(%q) = %q, want %q", tt.origin, got, tt.want)
		}
	}
}

// The pivot's own Cluster object records the apiserver address the platform
// itself uses, and that record — not the request's host — is what a
// registration credential must carry.
//
// An earlier form of this read the object named `_local_cluster`, which is the
// multicluster manager's in-memory key rather than an object on any apiserver,
// so the read never answered and every mint silently fell through to the
// request's host. Through a proxy or a domain that host is an address no member
// can dial, and it is baked into a token that cannot be issued twice — the
// operator discovers it only after the install has run. These cases pin the
// read that actually finds the record.
func TestPivotAPIServerAddress(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clusterv1.AddToScheme(scheme); err != nil {
		t.Fatalf("build scheme: %v", err)
	}

	// withClient swaps the platform's client for a fake one holding these
	// Cluster objects, and restores the real one when the case ends.
	withClient := func(t *testing.T, objects ...client.Object) {
		t.Helper()
		builder := fake.NewClientBuilder().WithScheme(scheme)
		if len(objects) > 0 {
			builder = builder.WithObjects(objects...)
		}
		prev := localClient
		localClient = func() mcclient.Client { return stubClient{c: builder.Build()} }
		t.Cleanup(func() { localClient = prev })
	}

	t.Run("the pivot's recorded endpoint wins over the request's host", func(t *testing.T) {
		pivot := &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "pivot-cluster"},
			Spec: clusterv1.ClusterSpec{
				IsMemberCluster:       false,
				KubernetesAPIEndpoint: "https://192.0.2.10:6443",
			},
		}
		withClient(t, pivot)

		// The operator reached the console through a domain, which is exactly the
		// case the fallback answers wrong.
		got := pivotAPIServerAddress("https://console.corp:30444")
		if got != "https://192.0.2.10:6443" {
			t.Errorf("pivotAPIServerAddress = %q, want the recorded endpoint", got)
		}
	})

	t.Run("a member cluster does not stand in for the pivot's own", func(t *testing.T) {
		// The pivot's own object has not registered yet (a pivot still starting);
		// the member has. The member's endpoint must not be minted into a
		// credential, whatever the fallback answers.
		member := &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "member-1"},
			Spec: clusterv1.ClusterSpec{
				IsMemberCluster:       true,
				KubernetesAPIEndpoint: "https://192.0.2.99:6443",
			},
		}
		withClient(t, member)

		got := pivotAPIServerAddress("https://192.0.2.10:30444")
		if got != "https://192.0.2.10:6443" {
			t.Errorf("pivotAPIServerAddress = %q, want the origin fallback rather than a member's endpoint", got)
		}
	})

	t.Run("no record at all falls back to the request's host", func(t *testing.T) {
		withClient(t) // an empty apiserver: no Cluster objects to read

		got := pivotAPIServerAddress("https://192.0.2.10:30444")
		if got != "https://192.0.2.10:6443" {
			t.Errorf("pivotAPIServerAddress = %q, want the request's host on the apiserver port", got)
		}
	})
}

// stubClient wraps a controller-runtime client as the multicluster client the
// address reader asks for; only Direct is on that path, and every other method
// panics rather than return a half-working stand-in.
type stubClient struct {
	c client.Client
}

func (s stubClient) Direct() client.Client { return s.c }

func (s stubClient) Cache() cache.Cache { panic("not on the address-reading path") }
func (s stubClient) Metrics() versioned.Interface {
	panic("not on the address-reading path")
}
func (s stubClient) ClientSet() kubernetes.Interface {
	panic("not on the address-reading path")
}
func (s stubClient) Discovery() discovery.DiscoveryInterface {
	panic("not on the address-reading path")
}
func (s stubClient) CacheDiscovery() discovery.CachedDiscoveryInterface {
	panic("not on the address-reading path")
}
func (s stubClient) RESTMapper() meta.RESTMapper {
	panic("not on the address-reading path")
}
