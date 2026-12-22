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
	"context"
	"strings"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	mcclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// pivotAPIServerAddress answers the address a member's warden dials to REGISTER:
// the pivot's Kubernetes API server, as seen from outside.
//
// This is a different address from PivotAddress, and conflating the two is what
// made the minted credential useless: registration is not the platform's HTTP
// API, it is the warden creating a Cluster object on the pivot's apiserver
// (pkg/warden/reporter/report.go). A ServiceAccount token is a Kubernetes
// credential, so it has to be presented to the Kubernetes API server; presenting
// it to cube's own HTTPS port answers 401, because that port authenticates the
// console's JWT instead.
//
// The pivot already records this address for itself: `spec.kubernetesAPIEndpoint`
// on the pivot's own Cluster object is `https://<nodeIP>:6443`. Reading the
// recorded value rather than deriving one keeps the command and the platform's
// own record in agreement — and the derived value was wrong in the way that
// matters, because the platform's client configuration points at the Service
// ClusterIP (the apiserver's in-cluster address), which no member outside the
// cluster can dial.
//
// Which object is the pivot's own is not a name: the chart lets an operator set
// the pivot's cluster name (`warden.containers.warden.args.cluster`, whose
// default renders `pivot-cluster`, and a renamed value would silently invalidate
// any name hardcoded here). What does not vary is the membership flag — every
// Cluster object a member creates about itself carries `isMemberCluster: true`
// (pkg/warden/reporter/report.go and the push path in pkg/apiserver/cubeapi/
// cluster/handler.go both set it), and the pivot's own warden registers with
// `inMemberCluster=false`. One Cluster object per platform is not a member, and
// that one is the record this function reads.
func pivotAPIServerAddress(origin string) string {
	if endpoint := recordedPivotEndpoint(); endpoint != "" {
		return endpoint
	}

	// No recorded endpoint — a pivot that has not finished starting. The host the
	// operator reached the console at plus the apiserver's own port is the
	// address a member can dial when the console's NodePort and the apiserver sit
	// on the same node, which is what the chart installs.
	if host := hostOf(origin); host != "" {
		return "https://" + host + ":" + apiServerNodePort
	}
	return ""
}

// recordedPivotEndpoint answers the apiserver address the pivot's own Cluster
// object records, or "" when there is none to read.
//
// An earlier form of this read the object named `_local_cluster`. That name is
// the multicluster manager's in-memory key (pkg/multicluster/manager.go), not an
// object on any apiserver, so the read never answered and every command silently
// took the request's host below — which names whatever the operator's browser
// used, and through a proxy or a domain that is not the address a member can
// dial. Reading by the membership flag is what makes the record actually found.
//
// The client set is absent outside a running platform (a unit test, a bare
// binary), and asking through it takes the process down rather than answering
// "no client"; localClient is that guard, and every error here is read as "no
// record" so the caller falls back rather than fails.
func recordedPivotEndpoint() string {
	cli := localClient()
	if cli == nil {
		return ""
	}

	clusters := &clusterv1.ClusterList{}
	if err := cli.Direct().List(context.Background(), clusters); err != nil {
		return ""
	}
	for i := range clusters.Items {
		if !clusters.Items[i].Spec.IsMemberCluster && clusters.Items[i].Spec.KubernetesAPIEndpoint != "" {
			return clusters.Items[i].Spec.KubernetesAPIEndpoint
		}
	}
	return ""
}

// apiServerNodePort is the port the pivot's Kubernetes API server listens on. It
// is a literal because every supported install publishes the apiserver on the
// node's own 6443, and the warden's credential is for that server.
const apiServerNodePort = "6443"

// PivotAddress answers the address a member outside the cluster dials the pivot
// at: `<host>:30443`, the NodePort the chart publishes the platform's API on.
//
// It is ONE function because three answers have to agree, and when they did not
// a real install failed in a way no one could see: the console built the command
// from the browser's host, the registration credential was built from
// `PIVOT_CUBE_HOST`, and a chart left with its default `x.x.x.x` published a
// command that looked right while carrying a credential for an address that
// answers nothing. The symptom is "the member never appeared", which is the
// symptom of a dozen unrelated problems.
//
// Precedence, and why:
//
//  1. `PIVOT_CUBE_HOST`, when it names a real address. It is what the chart
//     gives every component for exactly this purpose, so it is the address an
//     operator configured. A placeholder is not a real address (see
//     isConfiguredAddress): an unconfigured pivot falls through rather than
//     publishing `https://x.x.x.x:30443`.
//  2. The host the operator reached the console at. That is the address proven
//     reachable from where they are standing, which is the property the command
//     needs: a pivot configured with an internal name is reachable from inside
//     the platform's network and not from a laptop.
//
// There is deliberately no third fallback to the platform's own REST config
// host. In a pod that host is the Service ClusterIP, which no member outside the
// cluster can dial, so it would put a plausible-looking address where the honest
// answer is "this pivot has not been told its own address". A local run outside a
// chart does have a usable REST host, but it also has PIVOT_CUBE_HOST set, so
// nothing is lost by refusing instead of guessing.
//
// The port is the chart's fixed one. When the chart makes that port a value, this
// is the one place to read it from.
func PivotAddress(origin string) string {
	if host := env.PivotCubeHost(); isConfiguredAddress(host) {
		return host
	}
	if host := hostOf(origin); host != "" {
		return host + ":" + pivotNodePort
	}
	return ""
}

// pivotNodePort is the NodePort the chart publishes the platform's API on.
const pivotNodePort = "30443"

// isConfiguredAddress reports whether a value names an address rather than the
// placeholder a chart renders when nobody set one.
//
// The chart's default is literally `x.x.x.x`, and `global.nodeIP` is documented
// as "set this". Treating that default as an address is what turned a missing
// setting into a command that could not work, so the check is on the shape of a
// placeholder rather than on one spelling of it: a host made only of `x`, `.`
// and whitespace carries no information.
func isConfiguredAddress(host string) bool {
	bare := hostOf(host)
	if bare == "" {
		return false
	}
	for _, r := range bare {
		if r != 'x' && r != 'X' && r != '.' {
			return true
		}
	}
	return false
}

// hostOf strips the scheme and the port from a URL or an authority.
func hostOf(origin string) string {
	host := strings.TrimSpace(origin)
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	return host
}

// pivotAddress is the command-level name for PivotAddress, kept because the
// command is the caller that has the request's origin in hand.
func pivotAddress(origin string) string {
	return PivotAddress(origin)
}

// localClient answers the platform's own client, or nil when there is none.
//
// pkg/clients keeps its set in a package variable that a running platform
// fills in at start-up. Outside that, the accessor returns a nil interface and
// any method on it dereferences nil, so this is the one place that asks.
//
// It is a variable so a test can stand in a fake client for the apiserver the
// platform is not running against — the same pattern as the handler's store,
// now and credentials.
var localClient = func() mcclient.Client {
	set := clients.Interface()
	if set == nil {
		return nil
	}
	// The set exists as soon as the package is imported, but its manager does not
	// until start-up. Calling through it before that dereferences a nil manager,
	// which takes the process down instead of answering "no client yet" — and
	// this runs in paths a unit test drives.
	if !clients.Ready() {
		return nil
	}
	return set.Kubernetes(constants.LocalCluster)
}
