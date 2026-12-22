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

package reporter

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
)

// Sources a collected profile can carry. They are distinct because a reader
// must be able to tell "asked the cluster just now" from "this is what the
// cluster answered a while ago": the second is one upgrade window away from
// describing a cluster that no longer exists.
const (
	profileSourceDiscovery = "discovery"
	profileSourceCached    = "cached"
)

// DefaultCollectEvery is how many heartbeats pass between live discovery
// calls. The heartbeat period is seconds; capability surfaces change at
// upgrade times, so sampling a few minutes apart is enough and a full
// discovery call on every beat would be waste.
const DefaultCollectEvery = 20

// collector answers what this cluster's own discovery serves, as the snapshot
// the platform records on the Cluster object.
//
// It lives on the warden because the question is about THIS cluster, and the
// warden is the one component that asks it with this cluster's own
// credentials. The pivot learns the answer over heartbeat rather than dialling
// discovery itself: an enterprise member's apiserver is often not reachable
// from outside at all, while the warden's outbound channel always is.
//
// A full discovery call is not cheap, so the collector samples on its own
// period and the heartbeats in between re-send the last snapshot. The
// heartbeat is the transport, not the sampling rate.
type collector struct {
	// discovery of this cluster, built once from the local kubeconfig.
	discovery discovery.DiscoveryInterface

	// snapshot is the last collected profile; nil until one collection
	// succeeds.
	snapshot *clusterv1.CapabilityProfile

	// collectEvery is how many beats pass before a live refresh.
	collectEvery int

	// beats counts report() calls since the last live collection.
	beats int
}

// newCollector builds the collector from the kubeconfig the reporter already
// reads. It returns nil, without an error, when the client config cannot be
// built: a warden whose local config is broken has bigger problems, and a
// heartbeat without a profile is still a useful heartbeat.
func newCollector(rawKubeConfig []byte, collectEvery int) *collector {
	if collectEvery < 1 {
		collectEvery = 1
	}

	cfg, err := kubeconfig.LoadKubeConfigFromBytes(rawKubeConfig)
	if err != nil {
		log.Warn("capability collection is off: cannot build a client config: %v", err)
		return nil
	}

	d, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		log.Warn("capability collection is off: cannot build a discovery client: %v", err)
		return nil
	}

	return &collector{discovery: d, collectEvery: collectEvery}
}

// profile answers the snapshot to send with this heartbeat: a fresh one when
// the sampling period is due, the cached one otherwise, marked with the source
// that produced it. A nil answer means the cluster has never answered and the
// heartbeat carries no profile at all.
func (c *collector) profile() *clusterv1.CapabilityProfile {
	if c == nil {
		return nil
	}

	c.beats++
	if c.snapshot != nil && (c.beats-1)%c.collectEvery != 0 {
		return c.snapshot
	}

	if fresh := c.collect(); fresh != nil {
		c.snapshot = fresh
		return fresh
	}

	// A failed live refresh is not a failed heartbeat: send what was known,
	// marked cached so the pivot can tell the two apart. The record keeps
	// moving; only its trustworthiness drops.
	if c.snapshot != nil {
		p := c.snapshot.DeepCopy()
		p.Source = profileSourceCached
		return p
	}
	return nil
}

// collect asks this cluster what it serves, once.
//
// ServerGroupsAndResources returns a partial resource list alongside its error
// when some groups fail to answer; a partial answer is still a usable
// snapshot, and is recorded as discovery-sourced because that is where it came
// from. Only a call that answers nothing yields nothing.
func (c *collector) collect() *clusterv1.CapabilityProfile {
	sv, err := c.discovery.ServerVersion()
	if err != nil {
		log.Warn("capability collection failed at ServerVersion: %v", err)
		return nil
	}

	groups, resources, err := c.discovery.ServerGroupsAndResources()
	if err != nil {
		log.Warn("capability collection partial at ServerGroupsAndResources: %v", err)
		if len(resources) == 0 {
			return nil
		}
	}

	profile := &clusterv1.CapabilityProfile{
		ServerVersion: &clusterv1.VersionInfo{
			Major:      sv.Major,
			Minor:      sv.Minor,
			GitVersion: sv.GitVersion,
		},
		CollectedAt: &metav1.Time{},
		Source:      profileSourceDiscovery,
	}

	for _, group := range groups {
		gp := clusterv1.APIGroupProfile{
			Name:             group.Name,
			PreferredVersion: group.PreferredVersion.Version,
		}
		for _, gv := range group.Versions {
			gp.Versions = append(gp.Versions, clusterv1.APIResourceProfile{Version: gv.Version})
		}
		profile.APIs = append(profile.APIs, gp)
	}

	// The resource lists come back as their own flat array; file each under
	// the group/version it declares. A list whose group the APIGroup list did
	// not mention (the core legacy group is the usual one) is kept by giving
	// it its own entry, so the profile never silently drops a served group.
	byGroupVersion := make(map[string]int, len(groups))
	for i, gp := range profile.APIs {
		for _, vp := range gp.Versions {
			byGroupVersion[groupVersionKey(gp.Name, vp.Version)] = i
		}
	}

	for _, list := range resources {
		if list == nil {
			continue
		}
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			log.Warn("capability collection: cannot parse GroupVersion %q: %v", list.GroupVersion, err)
			continue
		}
		idx, ok := byGroupVersion[groupVersionKey(gv.Group, gv.Version)]
		if !ok {
			gp := clusterv1.APIGroupProfile{Name: gv.Group, PreferredVersion: gv.Version}
			profile.APIs = append(profile.APIs, gp)
			idx = len(profile.APIs) - 1
			byGroupVersion[groupVersionKey(gv.Group, gv.Version)] = idx
		}

		// A version already seeded from the group list gets its resources
		// merged into that entry; a version the group list did not mention
		// gets its own. Appending a second entry for the same version would
		// split one version's surface in two, and a reader of Versions[0]
		// would see the empty half.
		if ok {
			merged := false
			for i := range profile.APIs[idx].Versions {
				if profile.APIs[idx].Versions[i].Version == gv.Version {
					profile.APIs[idx].Versions[i].Resources = append(profile.APIs[idx].Versions[i].Resources, resourceInfos(list)...)
					merged = true
					break
				}
			}
			if merged {
				continue
			}
		}

		vp := clusterv1.APIResourceProfile{Version: gv.Version}
		vp.Resources = append(vp.Resources, resourceInfos(list)...)
		profile.APIs[idx].Versions = append(profile.APIs[idx].Versions, vp)
	}

	return profile
}

// resourceInfos flattens one discovery resource list into the record's shape.
func resourceInfos(list *metav1.APIResourceList) []clusterv1.APIResourceInfo {
	out := make([]clusterv1.APIResourceInfo, 0, len(list.APIResources))
	for _, r := range list.APIResources {
		out = append(out, clusterv1.APIResourceInfo{
			Name:  r.Name,
			Kind:  r.Kind,
			Verbs: r.Verbs,
		})
	}
	return out
}

// groupVersionKey is the map key that pairs a group with one of its versions.
func groupVersionKey(group, version string) string {
	return group + "/" + version
}
