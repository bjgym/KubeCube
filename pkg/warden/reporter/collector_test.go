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
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
)

func newTestCollector(served *fakediscovery.FakeDiscovery) *collector {
	log = clog.WithName("collector-test")
	return &collector{discovery: served, collectEvery: 3}
}

// fakeDiscovery answers a small but real surface: two groups, one of them
// (batch/v1beta1) the kind an older server serves and a newer one does not,
// which is exactly the fact the profile exists to record.
func fakeDiscovery(minor string) *fakediscovery.FakeDiscovery {
	return &fakediscovery.FakeDiscovery{
		Fake: &clienttesting.Fake{
			Resources: []*metav1.APIResourceList{
				{GroupVersion: "apps/v1", APIResources: []metav1.APIResource{{Name: "deployments", Kind: "Deployment", Verbs: []string{"get", "list"}}}},
				{GroupVersion: "batch/v1beta1", APIResources: []metav1.APIResource{{Name: "cronjobs", Kind: "CronJob", Verbs: []string{"get", "list"}}}},
			},
		},
		FakedServerVersion: &version.Info{Major: "1", Minor: minor, GitVersion: "v1." + minor + ".5"},
	}
}

func TestCollectAnswersGroupsAndPreferredVersions(t *testing.T) {
	c := newTestCollector(fakeDiscovery("28"))
	p := c.collect()
	if p == nil {
		t.Fatalf("a discovery that answers must produce a profile")
	}
	if p.ServerVersion == nil || p.ServerVersion.Minor != "28" {
		t.Fatalf("profile must carry the server version; got %+v", p.ServerVersion)
	}
	if p.Source != profileSourceDiscovery {
		t.Fatalf("a fresh answer is discovery-sourced; got %q", p.Source)
	}
	if p.CollectedAt == nil {
		t.Fatalf("a snapshot without a timestamp is not a snapshot")
	}

	var apps *clusterv1.APIGroupProfile
	for i := range p.APIs {
		if p.APIs[i].Name == "apps" {
			apps = &p.APIs[i]
		}
	}
	if apps == nil {
		t.Fatalf("the apps group must appear in the profile; got %d groups", len(p.APIs))
	}
	if len(apps.Versions) == 0 || apps.Versions[0].Version != "v1" {
		t.Fatalf("apps/v1 with its resources must be filed under apps; got %+v", apps.Versions)
	}
	if len(apps.Versions[0].Resources) != 1 || apps.Versions[0].Resources[0].Kind != "Deployment" {
		t.Fatalf("the Deployment resource must be carried; got %+v", apps.Versions[0].Resources)
	}
}

func TestProfileCachesBetweenSamples(t *testing.T) {
	served := fakeDiscovery("28")
	c := newTestCollector(served)

	first := c.profile()
	if first == nil || first.Source != profileSourceDiscovery {
		t.Fatalf("the first beat must collect live; got %+v", first)
	}

	served.FakedServerVersion = &version.Info{Major: "1", Minor: "29", GitVersion: "v1.29.0"}

	second := c.profile()
	if second == nil || second.Source != profileSourceDiscovery {
		t.Fatalf("within the sampling period the snapshot is re-sent, still discovery-sourced")
	}
	if second.ServerVersion.Minor != "28" {
		t.Fatalf("between samples the cached snapshot is sent; got minor %q", second.ServerVersion.Minor)
	}
}

func TestProfileRefreshesAfterSamplingPeriod(t *testing.T) {
	served := fakeDiscovery("28")
	c := newTestCollector(served)
	_ = c.profile()

	served.FakedServerVersion = &version.Info{Major: "1", Minor: "29", GitVersion: "v1.29.0"}

	// collectEvery is 3: beats 2 and 3 are cached, beat 4 collects live.
	for i := 0; i < 2; i++ {
		_ = c.profile()
	}
	third := c.profile()
	if third.ServerVersion.Minor != "29" {
		t.Fatalf("after the sampling period the collector must ask again; got minor %q", third.ServerVersion.Minor)
	}
}

func TestNilCollectorAnswersNil(t *testing.T) {
	var c *collector
	if p := c.profile(); p != nil {
		t.Fatalf("collection switched off must answer no profile, not a nil-filled one")
	}
}
