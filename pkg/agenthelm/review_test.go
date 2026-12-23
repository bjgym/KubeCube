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

package agenthelm

import (
	"testing"
	"time"
)

func testRelease(name, namespace string, version int, refs ...ResourceRef) *Release {
	release := &Release{Name: name, Namespace: namespace, Version: version, Status: "deployed"}
	for _, ref := range refs {
		metadata := map[string]interface{}{"name": ref.Name}
		if ref.Namespace != "" {
			metadata["namespace"] = ref.Namespace
		}
		object := map[string]interface{}{
			"apiVersion": ref.APIVersion,
			"kind":       ref.Kind,
			"metadata":   metadata,
		}
		release.Resources = append(release.Resources, ref)
		release.Objects = append(release.Objects, Manifest{
			Ref:    ref,
			Object: object,
			Digest: digestObject(object),
		})
	}
	return release
}

func testBinding(name string, refs ...ResourceRef) ReleaseBinding {
	return ReleaseBinding{
		Cluster:   "cluster-a",
		Namespace: "ns-a",
		Name:      name,
		Version:   1,
		Resources: refs,
	}
}

func testSession(now time.Time) *SessionState {
	return &SessionState{
		UID:       "session-uid",
		Owner:     "alice",
		Phase:     "Ready",
		ExpiresAt: now.Add(time.Hour),
	}
}

func TestHelmUpgradeWithAnOutOfScopeResourceIsRefusedWhole(t *testing.T) {
	now := time.Now()
	frontend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"}
	other := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-b", Name: "outside"}
	binding := testBinding("frontend", frontend)
	current := testRelease("frontend", "ns-a", 1, frontend)
	target := testRelease("frontend", "ns-a", 2, frontend, other)

	review := ReviewChange(ReviewInput{
		Operation: OperationUpgrade,
		Binding:   binding,
		Policy:    Policy{Cluster: "cluster-a", Namespace: "ns-a"},
		Bindings:  []ReleaseBinding{binding},
		Current:   current,
		Target:    target,
		Session:   testSession(now),
		Now:       now,
	})
	if review.Allowed {
		t.Fatalf("an upgrade adding %s was allowed; findings = %#v", other, review.Findings)
	}
	if review.Plan == nil || len(review.Plan.Changes) == 0 {
		t.Fatalf("the refusal did not carry the complete plan: %#v", review.Plan)
	}
	found := false
	for _, finding := range review.Findings {
		if finding.Fatal && finding.Code == "resource.out-of-scope" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the out-of-scope refusal is missing: %#v", review.Findings)
	}
}

func TestHelmChangeRefusesAClusterScopedObjectByDefault(t *testing.T) {
	now := time.Now()
	frontend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"}
	clusterRole := ResourceRef{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "wide"}
	binding := testBinding("frontend", frontend)
	current := testRelease("frontend", "ns-a", 1, frontend)
	target := testRelease("frontend", "ns-a", 2, frontend, clusterRole)

	review := ReviewChange(ReviewInput{
		Operation: OperationUpgrade,
		Binding:   binding,
		Policy:    Policy{Cluster: "cluster-a", Namespace: "ns-a"},
		Bindings:  []ReleaseBinding{binding},
		Current:   current,
		Target:    target,
		Session:   testSession(now),
		Now:       now,
	})
	if review.Allowed {
		t.Fatalf("an upgrade adding a cluster-scoped object was allowed: %#v", review.Findings)
	}
}

func TestHelmChangeRefusesARevokedOrExpiredSession(t *testing.T) {
	now := time.Now()
	frontend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"}
	binding := testBinding("frontend", frontend)
	current := testRelease("frontend", "ns-a", 1, frontend)
	target := testRelease("frontend", "ns-a", 2, frontend)

	cases := []struct {
		name    string
		session *SessionState
	}{
		{
			name: "revoked",
			session: &SessionState{
				UID: "session-uid", Owner: "alice", Phase: "Revoked",
				ExpiresAt: now.Add(time.Hour), Revoked: true,
			},
		},
		{
			name: "expired",
			session: &SessionState{
				UID: "session-uid", Owner: "alice", Phase: "Ready",
				ExpiresAt: now.Add(-time.Minute),
			},
		},
		{
			name: "replaced token",
			session: &SessionState{
				UID: "session-uid", Owner: "alice", Phase: "Ready",
				ExpiresAt: now.Add(time.Hour), TokenJTI: "old", CurrentTokenJTI: "new",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			review := ReviewChange(ReviewInput{
				Operation: OperationUpgrade,
				Binding:   binding,
				Policy:    Policy{Cluster: "cluster-a", Namespace: "ns-a"},
				Bindings:  []ReleaseBinding{binding},
				Current:   current,
				Target:    target,
				Session:   tc.session,
				Now:       now,
			})
			if review.Allowed {
				t.Fatalf("a %s session was allowed to change Helm", tc.name)
			}
			found := false
			for _, finding := range review.Findings {
				if finding.Fatal && finding.Code == "session.invalid" {
					found = true
				}
			}
			if !found {
				t.Fatalf("the session refusal is missing: %#v", review.Findings)
			}
		})
	}
}

func TestHelmChangeRefusesAnUnboundRelease(t *testing.T) {
	now := time.Now()
	frontend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"}
	binding := testBinding("frontend", frontend)
	otherBinding := testBinding("other")
	current := testRelease("frontend", "ns-a", 1, frontend)
	target := testRelease("frontend", "ns-a", 2, frontend)

	review := ReviewChange(ReviewInput{
		Operation: OperationUpgrade,
		Binding:   binding,
		Policy:    Policy{Cluster: "cluster-a", Namespace: "ns-a"},
		Bindings:  []ReleaseBinding{otherBinding},
		Current:   current,
		Target:    target,
		Session:   testSession(now),
		Now:       now,
	})
	if review.Allowed {
		t.Fatalf("an unbound release was allowed to change")
	}
}

func TestHelmChangeHonoursExplicitSelection(t *testing.T) {
	now := time.Now()
	frontend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"}
	backend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "backend"}
	binding := testBinding("frontend", frontend)
	current := testRelease("frontend", "ns-a", 1, frontend)
	target := testRelease("frontend", "ns-a", 2, frontend, backend)

	review := ReviewChange(ReviewInput{
		Operation: OperationUpgrade,
		Binding:   binding,
		Policy: Policy{
			Cluster:          "cluster-a",
			Namespace:        "ns-a",
			AllowedResources: []ResourceRef{frontend},
		},
		Bindings: []ReleaseBinding{binding},
		Current:  current,
		Target:   target,
		Session:  testSession(now),
		Now:      now,
	})
	if review.Allowed {
		t.Fatalf("an upgrade outside the explicit selection was allowed: %#v", review.Findings)
	}
}

func TestHelmChangeRefusesPlatformProtectedKinds(t *testing.T) {
	now := time.Now()
	frontend := ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns-a", Name: "frontend"}
	sessionObject := ResourceRef{APIVersion: "app.kubecube.io/v1", Kind: "AgentSession", Namespace: "ns-a", Name: "other"}
	binding := testBinding("frontend", frontend)
	current := testRelease("frontend", "ns-a", 1, frontend)
	target := testRelease("frontend", "ns-a", 2, frontend, sessionObject)

	review := ReviewChange(ReviewInput{
		Operation: OperationUpgrade,
		Binding:   binding,
		Policy:    Policy{Cluster: "cluster-a", Namespace: "ns-a"},
		Bindings:  []ReleaseBinding{binding},
		Current:   current,
		Target:    target,
		Session:   testSession(now),
		Now:       now,
	})
	if review.Allowed {
		t.Fatalf("an upgrade touching a platform-protected kind was allowed: %#v", review.Findings)
	}
}
