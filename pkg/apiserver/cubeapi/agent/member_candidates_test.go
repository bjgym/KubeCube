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

package agent

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func TestCandidateResourcesForUsesUsefulKindsAndHonoursGroupScope(t *testing.T) {
	lists := []*metav1.APIResourceList{
		{
			GroupVersion: "apps/v1",
			APIResources: []metav1.APIResource{
				{Name: "deployments", Kind: "Deployment", Verbs: metav1.Verbs{"get", "list"}},
				{Name: "deployments/status", Kind: "Deployment", Verbs: metav1.Verbs{"get"}},
				{Name: "statefulsets", Kind: "StatefulSet", Verbs: metav1.Verbs{"list"}},
			},
		},
		{
			GroupVersion: "v1",
			APIResources: []metav1.APIResource{
				{Name: "configmaps", Kind: "ConfigMap", Verbs: metav1.Verbs{"list"}},
				{Name: "pods", Kind: "Pod", Verbs: metav1.Verbs{"list"}},
				{Name: "secrets", Kind: "Secret", Verbs: metav1.Verbs{"list"}},
				{Name: "serviceaccounts", Kind: "ServiceAccount", Verbs: metav1.Verbs{"list"}},
			},
		},
		{
			GroupVersion: "metrics.k8s.io/v1beta1",
			APIResources: []metav1.APIResource{
				{Name: "pods", Kind: "PodMetrics", Verbs: metav1.Verbs{"list"}},
			},
		},
		{
			GroupVersion: "example.com/v1",
			APIResources: []metav1.APIResource{
				{Name: "widgets", Kind: "Widget", Verbs: metav1.Verbs{"list"}},
			},
		},
	}

	keys := func(resources []candidateResource) []string {
		out := make([]string, 0, len(resources))
		for _, resource := range resources {
			out = append(out, resource.kind)
		}
		return out
	}

	// No allowedKinds: the picker reads the useful defaults only. Subresources,
	// Secrets, ServiceAccounts, metrics and custom kinds are left out, and the
	// duplicate ConfigMap entry is read once.
	defaultGroup := &appv1.ResourceGroup{}
	if got := keys(candidateResourcesFor(lists, defaultGroup)); strings.Join(got, ",") != "Deployment,StatefulSet,ConfigMap,Pod" {
		t.Errorf("default candidate kinds = %v, want Deployment,StatefulSet,ConfigMap,Pod", got)
	}
	resources := candidateResourcesFor(lists, defaultGroup)
	if len(resources) != 4 || resources[2].gvr.Resource != "configmaps" || resources[2].gvr.Version != "v1" {
		t.Errorf("default candidate resources = %+v", resources)
	}

	// A group's allowedKinds replaces the default list, including a custom
	// resource; the group's own denylist, Secret/Event and the plumbing filter
	// still narrow it.
	scoped := &appv1.ResourceGroup{}
	scoped.Spec.Scope.AllowedKinds = []string{"apps/Deployment", "example.com/Widget", "Secret"}
	scoped.Spec.Scope.DeniedKinds = []string{"example.com/Widget"}
	if got := keys(candidateResourcesFor(lists, scoped)); strings.Join(got, ",") != "Deployment" {
		t.Errorf("scoped candidate kinds = %v, want Deployment", got)
	}

	allowedCustom := &appv1.ResourceGroup{}
	allowedCustom.Spec.Scope.AllowedKinds = []string{"example.com/Widget"}
	if got := keys(candidateResourcesFor(lists, allowedCustom)); strings.Join(got, ",") != "Widget" {
		t.Errorf("custom allowed candidate kinds = %v, want Widget", got)
	}

	deniedDefault := &appv1.ResourceGroup{}
	deniedDefault.Spec.Scope.DeniedKinds = []string{"apps/Deployment"}
	if got := keys(candidateResourcesFor(lists, deniedDefault)); strings.Join(got, ",") != "StatefulSet,ConfigMap,Pod" {
		t.Errorf("denied default candidate kinds = %v, want StatefulSet,ConfigMap,Pod", got)
	}

	// The default picker path uses the fixed useful kinds without discovery and
	// honours the same denylist.
	if got := keys(defaultCandidateResources(&appv1.ResourceGroup{})); len(got) != 10 || got[0] != "Deployment" || got[9] != "Pod" {
		t.Errorf("fixed candidate kinds = %v, want the ten default kinds", got)
	}
	if got := keys(defaultCandidateResources(deniedDefault)); strings.Join(got, ",") != "StatefulSet,DaemonSet,Job,CronJob,ConfigMap,Service,Ingress,NetworkPolicy,Pod" {
		t.Errorf("denied fixed candidate kinds = %v", got)
	}
}

// TestMemberCandidatesOfferOnlyDeclarableObjects pins the picker's contract:
// the list is what the declaration rules would accept next, not the whole
// namespace. Environment anchors and ordinary Kubernetes or custom resources
// are candidates; Secrets, Events, platform records, members and their derived
// objects, another group's members and materialized copies are not.
func TestMemberCandidatesOfferOnlyDeclarableObjects(t *testing.T) {
	group := groupObject()
	group.Spec.TemplatePolicy.AllowedEnvironmentTemplates = []string{"node-mysql"}
	startPlatform(t, []client.Object{group}, nil)

	var asked *authorizer.AttributesRecord
	withAuthorize(t, func(_ context.Context, _ string, _ string, attrs authorizer.Attributes) error {
		asked, _ = attrs.(*authorizer.AttributesRecord)
		return nil
	})
	withCandidateObjects(t, []*unstructured.Unstructured{
		// already a member of this group
		anchorObject(testNamespace, "env-member", "node-mysql", map[string]string{resourcegroup.Label: testGroupUID}),
		// an anchor with an allowed template, and another one
		anchorObject(testNamespace, "env-a", "node-mysql", nil),
		anchorObject(testNamespace, "env-b", "node-mysql", nil),
		// an anchor whose template this group does not allow
		anchorObject(testNamespace, "env-other-template", "other", nil),
		// an anchor that names no template, while the group's policy needs one
		anchorObject(testNamespace, "env-no-template", "", nil),
		// an anchor already in another group
		anchorObject(testNamespace, "env-taken", "node-mysql", map[string]string{resourcegroup.Label: "another-group-uid"}),
		// a materialized copy is never a declaration
		anchorObject(testNamespace, "env-copy", "node-mysql", map[string]string{constants.MaterializedFromLabel: "demo-space1"}),
		// ordinary Kubernetes resources and custom resources are declarable too
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", nil),
		unstructuredObject("example.com/v1", "Widget", testNamespace, "cart", nil),
		ownedBy("v1", "Pod", testNamespace, "other-pod-x2k", "apps/v1", "ReplicaSet", "other-rs"),
		unstructuredObject("v1", "ConfigMap", testNamespace, "settings", nil),
		unstructuredObject("v1", "Service", testNamespace, "web-svc", nil),
		unstructuredObject("v1", "Secret", testNamespace, "registry", nil),
		unstructuredObject("app.kubecube.io/v1", "AgentSession", testNamespace, "sess-1", nil),
	})

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/resourcegroups/"+testNamespace+"/"+testGroupName+"/members/candidates?cluster="+testCluster,
		testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET member candidates = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Group      string `json:"group"`
		Namespace  string `json:"namespace"`
		Cluster    string `json:"cluster"`
		GroupUID   string `json:"groupUID"`
		Count      int    `json:"count"`
		Candidates []struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Namespace  string `json:"namespace"`
			Name       string `json:"name"`
		} `json:"candidates"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Group != testGroupName || answer.Namespace != testNamespace || answer.Cluster != testCluster || answer.GroupUID != testGroupUID {
		t.Errorf("answer identity = group %q namespace %q cluster %q uid %q", answer.Group, answer.Namespace, answer.Cluster, answer.GroupUID)
	}

	want := []string{
		"AgentEnvironment/env-a", "AgentEnvironment/env-b",
		"ConfigMap/settings", "Deployment/web", "Service/web-svc", "Widget/cart",
	}
	if answer.Count != len(want) || len(answer.Candidates) != len(want) {
		t.Fatalf("candidates = %d/%d, want %d: %+v", answer.Count, len(answer.Candidates), len(want), answer.Candidates)
	}
	for i, candidate := range answer.Candidates {
		got := candidate.Kind + "/" + candidate.Name
		if got != want[i] {
			t.Errorf("candidate[%d] = %q, want %q", i, got, want[i])
		}
		if candidate.Namespace != testNamespace {
			t.Errorf("candidate %s namespace = %q, want %q", got, candidate.Namespace, testNamespace)
		}
	}

	if asked == nil {
		t.Fatal("the candidate read was not authorized")
	}
	if asked.Verb != constants.CreateVerb || asked.Resource != "resourcegroups" || asked.Subresource != "members" {
		t.Errorf("candidate authorization asked %s %s/%s, want create resourcegroups/members", asked.Verb, asked.Resource, asked.Subresource)
	}
	if asked.Namespace != testNamespace {
		t.Errorf("candidate authorization namespace = %q, want %q", asked.Namespace, testNamespace)
	}
}

func TestMemberCandidatesRequireDeclarationPermissionAndCaller(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	router := newManualRouter()
	path := "/api/v1/cube/resourcegroups/" + testNamespace + "/" + testGroupName + "/members/candidates?cluster=" + testCluster

	anonymous := perform(router, http.MethodGet, path, "", nil)
	if anonymous.Code != http.StatusUnauthorized {
		t.Errorf("GET candidates without a caller = %d, want 401: %s", anonymous.Code, anonymous.Body.String())
	}

	withAuthorize(t, func(context.Context, string, string, authorizer.Attributes) error {
		return fmt.Errorf("forbidden: no rule allows it")
	})
	denied := perform(router, http.MethodGet, path, testUser, nil)
	if denied.Code != http.StatusForbidden {
		t.Errorf("GET candidates without declaration permission = %d, want 403: %s", denied.Code, denied.Body.String())
	}
}

func TestMemberCandidatesAnswerAnEmptyList(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withCandidateObjects(t, []*unstructured.Unstructured{
		anchorObject(testNamespace, "env-1", "node-mysql", map[string]string{resourcegroup.Label: testGroupUID}),
	})

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/resourcegroups/"+testNamespace+"/"+testGroupName+"/members/candidates?cluster="+testCluster,
		testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET candidates = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), `"candidates":[]`) {
		t.Errorf("an empty candidate list was not encoded as []: %s", recorder.Body.String())
	}
}

// A namespace-grain group cannot host an environment anchor, but a person can
// still declare ordinary Kubernetes and custom resources into it.
func TestGrainMemberCandidatesListOrdinaryResources(t *testing.T) {
	storage := agentgrain.StorageNamespaceFor(grainUID, grainNS)
	startGrainPlatform(t, []client.Object{grainGroup(storage)}, nil)
	withCandidateObjects(t, []*unstructured.Unstructured{
		unstructuredObject("apps/v1", "Deployment", grainNS, "web",
			map[string]string{resourcegroup.Label: grainGroupUID}),
		unstructuredObject("apps/v1", "Deployment", grainNS, "api", nil),
		unstructuredObject("v1", "ConfigMap", grainNS, "settings", nil),
		unstructuredObject("v1", "Secret", grainNS, "registry", nil),
	})
	router := newManualRouter()
	path := "/api/v1/cube/resourcegroups/gym/shop-web/members/candidates?cluster=sit-98"

	recorder := perform(router, http.MethodGet, path, grainUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET grain candidates = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Namespace  string `json:"namespace"`
		GroupUID   string `json:"groupUID"`
		Count      int    `json:"count"`
		Candidates []struct {
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"candidates"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Namespace != grainNS || answer.GroupUID != grainGroupUID {
		t.Errorf("grain candidate identity = namespace %q uid %q", answer.Namespace, answer.GroupUID)
	}
	if answer.Count != 2 || len(answer.Candidates) != 2 {
		t.Fatalf("grain candidates = %+v, want ConfigMap/settings and Deployment/api", answer.Candidates)
	}
	for _, candidate := range answer.Candidates {
		if candidate.Namespace != grainNS {
			t.Errorf("grain candidate %s/%s namespace = %q, want %q", candidate.Kind, candidate.Name, candidate.Namespace, grainNS)
		}
	}
	if strings.Contains(recorder.Body.String(), storage) {
		t.Errorf("the candidate answer exposed the storage namespace: %s", recorder.Body.String())
	}

	other := perform(router, http.MethodGet, path, grainOtherUser, nil)
	if other.Code != http.StatusForbidden {
		t.Errorf("GET grain candidates as non-admin = %d, want 403: %s", other.Code, other.Body.String())
	}

	noCluster := perform(router, http.MethodGet,
		"/api/v1/cube/resourcegroups/gym/shop-web/members/candidates", grainUser, nil)
	if noCluster.Code != http.StatusNotFound {
		t.Errorf("GET grain candidates without cluster = %d, want 404", noCluster.Code)
	}
}
