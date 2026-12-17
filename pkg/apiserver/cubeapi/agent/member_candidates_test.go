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
// namespace. Members and their derived objects are already represented by the
// member list; Secrets, Events, denied kinds, other groups' members and
// materialized copies are not candidates.
func TestMemberCandidatesOfferOnlyDeclarableObjects(t *testing.T) {
	group := groupObject()
	group.Spec.Scope.DeniedKinds = []string{"Service"}
	startPlatform(t, []client.Object{group}, nil)

	var asked *authorizer.AttributesRecord
	withAuthorize(t, func(_ context.Context, _ string, _ string, attrs authorizer.Attributes) error {
		asked, _ = attrs.(*authorizer.AttributesRecord)
		return nil
	})
	withCandidateObjects(t, []*unstructured.Unstructured{
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web",
			map[string]string{resourcegroup.Label: testGroupUID}),
		ownedBy("apps/v1", "ReplicaSet", testNamespace, "web-6d8f", "apps/v1", "Deployment", "web"),
		ownedBy("v1", "Pod", testNamespace, "web-6d8f-x2k", "apps/v1", "ReplicaSet", "web-6d8f"),
		// A child of an object outside the group is still a child; the picker
		// offers its owner, not every replica, and manual entry remains the way
		// to name a child directly.
		ownedBy("v1", "Pod", testNamespace, "other-pod-x2k", "apps/v1", "ReplicaSet", "other-rs"),
		unstructuredObject("apps/v1", "Deployment", testNamespace, "api", nil),
		unstructuredObject("v1", "ConfigMap", testNamespace, "settings", nil),
		unstructuredObject("v1", "Service", testNamespace, "web-svc", nil),
		unstructuredObject("v1", "Pod", testNamespace, "standalone-pod", nil),
		unstructuredObject("v1", "Secret", testNamespace, "registry", nil),
		unstructuredObject("v1", "Event", testNamespace, "web-event", nil),
		unstructuredObject("app.kubecube.io/v1", "AgentSession", testNamespace, "sess-1", nil),
		unstructuredObject("rbac.authorization.k8s.io/v1", "RoleBinding", testNamespace, "team-binding", nil),
		unstructuredObject("v1", "ServiceAccount", testNamespace, "default", nil),
		unstructuredObject("apps/v1", "Deployment", testNamespace, "taken",
			map[string]string{resourcegroup.Label: "another-group-uid"}),
		unstructuredObject("v1", "ConfigMap", testNamespace, "copy",
			map[string]string{constants.MaterializedFromLabel: "demo-space1"}),
		unstructuredObject("v1", "PersistentVolumeClaim", testNamespace, "data", nil),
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

	want := []string{"ConfigMap/settings", "Deployment/api", "Pod/standalone-pod"}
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
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web",
			map[string]string{resourcegroup.Label: testGroupUID}),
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

// A namespace-grain group reads candidates through the stored credential in its
// member namespace, answers the logical namespace, and keeps the same
// platform-administrator boundary as every other grain operation.
func TestGrainMemberCandidatesAddressLogicalNamespace(t *testing.T) {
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
