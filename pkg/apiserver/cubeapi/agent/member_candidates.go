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
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/kinds"
)

// memberCandidateView is one object a person can declare next.
//
// It carries the same identity fields as a member view so a candidate can be
// turned into a declaration without translating its vocabulary. Candidates are
// not members, so the member-only fields (class and derivedFrom) are absent.
type memberCandidateView struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	// EnvironmentName and TemplateName are the anchor's own display name and
	// template name, for an environment anchor candidate.
	EnvironmentName string `json:"environmentName,omitempty"`
	TemplateName    string `json:"templateName,omitempty"`
}

// candidateDeniedKinds are namespaced kinds neither the member picker nor the
// permission-option picker offers because they are platform records or
// namespace plumbing rather than objects a group or an authorization is formed
// around.
var candidateDeniedKinds = map[schema.GroupKind]bool{
	{Group: "app.kubecube.io", Kind: "ResourceGroup"}:         true,
	{Group: "app.kubecube.io", Kind: "AgentSession"}:          true,
	{Group: "app.kubecube.io", Kind: "AgentPermission"}:       true,
	{Group: "app.kubecube.io", Kind: "PermissionRequest"}:     true,
	{Group: "app.kubecube.io", Kind: "ChangeRequest"}:         true,
	{Group: "metrics.k8s.io", Kind: "PodMetrics"}:             true,
	{Group: "metrics.k8s.io", Kind: "NodeMetrics"}:            true,
	{Group: "rbac.authorization.k8s.io", Kind: "Role"}:        true,
	{Group: "rbac.authorization.k8s.io", Kind: "RoleBinding"}: true,
	{Group: "", Kind: "ServiceAccount"}:                       true,
	{Group: "", Kind: "Endpoints"}:                            true,
	{Group: "", Kind: "ResourceQuota"}:                        true,
	{Group: "", Kind: "LimitRange"}:                           true,
	{Group: "discovery.k8s.io", Kind: "EndpointSlice"}:        true,
}

// defaultCandidateKinds are the object kinds the permission-option picker
// lists for a group with no allowedKinds of its own. They are the workload,
// configuration, routing and policy objects a group is usually formed around;
// custom resources are offered when a group allows them, and any other
// namespaced kind stays reachable through manual entry. Listing only these
// kinds also keeps the picker fast on a cluster that serves hundreds of CRDs.
var defaultCandidateKinds = []schema.GroupKind{
	{Group: "apps", Kind: "Deployment"},
	{Group: "apps", Kind: "StatefulSet"},
	{Group: "apps", Kind: "DaemonSet"},
	{Group: "batch", Kind: "Job"},
	{Group: "batch", Kind: "CronJob"},
	{Group: "", Kind: "ConfigMap"},
	{Group: "", Kind: "Service"},
	{Group: "networking.k8s.io", Kind: "Ingress"},
	{Group: "networking.k8s.io", Kind: "NetworkPolicy"},
	{Group: "", Kind: "Pod"},
}

// fixedCandidateResources is the wire spelling of defaultCandidateKinds. The
// default picker path uses it directly so opening the dialog does not pay for
// discovery of every API group the member cluster happens to serve; a group
// that configures allowedKinds uses discovery for the kinds it names.
var fixedCandidateResources = []candidateResource{
	{gvr: schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, kind: "Deployment"},
	{gvr: schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, kind: "StatefulSet"},
	{gvr: schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, kind: "DaemonSet"},
	{gvr: schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}, kind: "Job"},
	{gvr: schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}, kind: "CronJob"},
	{gvr: schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}, kind: "ConfigMap"},
	{gvr: schema.GroupVersionResource{Version: "v1", Resource: "services"}, kind: "Service"},
	{gvr: schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"}, kind: "Ingress"},
	{gvr: schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}, kind: "NetworkPolicy"},
	{gvr: schema.GroupVersionResource{Version: "v1", Resource: "pods"}, kind: "Pod"},
}

// listMemberCandidates answers which objects in the group's namespace a person
// could declare next.
//
// The member list answers a stored fact; this answers the question that comes
// just before a declaration. It reads the namespaced objects in the group's
// namespace and applies the same declaration rules, so the picker cannot offer
// an object the declaration path would refuse. Environment anchors and ordinary
// Kubernetes or custom resources are all candidates; a child reached through an
// ownerReference is not, because it joins through its owner. Manual entry
// remains the fallback when a caller may not list a kind.
//
// The gate is the declaration verb rather than the group's read verb: a caller
// who may read a group sees its members, while a caller who may declare into it
// also sees what could join. On a namespace-grain member the same
// platform-administrator boundary answers and the walk uses the stored
// credential in the member namespace, never the pivot storage namespace.
func (h *Handler) listMemberCandidates(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.CreateVerb, addr.MemberNamespace, "resourcegroups", "members") {
		return
	}

	objects, err := candidateObjectsFor(c.Request.Context(), group, user)
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the group's namespace: %s", err.Error())
		return
	}

	candidates := memberCandidates(objects, group, addr.MemberNamespace)
	succeed(c, gin.H{
		"group":      group.Name,
		"namespace":  addr.MemberNamespace,
		"cluster":    group.Spec.Cluster,
		"groupUID":   string(group.UID),
		"candidates": candidates,
		"count":      len(candidates),
	})
}

// candidateObjectsFor reads the objects the picker considers for one group.
// It is a variable so a test can supply the namespace walk without a cluster.
var candidateObjectsFor = readCandidateObjects

// readCandidateObjects reads the namespaced objects in the group's namespace
// that the picker can consider. It uses the same discovery walk as the member
// list: a custom resource kind is a candidate exactly when the cluster serves
// it and the caller may list it, and no kind list has to be maintained beside
// the cluster. Objects owned by another object are returned here and dropped by
// memberCandidates, because they join through their owner instead.
func readCandidateObjects(ctx context.Context, group *appv1.ResourceGroup, user string) ([]*unstructured.Unstructured, error) {
	return readMemberObjects(ctx, group, user)
}

// defaultCandidateResources is fixedCandidateResources minus the kinds this
// group's denylist excludes.
func defaultCandidateResources(group *appv1.ResourceGroup) []candidateResource {
	denied := map[schema.GroupKind]bool{}
	for _, gk := range scopeKinds(group.Spec.Scope.DeniedKinds) {
		denied[gk] = true
	}
	out := make([]candidateResource, 0, len(fixedCandidateResources))
	for _, resource := range fixedCandidateResources {
		gk := schema.GroupKind{Group: resource.gvr.Group, Kind: resource.kind}
		if denied[gk] || candidateDeniedKinds[gk] {
			continue
		}
		out = append(out, resource)
	}
	return out
}

// listCandidateResources reads the chosen kinds in parallel and returns their
// items in the declared kind order. A kind the caller may not list is skipped,
// as in the full walk, so one forbidden CRD cannot fail the picker.
func listCandidateResources(
	ctx context.Context,
	client dynamic.Interface,
	namespace string,
	resources []candidateResource,
) []*unstructured.Unstructured {
	results := make([][]*unstructured.Unstructured, len(resources))
	var wait sync.WaitGroup
	for index, resource := range resources {
		wait.Add(1)
		go func(index int, resource candidateResource) {
			defer wait.Done()
			list, err := client.Resource(resource.gvr).Namespace(namespace).List(ctx, metav1.ListOptions{})
			if err != nil {
				return
			}
			items := make([]*unstructured.Unstructured, 0, len(list.Items))
			for i := range list.Items {
				item := &list.Items[i]
				if item.GetAPIVersion() == "" || item.GetKind() == "" {
					item.SetGroupVersionKind(resource.gvr.GroupVersion().WithKind(resource.kind))
				}
				items = append(items, item)
			}
			results[index] = items
		}(index, resource)
	}
	wait.Wait()

	out := make([]*unstructured.Unstructured, 0, 64)
	for _, items := range results {
		out = append(out, items...)
	}
	return out
}

// candidateResource is one listable resource type the picker should read.
type candidateResource struct {
	gvr  schema.GroupVersionResource
	kind string
}

// candidateResourcesFor selects the listable resource types for one group from
// what the member cluster serves. A group with allowedKinds is honoured as
// written (still without Secrets, Events and the candidate denylist); otherwise
// the permission-option picker reads defaultCandidateKinds.
func candidateResourcesFor(resourceLists []*metav1.APIResourceList, group *appv1.ResourceGroup) []candidateResource {
	wanted := map[schema.GroupKind]bool{}
	if len(group.Spec.Scope.AllowedKinds) > 0 {
		for _, gk := range scopeKinds(group.Spec.Scope.AllowedKinds) {
			wanted[gk] = true
		}
	} else {
		for _, gk := range defaultCandidateKinds {
			wanted[gk] = true
		}
	}
	denied := map[schema.GroupKind]bool{}
	for _, gk := range scopeKinds(group.Spec.Scope.DeniedKinds) {
		denied[gk] = true
	}

	out := make([]candidateResource, 0, len(wanted))
	seen := map[schema.GroupVersionResource]bool{}
	for _, resourceList := range resourceLists {
		groupVersion, err := schema.ParseGroupVersion(resourceList.GroupVersion)
		if err != nil {
			continue
		}
		for _, resource := range resourceList.APIResources {
			if strings.Contains(resource.Name, "/") || !lists(resource.Verbs) {
				continue
			}
			if resource.Kind == "Secret" || resource.Kind == "Event" {
				continue
			}
			gk := schema.GroupKind{Group: groupVersion.Group, Kind: resource.Kind}
			if !wanted[gk] || denied[gk] || candidateDeniedKinds[gk] {
				continue
			}
			gvr := schema.GroupVersionResource{Group: groupVersion.Group, Version: groupVersion.Version, Resource: resource.Name}
			if seen[gvr] {
				continue
			}
			seen[gvr] = true
			out = append(out, candidateResource{gvr: gvr, kind: resource.Kind})
		}
	}
	return out
}

// memberCandidates filters one namespace walk down to the objects a person can
// declare into one group.
//
// It applies the same declaration rules as the declare path (namespaced, in the
// group's namespace, not materialized, not already in this or another group,
// platform denylist; template policy for an environment anchor), and omits
// Secrets, Events, platform records and objects owned by another object. The
// result is sorted by kind and name so the API answer is stable and a picker
// can group it without depending on discovery order.
func memberCandidates(objects []*unstructured.Unstructured, group *appv1.ResourceGroup, namespace string) []memberCandidateView {
	inventory := resourcegroup.TakeInventory(objects, string(group.UID))
	members := make(map[resourcegroup.Ref]bool, len(inventory.Members()))
	for _, member := range inventory.Members() {
		members[member] = true
	}

	rules := resourcegroup.Group{
		UID:            string(group.UID),
		Namespace:      namespace,
		TemplatePolicy: group.Spec.TemplatePolicy,
	}

	out := make([]memberCandidateView, 0, len(objects))
	for _, object := range objects {
		if object == nil {
			continue
		}
		ref := resourcegroup.RefOf(object)
		if ref.Name == "" || ref.Kind == "" {
			continue
		}
		if ref.Kind == "Secret" || ref.Kind == "Event" {
			continue
		}
		if candidateDeniedKinds[object.GroupVersionKind().GroupKind()] {
			continue
		}
		if members[ref] {
			continue
		}
		declaration := resourcegroup.Declaration{Group: rules, Object: object}
		if declaration.Check() != "" {
			continue
		}
		// A child joins through its owner and is not offered on its own; the
		// owner is the candidate a person declares. An object already carrying a
		// label is excluded by the membership/conflict checks above, and manual
		// entry remains the route for a kind or child the caller cannot list.
		if len(object.GetOwnerReferences()) > 0 {
			continue
		}
		view := memberCandidateView{
			APIVersion: ref.APIVersion,
			Kind:       ref.Kind,
			Namespace:  ref.Namespace,
			Name:       ref.Name,
		}
		if resourcegroup.IsAnchor(object.GroupVersionKind().GroupKind()) {
			if spec, _, _ := unstructured.NestedMap(object.Object, "spec"); spec != nil {
				view.EnvironmentName, _ = spec["environmentName"].(string)
				view.TemplateName, _ = spec["templateName"].(string)
			}
		}
		out = append(out, view)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// scopeKinds reads the "kind" / "group/kind" vocabulary of a ResourceGroup's
// scope into the Membership rules' group-kind values.
func scopeKinds(values []string) []schema.GroupKind {
	out := make([]schema.GroupKind, 0, len(values))
	for _, value := range values {
		if gk := kinds.Parse(value); gk.Kind != "" {
			out = append(out, gk)
		}
	}
	return out
}
