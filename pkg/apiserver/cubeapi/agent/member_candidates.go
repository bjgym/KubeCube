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
	"sort"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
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
}

// candidateDeniedKinds are namespaced kinds the picker never offers because
// they are platform records or namespace plumbing rather than objects a group
// is formed around. This is a discovery filter, not a declaration rule: the
// declaration path still accepts any namespaced kind outside the group's own
// denylist, and manual entry remains the way to name an unusual object.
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

// defaultCandidateKinds are the kinds the picker offers when the group has no
// allowedKinds list of its own. They are the workload, configuration, routing
// and policy objects a group is usually formed around; custom resources are
// offered when a group allows them, and any other namespaced kind stays
// reachable through manual entry. Listing only these kinds also keeps the
// picker fast on a cluster that serves hundreds of CRDs.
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
// just before a declaration. Both read the same namespace walk and apply the
// same membership rules, so the picker cannot offer an object the declaration
// path would refuse, and manual entry remains the fallback for a kind the
// caller may not list.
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

// readCandidateObjects reads only candidate kinds instead of walking every
// namespaced resource in the group's namespace.
//
// The member list has to walk every kind because a derived member can be any
// object reached through an owner chain. Candidates are different: an object
// with an ownerReference is a child and joins through its owner, so the picker
// only needs objects without an owner, in a small set of useful kinds. Reading
// those kinds is fast even when the cluster serves hundreds of CRDs, and the
// walk skips any object already labelled for a group.
func readCandidateObjects(ctx context.Context, group *appv1.ResourceGroup, user string) ([]*unstructured.Unstructured, error) {
	if group.Spec.Cluster == "" {
		return nil, fmt.Errorf("the group names no cluster, so there is nothing to read")
	}
	namespace, err := agentgrain.TargetNamespaceOfGroup(group)
	if err != nil {
		return nil, err
	}
	access, err := memberAccessForRead(group.Spec.Cluster, user, "")
	if err != nil {
		return nil, err
	}
	resources := defaultCandidateResources(group)
	if len(group.Spec.Scope.AllowedKinds) > 0 {
		if access.discovery == nil {
			return nil, fmt.Errorf("the cluster %q cannot be enumerated", group.Spec.Cluster)
		}
		resourceLists, err := access.discovery.ServerPreferredNamespacedResources()
		if err != nil && len(resourceLists) == 0 {
			return nil, fmt.Errorf("reading what the cluster serves: %w", err)
		}
		resources = candidateResourcesFor(resourceLists, group)
	}

	listed := listCandidateResources(ctx, access.dynamic, namespace, resources)
	objects := make([]*unstructured.Unstructured, 0, len(listed))
	for _, item := range listed {
		// A child joins through its owner, and an object already labelled for
		// any group is either a current member or another group's.
		if len(item.GetOwnerReferences()) > 0 {
			continue
		}
		if _, taken := resourcegroup.GroupOf(item); taken {
			continue
		}
		objects = append(objects, item)
		if len(objects) >= maxGroupObjects {
			return objects[:maxGroupObjects], nil
		}
	}
	return objects, nil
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
// the picker reads defaultCandidateKinds.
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
// An object already in the group is represented by the member list; a Secret or
// Event is never a member; an object with an ownerReference is a child of
// another object and joins through its owner, while a standalone object has no
// owner and stays selectable; and everything the resource-group declaration
// rules refuse - cluster-scoped objects, materialized copies, another group's
// member, a kind outside this group's allow/deny lists - is left out, as are
// the platform records and namespace plumbing in candidateDeniedKinds. The
// result is sorted by kind and name so the API answer is stable and a picker
// can group it without depending on discovery order.
func memberCandidates(objects []*unstructured.Unstructured, group *appv1.ResourceGroup, namespace string) []memberCandidateView {
	inventory := resourcegroup.TakeInventory(objects, string(group.UID))
	members := make(map[resourcegroup.Ref]bool, len(inventory.Members()))
	for _, member := range inventory.Members() {
		members[member] = true
	}

	rules := resourcegroup.Group{
		UID:          string(group.UID),
		Namespace:    namespace,
		AllowedKinds: scopeKinds(group.Spec.Scope.AllowedKinds),
		DeniedKinds:  scopeKinds(group.Spec.Scope.DeniedKinds),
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
		if len(object.GetOwnerReferences()) > 0 {
			continue
		}
		declaration := resourcegroup.Declaration{Group: rules, Object: object}
		if declaration.Check() != "" {
			continue
		}
		out = append(out, memberCandidateView{
			APIVersion: ref.APIVersion,
			Kind:       ref.Kind,
			Namespace:  ref.Namespace,
			Name:       ref.Name,
		})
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
