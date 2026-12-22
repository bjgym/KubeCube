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
	"sort"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	// maxPermissionOptionNamespaces bounds one selector read. The console sends
	// the namespaces the form currently targets; a wider query is an enumeration
	// request rather than a dialog hint.
	maxPermissionOptionNamespaces = 8

	// maxPermissionOptionPairs bounds the label and annotation hints. The full
	// object selector already lists every object up to maxGroupObjects; unique
	// metadata pairs can outgrow that list on annotation-heavy namespaces.
	maxPermissionOptionPairs = 200
)

// permissionOptionKindView is one type the authorization editor offers.
type permissionOptionKindView struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

// permissionOptionObjectView is one object a person can name exactly.
//
// The UID is what makes the object stable across a delete and recreate, so a
// picker fills it whenever the cluster supplies it. The labels and annotations
// to select from are aggregated once in the snapshot's pair lists.
type permissionOptionObjectView struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
}

// permissionOptionPair is one key=value hint from the selected objects.
type permissionOptionPair struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// permissionOptionSnapshot is everything the editor needs from the member
// cluster: the listable kinds, the selectable objects and the metadata pairs
// those objects carry.
type permissionOptionSnapshot struct {
	Kinds              []permissionOptionKindView   `json:"kinds"`
	Objects            []permissionOptionObjectView `json:"objects"`
	Labels             []permissionOptionPair       `json:"labels"`
	Annotations        []permissionOptionPair       `json:"annotations"`
	Truncated          bool                         `json:"truncated"`
	SelectorsTruncated bool                         `json:"selectorsTruncated"`
}

// permissionOptionsFor reads the options for one group. It is a variable so a
// test can supply a member snapshot without building impersonated clients.
var permissionOptionsFor = readPermissionOptions

// listPermissionOptions answers the pickable scopes for one group's manual
// authorization editor.
//
// The gate is the permission to create an authorization in the group's
// namespace: a caller who cannot save the form has no reason to enumerate the
// objects it could name. Reads run as that caller in the member cluster, so a
// kind or object the caller may not list is absent rather than disclosed; the
// editor's manual inputs remain the fallback for those gaps.
func (h *Handler) listPermissionOptions(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.CreateVerb, addr.MemberNamespace, "agentpermissions", "") {
		return
	}

	namespaces, err := permissionOptionNamespaces(c.Query("namespaces"), addr.MemberNamespace)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	selectedKinds, err := permissionOptionKinds(c.Query("kinds"))
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	snapshot, err := permissionOptionsFor(c.Request.Context(), group, user, namespaces, selectedKinds)
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the authorization options: %s", err.Error())
		return
	}
	succeed(c, gin.H{
		"group":              group.Name,
		"namespace":          addr.MemberNamespace,
		"cluster":            group.Spec.Cluster,
		"groupUID":           string(group.UID),
		"kinds":              snapshot.Kinds,
		"objects":            snapshot.Objects,
		"labels":             snapshot.Labels,
		"annotations":        snapshot.Annotations,
		"count":              len(snapshot.Objects),
		"truncated":          snapshot.Truncated,
		"selectorsTruncated": snapshot.SelectorsTruncated,
	})
}

// permissionOptionNamespaces turns the comma-separated form scope into the
// namespaces one option read may walk.
//
// The group's namespace is the default because that is where its members and
// sessions live. A namespace the form names explicitly must still be a valid
// namespace label; the member's RBAC is what decides whether its objects are
// visible.
func permissionOptionNamespaces(query, fallback string) ([]string, error) {
	raw := splitPermissionOptionList(query)
	if len(raw) == 0 {
		raw = []string{fallback}
	}
	if len(raw) > maxPermissionOptionNamespaces {
		return nil, fmt.Errorf("the permission options reach %d namespaces; at most %d are supported",
			len(raw), maxPermissionOptionNamespaces)
	}

	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, namespace := range raw {
		if namespace == "" || seen[namespace] {
			continue
		}
		if problems := validation.IsDNS1123Label(namespace); len(problems) > 0 {
			return nil, fmt.Errorf("the namespace %q is not a valid namespace name: %s", namespace, strings.Join(problems, "; "))
		}
		seen[namespace] = true
		out = append(out, namespace)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the permission options name no namespace")
	}
	return out, nil
}

// permissionOptionKinds parses the kinds the form has already selected. They
// widen the object walk beyond the group's usual kinds so an exact object of a
// selected CRD can be picked without listing every CRD in the cluster.
func permissionOptionKinds(query string) ([]schema.GroupVersionKind, error) {
	raw := splitPermissionOptionList(query)
	out := make([]schema.GroupVersionKind, 0, len(raw))
	seen := map[string]bool{}
	for _, value := range raw {
		gvk, err := permission.ParseKind(value)
		if err != nil {
			return nil, fmt.Errorf("the selected kind %q is not a group/version/Kind or version/Kind string: %w", value, err)
		}
		key := permission.FormatKind(gvk)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, gvk)
	}
	return out, nil
}

// splitPermissionOptionList accepts the comma forms the console writes and
// keeps pasted whitespace-separated values usable.
func splitPermissionOptionList(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == '，' || unicode.IsSpace(r)
	})
}

// readPermissionOptions reads the member cluster through the owner's
// impersonated identity. Discovery failures fall back to the built-in useful
// kinds rather than emptying the dialog; the object walk skips any kind the
// caller may not list, which leaves manual entry in charge of that gap.
func readPermissionOptions(
	ctx context.Context,
	group *appv1.ResourceGroup,
	user string,
	namespaces []string,
	selectedKinds []schema.GroupVersionKind,
) (permissionOptionSnapshot, error) {
	access, err := memberAccessForRead(group.Spec.Cluster, user, "")
	if err != nil {
		return permissionOptionSnapshot{}, err
	}

	var lists []*metav1.APIResourceList
	if access.discovery != nil {
		// A partial answer is still useful; an empty one falls back to the
		// built-in kinds below so the dialog keeps a picker.
		discovered, _ := access.discovery.ServerPreferredNamespacedResources()
		if len(discovered) > 0 {
			lists = discovered
		}
	}

	allResources, objectResources := permissionOptionResources(lists, group, selectedKinds)
	objects, truncated := listPermissionOptionObjects(ctx, access.dynamic, namespaces, objectResources)
	return permissionOptionSnapshotFor(allResources, objects, truncated), nil
}

// permissionOptionResources selects what the kind and object pickers offer.
//
// Kinds are the group's usual types plus every namespaced kind discovery can
// resolve, without Secrets, Events, platform records, the group's denylist or
// kinds outside its allowedKinds. The group's scope is an authorization kind
// policy, so a manual grant can name only a kind a session could actually
// reach. Objects come from the group's usual types (or its allowedKinds when
// it has one) plus the kinds the form already selected, so choosing a CRD kind
// makes its objects pickable without listing every CRD on every dialog open.
func permissionOptionResources(
	lists []*metav1.APIResourceList,
	group *appv1.ResourceGroup,
	selectedKinds []schema.GroupVersionKind,
) ([]candidateResource, []candidateResource) {
	all := append([]candidateResource{}, defaultCandidateResources(group)...)
	all = append(all, permissionOptionDiscoveredResources(lists, group)...)
	all = permissionOptionAllowedResources(group, all)
	all = uniqueCandidateResources(all)
	sortCandidateResources(all)

	objectResources := append([]candidateResource{}, defaultCandidateResources(group)...)
	if len(group.Spec.Scope.AllowedKinds) > 0 {
		if len(lists) == 0 {
			// Without discovery only the built-in resources can be resolved.
			// Keep the allowed built-in kinds so the picker still works, while
			// a custom allowed kind stays reachable through manual entry.
			objectResources = permissionOptionAllowedResources(group, objectResources)
		} else {
			objectResources = candidateResourcesFor(lists, group)
		}
	}

	if len(selectedKinds) > 0 {
		byKind := make(map[string]candidateResource, len(all))
		for _, resource := range all {
			gvk := resource.gvr.GroupVersion().WithKind(resource.kind)
			byKind[permission.FormatKind(gvk)] = resource
		}
		for _, gvk := range selectedKinds {
			if resource, ok := byKind[permission.FormatKind(gvk)]; ok {
				objectResources = append(objectResources, resource)
			}
		}
	}
	// A form may pre-select a kind this group's policy refuses; the kind
	// policy still wins over the grant being edited.
	objectResources = permissionOptionAllowedResources(group, objectResources)
	return all, uniqueCandidateResources(objectResources)
}

// permissionOptionAllowedResources keeps only kinds the group's authorization
// kind policy allows: a kind on deniedKinds is refused, and a non-empty
// allowedKinds limits reach to the kinds it names.
func permissionOptionAllowedResources(group *appv1.ResourceGroup, resources []candidateResource) []candidateResource {
	allowed := map[schema.GroupKind]bool{}
	if len(group.Spec.Scope.AllowedKinds) > 0 {
		for _, gk := range scopeKinds(group.Spec.Scope.AllowedKinds) {
			allowed[gk] = true
		}
	}
	denied := map[schema.GroupKind]bool{}
	for _, gk := range scopeKinds(group.Spec.Scope.DeniedKinds) {
		denied[gk] = true
	}
	out := make([]candidateResource, 0, len(resources))
	for _, resource := range resources {
		gk := schema.GroupKind{Group: resource.gvr.Group, Kind: resource.kind}
		if denied[gk] {
			continue
		}
		if len(allowed) > 0 && !allowed[gk] {
			continue
		}
		out = append(out, resource)
	}
	return out
}

// permissionOptionDiscoveredResources turns preferred namespaced discovery
// into candidate resource types. The group's allowedKinds is applied by the
// caller (permissionOptionAllowedResources); Secrets, Events and the
// platform/plumbing denylist are never offered.
func permissionOptionDiscoveredResources(
	lists []*metav1.APIResourceList,
	group *appv1.ResourceGroup,
) []candidateResource {
	denied := map[schema.GroupKind]bool{}
	for _, gk := range scopeKinds(group.Spec.Scope.DeniedKinds) {
		denied[gk] = true
	}

	out := make([]candidateResource, 0, len(lists))
	seen := map[schema.GroupVersionResource]bool{}
	for _, list := range lists {
		if list == nil {
			continue
		}
		groupVersion, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			continue
		}
		for _, resource := range list.APIResources {
			if resource.Name == "" || strings.Contains(resource.Name, "/") || resource.Kind == "" || !resource.Namespaced {
				continue
			}
			gk := schema.GroupKind{Group: groupVersion.Group, Kind: resource.Kind}
			if resource.Kind == "Secret" || resource.Kind == "Event" ||
				candidateDeniedKinds[gk] || denied[gk] {
				continue
			}
			gvr := schema.GroupVersionResource{
				Group:    groupVersion.Group,
				Version:  groupVersion.Version,
				Resource: resource.Name,
			}
			if seen[gvr] {
				continue
			}
			seen[gvr] = true
			out = append(out, candidateResource{gvr: gvr, kind: resource.Kind})
		}
	}
	return out
}

// listPermissionOptionObjects walks the selected namespaces for the selected
// resources. Every object is eligible, including objects already in the group
// and owned children: an authorization can widen or narrow any object, unlike
// a membership declaration. The walk is capped so a large namespace cannot
// turn the dialog hint into an unbounded scan.
func listPermissionOptionObjects(
	ctx context.Context,
	client dynamic.Interface,
	namespaces []string,
	resources []candidateResource,
) ([]*unstructured.Unstructured, bool) {
	objects := make([]*unstructured.Unstructured, 0, 64)
	truncated := false
	for index, namespace := range namespaces {
		listed := listCandidateResources(ctx, client, namespace, resources)
		remaining := maxGroupObjects - len(objects)
		if remaining <= 0 {
			truncated = len(listed) > 0 || index < len(namespaces)
			break
		}
		if len(listed) > remaining {
			truncated = true
			listed = listed[:remaining]
		}
		objects = append(objects, listed...)
		if len(objects) >= maxGroupObjects && index < len(namespaces)-1 {
			truncated = true
			break
		}
	}
	return objects, truncated
}

// permissionOptionSnapshotFor turns the read result into the bounded view the
// endpoint returns. Secrets and platform records are filtered again here so a
// caller injecting objects cannot widen the surface by bypassing the resource
// walk.
func permissionOptionSnapshotFor(
	resources []candidateResource,
	objects []*unstructured.Unstructured,
	truncated bool,
) permissionOptionSnapshot {
	views, labels, annotations, objectTruncated, selectorsTruncated := permissionOptionObjectViews(objects)
	return permissionOptionSnapshot{
		Kinds:              permissionOptionKindViews(resources),
		Objects:            views,
		Labels:             labels,
		Annotations:        annotations,
		Truncated:          truncated || objectTruncated,
		SelectorsTruncated: selectorsTruncated,
	}
}

// permissionOptionObjectViews extracts object identity and metadata hints. The
// returned object flag means the object list was capped; the selector flag
// means either metadata pair list was capped.
func permissionOptionObjectViews(
	objects []*unstructured.Unstructured,
) ([]permissionOptionObjectView, []permissionOptionPair, []permissionOptionPair, bool, bool) {
	views := make([]permissionOptionObjectView, 0, len(objects))
	labelMap := map[string]permissionOptionPair{}
	annotationMap := map[string]permissionOptionPair{}
	truncated := false
	for _, object := range objects {
		if object == nil {
			continue
		}
		if len(views) >= maxGroupObjects {
			truncated = true
			break
		}
		kind := object.GetKind()
		name := object.GetName()
		apiVersion := object.GetAPIVersion()
		if apiVersion == "" || kind == "" || name == "" {
			continue
		}
		if kind == "Secret" || kind == "Event" ||
			candidateDeniedKinds[object.GroupVersionKind().GroupKind()] {
			continue
		}
		views = append(views, permissionOptionObjectView{
			APIVersion: apiVersion,
			Kind:       kind,
			Namespace:  object.GetNamespace(),
			Name:       name,
			UID:        string(object.GetUID()),
		})
		addPermissionOptionPairs(labelMap, object.GetLabels())
		addPermissionOptionPairs(annotationMap, object.GetAnnotations())
	}
	sort.SliceStable(views, func(i, j int) bool {
		left, right := views[i], views[j]
		if left.Namespace != right.Namespace {
			return left.Namespace < right.Namespace
		}
		if left.Kind != right.Kind {
			return left.Kind < right.Kind
		}
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		return left.APIVersion < right.APIVersion
	})

	labels, labelsTruncated := permissionOptionPairsFromMap(labelMap)
	annotations, annotationsTruncated := permissionOptionPairsFromMap(annotationMap)
	return views, labels, annotations, truncated, labelsTruncated || annotationsTruncated
}

func addPermissionOptionPairs(target map[string]permissionOptionPair, entries map[string]string) {
	for key, value := range entries {
		if key == "" || value == "" {
			continue
		}
		target[key+"\x00"+value] = permissionOptionPair{Key: key, Value: value}
	}
}

func permissionOptionPairsFromMap(
	entries map[string]permissionOptionPair,
) ([]permissionOptionPair, bool) {
	out := make([]permissionOptionPair, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].Value < out[j].Value
	})
	if len(out) > maxPermissionOptionPairs {
		return out[:maxPermissionOptionPairs], true
	}
	return out, false
}

func permissionOptionKindViews(resources []candidateResource) []permissionOptionKindView {
	out := make([]permissionOptionKindView, 0, len(resources))
	seen := map[string]bool{}
	for _, resource := range resources {
		apiVersion := resource.gvr.GroupVersion().String()
		key := apiVersion + "/" + resource.kind
		if apiVersion == "" || resource.kind == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, permissionOptionKindView{APIVersion: apiVersion, Kind: resource.kind})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].APIVersion < out[j].APIVersion
	})
	return out
}

func uniqueCandidateResources(resources []candidateResource) []candidateResource {
	out := make([]candidateResource, 0, len(resources))
	seen := map[schema.GroupVersionResource]bool{}
	for _, resource := range resources {
		if resource.kind == "" || resource.gvr.Version == "" || seen[resource.gvr] {
			continue
		}
		seen[resource.gvr] = true
		out = append(out, resource)
	}
	return out
}

func sortCandidateResources(resources []candidateResource) {
	sort.SliceStable(resources, func(i, j int) bool {
		if resources[i].kind != resources[j].kind {
			return resources[i].kind < resources[j].kind
		}
		left := resources[i].gvr.GroupVersion().String()
		right := resources[j].gvr.GroupVersion().String()
		if left != right {
			return left < right
		}
		return resources[i].gvr.Resource < resources[j].gvr.Resource
	})
}
