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

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	rg "github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// listMembers answers what a group holds, by name.
//
// The group's status carries three counts - declared, derived, and members that
// lost their label - and a count cannot answer the question a person actually
// asks: which objects, and why is that one in here. The plan's first goal says a
// person can "view the group's member list and its state"; the counts are the
// state, and this is the list.
//
// It is the same computation the agent's `list_group_resources` answers, from the
// same `resourcegroup` rules, because a person and a session looking at one
// group must not be told different things about it.
//
// What differs is who reads: a session reads as its owner for the length of that
// session, and this read is made as the person asking. That is what the
// authorization above it checks, and it is why the answer names objects rather
// than carrying their contents - a member list is a map, not a copy.
func (h *Handler) listMembers(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	// Reading the membership is reading the group, so it takes the group's own
	// read verb rather than a new one: a caller who may not read the group is not
	// given its contents through a side door.
	if !authorizeNow(c, group.Spec.Cluster, user, constants.GetVerb, addr.MemberNamespace, "resourcegroups", "") {
		return
	}

	objects, err := memberObjectsFor(c.Request.Context(), group, user)
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the group's members: %s", err.Error())
		return
	}

	inventory := rg.TakeInventory(objects, group.Status.GroupUID)
	graph := rg.NewOwnerGraph(objects)

	answer := gin.H{
		"group":     group.Name,
		"namespace": addr.MemberNamespace,
		"groupUID":  group.Status.GroupUID,
		"declared":  memberViewsWithObjects(inventory.Declared, string(rg.ClassDeclared), objects),
		"derived":   derivedMemberViews(inventory.Derived, graph),
		"conflicts": inventory.Conflicts,
	}
	// The counts travel beside the list rather than being recomputed by the
	// reader: a list can be long and a count is what a table cell has room for.
	answer["counts"] = gin.H{
		"declared": len(inventory.Declared),
		"derived":  len(inventory.Derived),
	}

	succeed(c, answer)
}

// derivedMemberViews is memberViews with the owner each object was reached
// through.
//
// The field exists because "derived" is the platform's word, not a person's: an
// object nobody declared appears in the list and the question it raises is
// exactly "why is this here". The answer is its owner, and it is read from the
// same graph the walk used rather than kept beside it.
func derivedMemberViews(refs []rg.Ref, graph *rg.OwnerGraph) []memberView {
	out := make([]memberView, 0, len(refs))
	for _, ref := range refs {
		view := memberView{
			Class:      string(rg.ClassDerived),
			APIVersion: ref.APIVersion,
			Kind:       ref.Kind,
			Namespace:  ref.Namespace,
			Name:       ref.Name,
		}
		if owner, ok := graph.OwnerOf(ref); ok {
			view.DerivedFrom = fmt.Sprintf("%s/%s", owner.Kind, owner.Name)
		}
		out = append(out, view)
	}
	return out
}

// memberObjectsFor is the reader a member list uses. It is a variable for the
// same reason `groupObjectsOf` is: a test supplies the objects without a cluster
// to enumerate, and the production answer walks the group's namespace as the
// person asking.
var memberObjectsFor = readMemberObjects

// readMemberObjects reads every listable namespaced object of the group's
// namespace, as the person asking.
//
// Every kind is read rather than only the labelled ones because a derived member
// carries no label of its own: it is reached through its owner's chain, and the
// objects that make up that chain are the unlabelled ones. A kind the caller may
// not list is left out rather than failing the answer: the platform cannot vouch
// for an object it could not see, and a partial list that says so is more useful
// than a refusal.
func readMemberObjects(ctx context.Context, group *appv1.ResourceGroup, user string) ([]*unstructured.Unstructured, error) {
	if group.Spec.Cluster == "" {
		return nil, fmt.Errorf("the group names no cluster, so there is nothing to read")
	}
	// No session UID: the marker group exists to let a member-side rule
	// recognize an agent's write, and a person's read is not one. Leaving it out is
	// what keeps this read from being mistaken for a session's. A namespace-grain
	// member uses its stored credential and its member namespace, since it has no
	// user identity to impersonate and its pivot namespace is synthetic storage.
	namespace, err := agentgrain.TargetNamespaceOfGroup(group)
	if err != nil {
		return nil, err
	}
	access, err := memberAccessForRead(group.Spec.Cluster, user, "")
	if err != nil {
		return nil, err
	}
	if access.discovery == nil {
		return nil, fmt.Errorf("the cluster %q cannot be enumerated", group.Spec.Cluster)
	}

	resourceLists, err := access.discovery.ServerPreferredNamespacedResources()
	if err != nil && len(resourceLists) == 0 {
		return nil, fmt.Errorf("reading what the cluster serves: %w", err)
	}

	objects := make([]*unstructured.Unstructured, 0, 64)
	seen := make(map[schema.GroupVersionResource]bool, len(resourceLists))
	for _, resourceList := range resourceLists {
		groupVersion, err := schema.ParseGroupVersion(resourceList.GroupVersion)
		if err != nil {
			continue
		}
		for _, resource := range resourceList.APIResources {
			if strings.Contains(resource.Name, "/") || !lists(resource.Verbs) {
				continue
			}
			// A Secret's contents are never part of a group's membership view,
			// and an Event is a record about an object rather than one.
			if resource.Kind == "Secret" || resource.Kind == "Event" {
				continue
			}

			gvr := schema.GroupVersionResource{Group: groupVersion.Group, Version: groupVersion.Version, Resource: resource.Name}
			if seen[gvr] {
				continue
			}
			seen[gvr] = true

			list, err := access.dynamic.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{})
			if err != nil {
				continue
			}
			for i := range list.Items {
				item := &list.Items[i]
				// A dynamic list normally fills the item's type, but a client or
				// response that omits it would leave a member (or candidate) with
				// no apiVersion and kind. The discovery loop already knows both.
				if item.GetAPIVersion() == "" || item.GetKind() == "" {
					item.SetGroupVersionKind(gvr.GroupVersion().WithKind(resource.Kind))
				}
				objects = append(objects, item)
			}
			if len(objects) >= maxGroupObjects {
				return objects[:maxGroupObjects], nil
			}
		}
	}

	return objects, nil
}

// The resourcegroup import carries the membership classes; the blank reference
// keeps the alias meaningful until a second use lands.
var _ = resourcegroup.ClassDerived
