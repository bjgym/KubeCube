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

package resourcegroup

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Graph is what the closure walk needs to know about a cluster. It is an
// interface rather than a client so the rules below can be tested without one,
// and so the same walk serves the pivot, which holds the group, and the member
// cluster, which holds the objects.
type Graph interface {
	// Owners returns the objects a given object owns.
	Owners(ref Ref) []Ref

	// Group returns the group an object declares, if it declares one.
	Group(ref Ref) (string, bool)
}

// OwnerGraph answers the walk from a set of objects, which is what a controller
// holds after a list.
//
// Ownership is read from ownerReferences, which point from a child to its
// owner, so the graph indexes them the other way round. An owner reference
// carries no namespace, and Kubernetes requires an owner to be in the same
// namespace as the object it owns, so the child's namespace is the owner's.
//
// A Ref names an object, and a name can be deleted and created again, so an
// owner reference also carries the owner's UID. The graph keeps that UID beside
// each edge and compares it with the UID of the object the walk is at: a child
// whose owner was replaced by a new object holding the same name is not
// reachable from the new owner. UIDs do not enter Ref itself, because a Ref is
// also built from a route where no object was read, and equality there is what
// lets an authorization match a member.
type OwnerGraph struct {
	children map[Ref][]ownerEdge
	// parents is the same graph read the other way: one child has at most one
	// owner, and a reader asking "where did this object come from" needs the
	// answer rather than the walk that found it.
	parents  map[Ref]Ref
	declared map[Ref]string
	uids     map[Ref]string
}

// ownerEdge is one child reachable from an owner, with the UID the owner
// reference named.
type ownerEdge struct {
	ownerUID string
	child    Ref
}

// NewOwnerGraph indexes a set of objects by what each one owns.
func NewOwnerGraph(objs []*unstructured.Unstructured) *OwnerGraph {
	g := &OwnerGraph{
		children: make(map[Ref][]ownerEdge, len(objs)),
		parents:  make(map[Ref]Ref, len(objs)),
		declared: make(map[Ref]string, len(objs)),
		uids:     make(map[Ref]string, len(objs)),
	}

	for _, obj := range objs {
		if obj == nil {
			continue
		}

		child := RefOf(obj)
		if uid := string(obj.GetUID()); uid != "" {
			g.uids[child] = uid
		}
		// Every label is recorded for conflict detection. A label on an object
		// owned by an environment anchor is inert for its own group (the anchor
		// is the declaration) but another group's claim still conflicts.
		if uid, ok := GroupOf(obj); ok {
			g.declared[child] = uid
		}

		for _, owner := range obj.GetOwnerReferences() {
			parent := Ref{
				APIVersion: owner.APIVersion,
				Kind:       owner.Kind,
				Namespace:  child.Namespace,
				Name:       owner.Name,
			}
			g.children[parent] = append(g.children[parent], ownerEdge{
				ownerUID: string(owner.UID),
				child:    child,
			})
			if _, seen := g.parents[child]; !seen {
				g.parents[child] = parent
			}
		}
	}

	return g
}

func (g *OwnerGraph) Owners(ref Ref) []Ref {
	edges := g.children[ref]
	if len(edges) == 0 {
		return nil
	}

	ownerUID, ownerKnown := g.uids[ref]

	out := make([]Ref, 0, len(edges))
	for _, edge := range edges {
		// The reference names a UID only sometimes (a manifest written by hand
		// may omit it), and the graph knows the owner's UID only when the owner
		// itself was listed. When both are known they have to agree; a
		// disagreement means the name was reused by a different object.
		if edge.ownerUID != "" && ownerKnown && edge.ownerUID != ownerUID {
			continue
		}
		out = append(out, edge.child)
	}
	return out
}

// OwnerOf answers which object an object is reached through, if any.
//
// It is the reverse of Owners and exists for the same reader: a group's member
// list has to say why an object nobody declared is in it, and "its owner" is
// that answer. It reports only the first parent - Kubernetes permits one owner
// for a controller-owned object and this is a display question, not a rule.
func (g *OwnerGraph) OwnerOf(ref Ref) (Ref, bool) {
	owner, ok := g.parents[ref]
	return owner, ok
}

func (g *OwnerGraph) Group(ref Ref) (string, bool) {
	uid, ok := g.declared[ref]
	return uid, ok
}

// Conflict is a walk that stopped because it met another group's member. It is
// reported rather than resolved: two groups claiming one object means one of
// the two declarations is wrong, and only a person knows which.
type Conflict struct {
	From  Ref
	At    Ref
	Group string
}

// Closure returns the derived members of one group: the objects reachable
// through the ownerReference chain of a declared member.
//
// Three rules keep the walk from widening a scope. It never crosses a
// namespace, because a group covers one and an owner reference that leaves it
// would extend the group past what it was declared to cover. It stops at an
// object another group declared, and reports the conflict instead of claiming
// the object. And an object it cannot place is left out rather than guessed at:
// a failed inference narrows a scope, never widens it.
func Closure(declared []Ref, groupUID string, graph Graph) ([]Member, []Conflict) {
	var (
		members   []Member
		conflicts []Conflict
	)

	seen := make(map[Ref]bool, len(declared))
	queue := make([]Ref, 0, len(declared))
	for _, ref := range declared {
		if seen[ref] {
			continue
		}
		seen[ref] = true
		queue = append(queue, ref)
	}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		for _, owned := range graph.Owners(current) {
			if seen[owned] {
				continue
			}
			if owned.Namespace != current.Namespace {
				continue
			}
			if uid, ok := graph.Group(owned); ok && uid != groupUID {
				conflicts = append(conflicts, Conflict{From: current, At: owned, Group: uid})
				continue
			}

			seen[owned] = true
			members = append(members, Member{Class: ClassDerived, Ref: owned})
			queue = append(queue, owned)
		}
	}

	return members, conflicts
}

// Stripped reports the declared members that no longer carry the label.
//
// Losing the label takes an object out of the group's scope, which is why this
// is reported rather than repaired: re-labelling would fight whatever removed
// it — a CI run re-applying a manifest without the label is the ordinary case —
// and the object's owner is the one who decides whether it still belongs.
func Stripped(previous, current []Ref) []Ref {
	present := make(map[Ref]bool, len(current))
	for _, ref := range current {
		present[ref] = true
	}

	var stripped []Ref
	for _, ref := range previous {
		if !present[ref] {
			stripped = append(stripped, ref)
		}
	}

	return stripped
}
