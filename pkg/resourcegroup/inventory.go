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

// Inventory is what one group holds, as the platform observed it.
type Inventory struct {
	// Declared are the objects a human brought into the group.
	Declared []Ref

	// Derived are the objects reached through a declared member's owner chain.
	Derived []Ref

	// Conflicts are the walks that stopped because they met another group's
	// member. They are reported rather than resolved: two groups claiming one
	// object means one of the two declarations is wrong, and only a person
	// knows which.
	Conflicts []Conflict
}

// Members is everything the group holds, declared and derived together. It is
// what a scope check is built from, so it is one list rather than two: a rule
// that reads only the declared half would miss every pod.
func (i Inventory) Members() []Ref {
	out := make([]Ref, 0, len(i.Declared)+len(i.Derived))
	out = append(out, i.Declared...)
	out = append(out, i.Derived...)
	return out
}

// TakeInventory works out the membership of one group from a set of objects.
//
// It is the whole computation in one call — what is declared, what follows from
// it, and where the walk was refused — because the three answers come from one
// pass over the same set, and a controller that asked for them separately would
// be reading three different moments of a changing cluster.
func TakeInventory(objs []*unstructured.Unstructured, groupUID string) Inventory {
	var inventory Inventory

	for _, obj := range objs {
		if obj == nil {
			continue
		}
		// Only the environment anchor is a declaration. A label left on an
		// environment resource by the old model is not a second manual member;
		// the resource joins through its anchor's ownerReference.
		if uid, ok := GroupOf(obj); ok && uid == groupUID && IsAnchor(obj.GroupVersionKind().GroupKind()) {
			inventory.Declared = append(inventory.Declared, RefOf(obj))
		}
	}

	derived, conflicts := Closure(inventory.Declared, groupUID, NewOwnerGraph(objs))
	inventory.Derived = make([]Ref, 0, len(derived))
	for _, member := range derived {
		inventory.Derived = append(inventory.Derived, member.Ref)
	}
	inventory.Conflicts = conflicts

	return inventory
}
