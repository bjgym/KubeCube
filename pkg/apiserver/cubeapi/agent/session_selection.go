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
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// filterRefsBySessionSelection narrows a group listing to the session's own
// resource range. The baseline and kind policy have already been applied by
// the caller; this is the additional, higher-priority boundary the session
// owner chose. A nil selection or All keeps every ref.
//
// An explicit selection reaches the named object and the objects derived
// through its owner chain, so selecting an environment anchor keeps the
// environment's own runtime visible without adding unrelated members. A
// dynamic selection matches the live object's kind and labels.
func filterRefsBySessionSelection(refs []resourcegroup.Ref, objects []*unstructured.Unstructured, selection *appv1.SessionSelection) []resourcegroup.Ref {
	if selection == nil {
		return refs
	}
	mode := selection.Mode
	if mode == "" || mode == appv1.SessionSelectionModeAll || mode == "Inherit" {
		return refs
	}

	byRef := make(map[resourcegroup.Ref]*unstructured.Unstructured, len(objects))
	refsByUID := make(map[string]resourcegroup.Ref, len(objects))
	for _, object := range objects {
		if object == nil {
			continue
		}
		ref := resourcegroup.RefOf(object)
		byRef[ref] = object
		if uid := string(object.GetUID()); uid != "" {
			refsByUID[uid] = ref
		}
	}

	switch mode {
	case appv1.SessionSelectionModeExplicit:
		selected := make(map[resourcegroup.Ref]bool, len(selection.Resources))
		for _, object := range selection.Resources {
			if ref, ok := refsByUID[object.UID]; ok {
				selected[ref] = true
			}
		}
		graph := resourcegroup.NewOwnerGraph(objects)
		out := make([]resourcegroup.Ref, 0, len(refs))
		for _, ref := range refs {
			if selectedByOwnerChain(graph, ref, selected) {
				out = append(out, ref)
			}
		}
		return out
	case appv1.SessionSelectionModeDynamic:
		out := make([]resourcegroup.Ref, 0, len(refs))
		for _, ref := range refs {
			object := byRef[ref]
			if object != nil && dynamicSelectionMatches(selection, object) {
				out = append(out, ref)
			}
		}
		return out
	default:
		return nil
	}
}

// selectedByOwnerChain reports whether a ref is selected or is reached from a
// selected owner. The walk is bounded so a malformed cycle cannot hang it.
func selectedByOwnerChain(graph *resourcegroup.OwnerGraph, ref resourcegroup.Ref, selected map[resourcegroup.Ref]bool) bool {
	if graph == nil {
		return selected[ref]
	}
	seen := make(map[resourcegroup.Ref]bool)
	current := ref
	for {
		if selected[current] {
			return true
		}
		if seen[current] {
			return false
		}
		seen[current] = true
		owner, ok := graph.OwnerOf(current)
		if !ok {
			return false
		}
		current = owner
	}
}

// dynamicSelectionMatches applies the session's dynamic kind and label
// conditions to a live object. Every set condition must hold; an empty
// dynamic selection matches nothing rather than everything.
func dynamicSelectionMatches(selection *appv1.SessionSelection, object *unstructured.Unstructured) bool {
	if selection == nil || object == nil {
		return false
	}
	conditions := 0
	if len(selection.Kinds) > 0 {
		conditions++
		matched := false
		gvk := object.GroupVersionKind()
		for _, kind := range selection.Kinds {
			if selectionKindMatches(kind, gvk) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(selection.MatchLabels) > 0 {
		conditions++
		labels := object.GetLabels()
		for key, want := range selection.MatchLabels {
			if labels[key] != want {
				return false
			}
		}
	}
	return conditions > 0
}

// selectionKindMatches accepts the spellings a selection may use: a bare
// kind, group/kind, version/kind or the full group/version/kind.
func selectionKindMatches(value string, gvk schema.GroupVersionKind) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}
	forms := []string{
		gvk.Kind,
		gvk.Group + "/" + gvk.Kind,
		gvk.Version + "/" + gvk.Kind,
		gvk.GroupVersion().String() + "/" + gvk.Kind,
	}
	for _, form := range forms {
		if trimmed == form {
			return true
		}
	}
	return false
}
