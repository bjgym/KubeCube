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
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const groupNS = "kubecube-project-demo-space1"

const groupUID = "8f2c-4d91"

func obj(apiVersion, kind, namespace, name string, labels map[string]string) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata": map[string]interface{}{
			"name": name,
			// A real object always has a UID, and setOwner below writes the same
			// value into the owner reference. Fixtures that left it out would
			// make an ownerReference point at a name without saying which object
			// holds it, which is the case the closure walk now refuses.
			"uid": name + "-uid",
		},
	}}
	if namespace != "" {
		_ = unstructured.SetNestedField(o.Object, namespace, "metadata", "namespace")
	}
	if len(labels) > 0 {
		l := make(map[string]interface{}, len(labels))
		for k, v := range labels {
			l[k] = v
		}
		_ = unstructured.SetNestedMap(o.Object, l, "metadata", "labels")
	}
	return o
}

func group() Group {
	return Group{UID: groupUID, Namespace: groupNS}
}

func TestDeclarationAllowsAnEnvironmentAnchor(t *testing.T) {
	d := Declaration{
		Group:  group(),
		Object: anchor("env-1234", "", "node-mysql"),
	}

	if reason := d.Check(); reason != "" {
		t.Fatalf("Check = %q, want the declaration allowed", reason)
	}
}

func TestDeclarationAllowsOrdinaryObjects(t *testing.T) {
	for _, o := range []*unstructured.Unstructured{
		obj("v1", "ConfigMap", groupNS, "settings", nil),
		obj("apps/v1", "Deployment", groupNS, "web", nil),
		obj("example.com/v1", "Widget", groupNS, "cart", nil),
	} {
		d := Declaration{Group: group(), Object: o}
		if reason := d.Check(); reason != "" {
			t.Errorf("%s: Check = %q, want an ordinary namespaced resource allowed", o.GetKind(), reason)
		}
	}
}

func TestDeclarationRefusesDenylistedKinds(t *testing.T) {
	o := obj("v1", "PersistentVolumeClaim", groupNS, "data", nil)
	if reason := (Declaration{Group: group(), Object: o}).Check(); !strings.Contains(reason, "PersistentVolumeClaim") {
		t.Fatalf("Check = %q, want the denylisted kind refused", reason)
	}
}

func TestDeclarationRefusesClusterScopedObjects(t *testing.T) {
	o := obj("v1", "Node", "", "worker-1", nil)
	if reason := (Declaration{Group: group(), Object: o}).Check(); !strings.Contains(reason, "cluster-scoped") {
		t.Fatalf("Check = %q, want the cluster-scoped object refused", reason)
	}
}

func TestDeclarationRefusesAnotherNamespace(t *testing.T) {
	o := anchor("env-1234", "", "node-mysql")
	o.SetNamespace("somewhere-else")
	d := Declaration{
		Group:  group(),
		Object: o,
	}

	reason := d.Check()
	if !strings.Contains(reason, "somewhere-else") || !strings.Contains(reason, groupNS) {
		t.Fatalf("Check = %q, want it to name both namespaces", reason)
	}
}

// A copy the platform materialized into a namespace is a derivation, not a
// member: declaring it would put the platform's own fan-out inside a group's
// scope and let an agent reach objects nobody put there.
func TestDeclarationRefusesMaterializedCopies(t *testing.T) {
	o := anchor("env-1234", "", "node-mysql")
	labels := o.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels[constants.MaterializedFromLabel] = "kubecube-project-demo"
	o.SetLabels(labels)
	d := Declaration{
		Group:  group(),
		Object: o,
	}

	reason := d.Check()
	if !strings.Contains(reason, "materialized") {
		t.Fatalf("Check = %q, want a materialized-copy refusal", reason)
	}
}

func TestDeclarationRefusesASecondGroup(t *testing.T) {
	tests := []struct {
		name       string
		object     *unstructured.Unstructured
		declaredBy map[Ref]string
	}{
		{
			name:   "the label names another group",
			object: anchor("env-1234", "another-group-uid", "node-mysql"),
		},
		{
			name:       "the platform records another group",
			object:     anchor("env-1234", "", "node-mysql"),
			declaredBy: map[Ref]string{RefOf(anchor("env-1234", "", "node-mysql")): "another-group-uid"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Declaration{Group: group(), Object: tt.object, DeclaredBy: tt.declaredBy}
			if reason := d.Check(); !strings.Contains(reason, "at most one group") {
				t.Fatalf("Check = %q, want a conflict refusal", reason)
			}
		})
	}
}

func TestDeclarationIsIdempotentForItsOwnGroup(t *testing.T) {
	o := anchor("env-1234", groupUID, "node-mysql")
	d := Declaration{
		Group:      group(),
		Object:     o,
		DeclaredBy: map[Ref]string{RefOf(o): groupUID},
	}

	if reason := d.Check(); reason != "" {
		t.Fatalf("Check = %q, want re-declaring into the same group allowed", reason)
	}
}

func TestDeclarationHonoursTemplatePolicy(t *testing.T) {
	policy := Group{
		UID:       groupUID,
		Namespace: groupNS,
		TemplatePolicy: appv1.TemplatePolicy{
			AllowedEnvironmentTemplates: []string{"node-mysql"},
			AllowedMiddlewareTemplates:  []string{"mysql", "redis"},
		},
	}

	allowed := Declaration{Group: policy, Object: anchor("env-1", "", "node-mysql", "mysql")}
	if reason := allowed.Check(); reason != "" {
		t.Fatalf("Check = %q, want the allowed templates accepted", reason)
	}

	env := Declaration{Group: policy, Object: anchor("env-2", "", "other-template")}
	if reason := env.Check(); !strings.Contains(reason, "does not allow") || !strings.Contains(reason, "other-template") {
		t.Fatalf("Check = %q, want the environment template refused", reason)
	}

	mw := Declaration{Group: policy, Object: anchor("env-3", "", "node-mysql", "mysql", "kafka")}
	if reason := mw.Check(); !strings.Contains(reason, "does not allow") || !strings.Contains(reason, "kafka") {
		t.Fatalf("Check = %q, want the middleware template refused", reason)
	}

	// An anchor without a template name cannot be compared with the policy.
	noTemplate := anchor("env-4", "", "")
	if reason := (Declaration{Group: policy, Object: noTemplate}).Check(); !strings.Contains(reason, "does not name") {
		t.Fatalf("Check = %q, want the missing template name refused", reason)
	}

	// The template policy belongs to environment anchors. An ordinary
	// ConfigMap has no template name to compare and is governed by membership
	// and the group's scope policy instead.
	ordinary := Declaration{Group: policy, Object: obj("v1", "ConfigMap", groupNS, "settings", nil)}
	if reason := ordinary.Check(); reason != "" {
		t.Fatalf("Check = %q, want an ordinary ConfigMap unaffected by template policy", reason)
	}
}

func TestTemplatePolicyDenyWinsAndEmptyAllowMeansAll(t *testing.T) {
	p := appv1.TemplatePolicy{
		DeniedEnvironmentTemplates: []string{"prod-only"},
		AllowedMiddlewareTemplates: []string{"mysql"},
	}
	if !p.AllowsEnvironmentTemplate("dev") {
		t.Error("an empty allow list should accept a template outside the deny list")
	}
	if p.AllowsEnvironmentTemplate("prod-only") {
		t.Error("the deny list should win")
	}
	if p.AllowsMiddlewareTemplate("redis") {
		t.Error("a non-empty allow list should refuse an unlisted middleware template")
	}
	if !p.AllowsMiddlewareTemplate("mysql") {
		t.Error("an allowed middleware template should be accepted")
	}
}

type fakeGraph struct {
	owners map[Ref][]Ref
	groups map[Ref]string
}

func (g fakeGraph) Owners(ref Ref) []Ref { return g.owners[ref] }

func (g fakeGraph) Group(ref Ref) (string, bool) {
	uid, ok := g.groups[ref]
	return uid, ok
}

func ref(kind, name string) Ref {
	return Ref{Kind: kind, Namespace: groupNS, Name: name}
}

func TestClosureWalksTheOwnerChain(t *testing.T) {
	deployment := ref("Deployment", "web")
	replicaset := ref("ReplicaSet", "web-6d4f")
	pod := ref("Pod", "web-6d4f-x2k")

	graph := fakeGraph{owners: map[Ref][]Ref{
		deployment: {replicaset},
		replicaset: {pod},
	}}

	members, conflicts := Closure([]Ref{deployment}, groupUID, graph)

	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v, want none", conflicts)
	}
	if len(members) != 2 {
		t.Fatalf("members = %v, want the replicaset and the pod", members)
	}
	for _, m := range members {
		if m.Class != ClassDerived {
			t.Errorf("%s: class = %q, want derived", m.Ref, m.Class)
		}
	}
	if members[0].Ref != replicaset || members[1].Ref != pod {
		t.Errorf("members = %v, want the walk to reach the pod through the replicaset", members)
	}
}

func TestClosureNeverCrossesANamespace(t *testing.T) {
	deployment := ref("Deployment", "web")
	elsewhere := Ref{Kind: "ReplicaSet", Namespace: "another-space", Name: "web-6d4f"}

	graph := fakeGraph{owners: map[Ref][]Ref{deployment: {elsewhere}}}

	members, _ := Closure([]Ref{deployment}, groupUID, graph)
	if len(members) != 0 {
		t.Fatalf("members = %v, want an object in another namespace left out", members)
	}
}

func TestClosureStopsAtAnotherGroupsMember(t *testing.T) {
	deployment := ref("Deployment", "web")
	claimed := ref("ReplicaSet", "web-6d4f")

	graph := fakeGraph{
		owners: map[Ref][]Ref{deployment: {claimed}},
		groups: map[Ref]string{claimed: "another-group-uid"},
	}

	members, conflicts := Closure([]Ref{deployment}, groupUID, graph)

	if len(members) != 0 {
		t.Fatalf("members = %v, want another group's member left out", members)
	}
	if len(conflicts) != 1 || conflicts[0].At != claimed || conflicts[0].Group != "another-group-uid" {
		t.Fatalf("conflicts = %v, want the conflict reported", conflicts)
	}
}

func TestClosureKeepsItsOwnDeclaredMembersOut(t *testing.T) {
	// A StatefulSet's claim is declared and its pods are derived; the walk must
	// not list the declared claim a second time as a derived member.
	statefulset := ref("StatefulSet", "db")
	claim := ref("PersistentVolumeClaim", "data-db-0")
	pod := ref("Pod", "db-0")

	graph := fakeGraph{owners: map[Ref][]Ref{
		statefulset: {claim, pod},
	}}

	members, _ := Closure([]Ref{statefulset, claim}, groupUID, graph)

	if len(members) != 1 || members[0].Ref != pod {
		t.Fatalf("members = %v, want only the pod", members)
	}
}

func TestClosureTerminatesOnACycle(t *testing.T) {
	a := ref("ConfigMap", "a")
	b := ref("ConfigMap", "b")

	graph := fakeGraph{owners: map[Ref][]Ref{a: {b}, b: {a}}}

	members, _ := Closure([]Ref{a}, groupUID, graph)
	if len(members) != 1 || members[0].Ref != b {
		t.Fatalf("members = %v, want the walk to terminate after b", members)
	}
}

func TestStrippedReportsMembersThatLostTheLabel(t *testing.T) {
	kept := ref("Deployment", "web")
	lost := ref("ConfigMap", "settings")

	stripped := Stripped([]Ref{kept, lost}, []Ref{kept})

	if len(stripped) != 1 || stripped[0] != lost {
		t.Fatalf("Stripped = %v, want the object that lost the label", stripped)
	}
	if got := Stripped([]Ref{kept}, []Ref{kept}); len(got) != 0 {
		t.Fatalf("Stripped = %v, want nothing reported when every member is still labelled", got)
	}
}

func TestOwnerGraphIndexesOwnerReferencesTheOtherWayRound(t *testing.T) {
	deployment := obj("apps/v1", "Deployment", groupNS, "web", map[string]string{Label: groupUID})
	replicaset := obj("apps/v1", "ReplicaSet", groupNS, "web-6d4f", nil)
	pod := obj("v1", "Pod", groupNS, "web-6d4f-x2k", nil)

	// Owner references point from a child to its owner and carry no namespace.
	setOwner(replicaset, "apps/v1", "Deployment", "web")
	setOwner(pod, "apps/v1", "ReplicaSet", "web-6d4f")

	graph := NewOwnerGraph([]*unstructured.Unstructured{deployment, replicaset, pod})

	members, conflicts := Closure([]Ref{RefOf(deployment)}, groupUID, graph)

	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v, want none", conflicts)
	}
	if len(members) != 2 {
		t.Fatalf("members = %v, want the replicaset and the pod", members)
	}
	if members[1].Ref != RefOf(pod) {
		t.Errorf("members = %v, want the walk to reach the pod", members)
	}
}

// A Deployment deleted and recreated under the same name is a different object.
// A ReplicaSet still pointing at the old UID belongs to the object that no
// longer exists, so it must not be inferred into the group the new Deployment
// was declared into: inheriting through a reused name is the accident this
// check exists for.
func TestClosureDoesNotFollowAReusedOwnerName(t *testing.T) {
	deployment := obj("apps/v1", "Deployment", groupNS, "web", map[string]string{Label: groupUID})
	replicaset := obj("apps/v1", "ReplicaSet", groupNS, "web-6d4f", nil)
	setOwnerWithUID(replicaset, "apps/v1", "Deployment", "web", "an-older-deployment-uid")

	graph := NewOwnerGraph([]*unstructured.Unstructured{deployment, replicaset})

	members, conflicts := Closure([]Ref{RefOf(deployment)}, groupUID, graph)
	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v, want none", conflicts)
	}
	if len(members) != 0 {
		t.Fatalf("members = %v, want the ReplicaSet left out: its owner UID is not this Deployment", members)
	}
}

// A reference written without a UID cannot be checked against one, and refusing
// it would drop every derived member of a group whose manifests omit the field.
// The walk therefore falls back to the name, and only a reference that names a
// different UID is refused.
func TestClosureFollowsAnOwnerReferenceWithoutAUID(t *testing.T) {
	deployment := obj("apps/v1", "Deployment", groupNS, "web", map[string]string{Label: groupUID})
	replicaset := obj("apps/v1", "ReplicaSet", groupNS, "web-6d4f", nil)
	setOwnerWithoutUID(replicaset, "apps/v1", "Deployment", "web")

	graph := NewOwnerGraph([]*unstructured.Unstructured{deployment, replicaset})

	members, _ := Closure([]Ref{RefOf(deployment)}, groupUID, graph)
	if len(members) != 1 || members[0].Ref != RefOf(replicaset) {
		t.Fatalf("members = %v, want the ReplicaSet derived through the name", members)
	}
}

func setOwner(child *unstructured.Unstructured, apiVersion, kind, name string) {
	setOwnerWithUID(child, apiVersion, kind, name, name+"-uid")
}

func setOwnerWithUID(child *unstructured.Unstructured, apiVersion, kind, name, uid string) {
	reference := map[string]interface{}{
		"apiVersion": apiVersion,
		"kind":       kind,
		"name":       name,
	}
	if uid != "" {
		reference["uid"] = uid
	}
	_ = unstructured.SetNestedSlice(child.Object, []interface{}{reference}, "metadata", "ownerReferences")
}

func setOwnerWithoutUID(child *unstructured.Unstructured, apiVersion, kind, name string) {
	setOwnerWithUID(child, apiVersion, kind, name, "")
}
