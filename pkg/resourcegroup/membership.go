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

// Package resourcegroup owns who is in a resource group: what a declaration has
// to satisfy, which objects a declared member brings with it, and what happens
// when a member loses its label.
//
// A group does not own its members' lifecycle. It records that they belong
// together and it is the scope key an agent session is bounded by, so the rules
// here are about membership and not about applying anything: the platform never
// creates, updates or deletes a member, and nothing here writes to a cluster.
package resourcegroup

import (
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/kinds"
)

// Label is what a declared member carries. Its value is the group UID rather
// than the group name: a name can be deleted and recreated and a UID cannot, so
// recreating a name inherits neither members nor scope.
const Label = "kubecube.io/resource-group"

// Class is what an object is to a group.
type Class string

const (
	// ClassDeclared is an object a human brought into the group.
	ClassDeclared Class = "declared"

	// ClassDerived is an object reached through the ownerReference chain of a
	// declared member. It carries no label of its own — a Pod or a ReplicaSet
	// cannot be labelled by whoever created its owner — so it is inferred, and
	// an inference that fails leaves the object out of the group.
	ClassDerived Class = "derived"
)

// Ref identifies one object.
//
// A Ref is built both from an object that was read and from a route that names
// one, so it carries exactly the fields both can supply. The object's UID is
// not one of them: equality here is what lets a request reach a member, and a
// route has no UID to compare. Where a UID matters — an owner reference that
// outlives its owner's name — it travels beside the reference instead.
type Ref struct {
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
}

func (r Ref) String() string {
	name := r.Name
	if r.Namespace != "" {
		name = r.Namespace + "/" + r.Name
	}
	return fmt.Sprintf("%s %s", r.Kind, name)
}

// RefOf reads the identity of an object.
func RefOf(obj *unstructured.Unstructured) Ref {
	return Ref{
		APIVersion: obj.GetAPIVersion(),
		Kind:       obj.GetKind(),
		Namespace:  obj.GetNamespace(),
		Name:       obj.GetName(),
	}
}

// GroupOf returns the group an object declares, if it declares one.
func GroupOf(obj metav1.Object) (string, bool) {
	uid := obj.GetLabels()[Label]
	return uid, uid != ""
}

// Member is one object in a group.
type Member struct {
	Class Class
	Ref   Ref
}

// Group is the identity a declaration is checked against.
type Group struct {
	// UID is what members carry under Label.
	UID string

	// Namespace is the one namespace the group covers. One group covers one
	// cluster and one namespace, which is what keeps its scope expressible as a
	// label selector.
	Namespace string

	// TemplatePolicy is the group's environment and middleware template
	// policy, checked against the anchor's recorded template names.
	TemplatePolicy appv1.TemplatePolicy
}

// denylistedKinds are namespaced kinds the platform refuses as members. A
// PersistentVolumeClaim is namespaced, so no cluster-scoped rule catches it,
// and it is refused because a member is a thing a group may show, copy into a
// sandbox and authorize against, and a claim is none of those safely.
var denylistedKinds = []schema.GroupKind{
	{Kind: "PersistentVolumeClaim"},
}

// AnchorKind is the only kind a person may declare into a group. Every
// environment resource under the anchor is reached through ownerReferences and
// is never declared by hand.
const AnchorKind = "AgentEnvironment"

// IsAnchor reports whether a kind is the group's one declarable kind.
func IsAnchor(gk schema.GroupKind) bool {
	return gk.Group == appv1.GroupVersion.Group && gk.Kind == AnchorKind
}

// Declaration is a candidate member.
type Declaration struct {
	Group Group

	// Object is the object a human wants to bring into the group.
	Object *unstructured.Unstructured

	// DeclaredBy maps an object to the group UID it already belongs to, so a
	// declaration that would put one object in two groups is refused rather
	// than resolved. The label on the object answers the same question for an
	// object the platform has seen; the map covers one whose label was stripped
	// while the platform still records it.
	DeclaredBy map[Ref]string
}

// Check returns why a declaration is refused, or "" when it is allowed. The
// reason is written for the person who asked, because a refusal that says only
// "forbidden" leaves them guessing which rule they met.
func (d Declaration) Check() string {
	if d.Object == nil {
		return "no object was given"
	}

	gvk := d.Object.GroupVersionKind()

	if !IsAnchor(gvk.GroupKind()) {
		return fmt.Sprintf("%s is not an environment anchor, and only an environment anchor can be declared into a group", kinds.String(gvk.GroupKind()))
	}

	if kinds.IsClusterScoped(gvk.GroupKind()) {
		return "is cluster-scoped, and a group holds namespaced objects only"
	}

	if ns := d.Object.GetNamespace(); ns != d.Group.Namespace {
		return fmt.Sprintf("lives in namespace %q, and this group covers %q", ns, d.Group.Namespace)
	}

	if from := d.Object.GetLabels()[constants.MaterializedFromLabel]; from != "" {
		return fmt.Sprintf("is a copy the platform materialized from %s, and a copy is never a member", from)
	}

	if uid, ok := GroupOf(d.Object); ok && uid != d.Group.UID {
		return alreadyDeclared(uid)
	}
	if uid, ok := d.DeclaredBy[RefOf(d.Object)]; ok && uid != d.Group.UID {
		return alreadyDeclared(uid)
	}

	if reason := d.refusesTemplate(); reason != "" {
		return reason
	}

	return ""
}

func alreadyDeclared(uid string) string {
	return fmt.Sprintf("already belongs to group %s, and an object belongs to at most one group", uid)
}

// refusesTemplate checks the environment template and the current middleware
// templates the anchor records against the group's policy.
func (d Declaration) refusesTemplate() string {
	policy := d.Group.TemplatePolicy
	if len(policy.AllowedEnvironmentTemplates) == 0 && len(policy.DeniedEnvironmentTemplates) == 0 &&
		len(policy.AllowedMiddlewareTemplates) == 0 && len(policy.DeniedMiddlewareTemplates) == 0 {
		// A group with no template policy accepts whatever the environment
		// uses; the anchor does not have to carry names for the check.
		return ""
	}
	spec, found, err := unstructured.NestedMap(d.Object.Object, "spec")
	if err != nil || !found {
		return "has no readable environment anchor spec"
	}
	templateName, _ := spec["templateName"].(string)
	if templateName == "" {
		return "does not name its environment template, so the group cannot check its template policy"
	}
	if !policy.AllowsEnvironmentTemplate(templateName) {
		return fmt.Sprintf("uses environment template %q, which this group does not allow", templateName)
	}
	if len(policy.AllowedMiddlewareTemplates) == 0 && len(policy.DeniedMiddlewareTemplates) == 0 {
		return ""
	}
	middlewares, _ := spec["middlewareTemplates"].([]interface{})
	for _, value := range middlewares {
		name, _ := value.(string)
		if name == "" {
			return "lists an empty middleware template name, so the group cannot check its template policy"
		}
		if !policy.AllowsMiddlewareTemplate(name) {
			return fmt.Sprintf("uses middleware template %q, which this group does not allow", name)
		}
	}
	return ""
}
