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

// Package ownership owns where a namespace sits in the tenancy tree: which
// tenant it belongs to, which project owns it, and which of the three levels it
// is.
//
// Those facts used to be spread across the HNC protocol: an ownership label per
// kind, a depth label naming every ancestor, a subnamespace annotation, and the
// name convention. Readers had to consult more than one of them and could
// disagree with each other. Here they are three labels written from one input,
// so they cannot drift, and each one is selectable, which is what the readers
// actually need.
package ownership

import (
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// Kind is the kind of object that owns a namespace.
type Kind string

const (
	KindTenant  Kind = "tenant"
	KindProject Kind = "project"
)

// Level is where a namespace sits in the tree.
type Level string

const (
	LevelTenant  Level = "tenant"
	LevelProject Level = "project"
	LevelSpace   Level = "space"

	// LevelSandbox is a namespace the platform owns for one agent session. It is
	// owned by the project it was created for, so it inherits that project's
	// quota chain, but it is not a space: SpaceSelector does not match it, so
	// the readers that enumerate a project's spaces never see it and the console
	// never offers it as somewhere to work.
	LevelSandbox Level = "sandbox"
)

// The three keys. Label is the authority; the other two are derived from it and
// written with it, so they cannot disagree about where a namespace sits.
const (
	Label     = constants.NamespaceOwnerLabel
	TenantKey = constants.NamespaceOwnerTenantLabel
	LevelKey  = constants.NamespaceOwnerLevelLabel
)

// The value of Label is "<kind><separator><name>". The separator has to be a
// character a label value may carry — alphanumerics, '-', '_' or '.' — because
// the API server validates label values and rejects ':' outright, which left
// every tenant and project namespace uncreatable while it was ':'. It mirrors
// the namespace name prefixes (kubecube-tenant-, kubecube-project-).
const (
	tenantPrefix  = "tenant-"
	projectPrefix = "project-"
)

// Tenant returns the label value for a namespace owned by a tenant. It is the
// tenant's own namespace.
func Tenant(name string) string {
	return tenantPrefix + name
}

// Project returns the label value for a namespace owned by a project. That
// covers the project's own namespace and every space beneath it, because a
// space inherits the project it was created in.
func Project(name string) string {
	return projectPrefix + name
}

// TenantLabels are the labels of a tenant's own namespace.
func TenantLabels(tenant string) map[string]string {
	return map[string]string{
		Label:     Tenant(tenant),
		TenantKey: tenant,
		LevelKey:  string(LevelTenant),
	}
}

// ProjectLabels are the labels of a project's own namespace.
func ProjectLabels(tenant, project string) map[string]string {
	return map[string]string{
		Label:     Project(project),
		TenantKey: tenant,
		LevelKey:  string(LevelProject),
	}
}

// SpaceLabels are the labels of a space: a namespace a project owns, one level
// below the project's own namespace.
//
// The level is recorded rather than derived from the name, because a reader has
// to select a project's spaces without matching the project's own namespace, and
// a space's name is something a user chooses.
func SpaceLabels(tenant, project string) map[string]string {
	return map[string]string{
		Label:     Project(project),
		TenantKey: tenant,
		LevelKey:  string(LevelSpace),
	}
}

// SandboxLabels are the labels of a session's sandbox namespace.
//
// The owner is the project rather than a kind of its own, because that is what
// makes the existing readers work on it: the ResourceQuota webhook selects on
// the owner label, so a sandbox is admitted under its project's quota, and the
// tenant key is what lets a tenant-scoped reader still resolve it. The level is
// what keeps it out of the space enumerations, which select on level=space.
func SandboxLabels(tenant, project string) map[string]string {
	return map[string]string{
		Label:     Project(project),
		TenantKey: tenant,
		LevelKey:  string(LevelSandbox),
	}
}

// Of resolves which tenant or project owns the object, and reports false when
// nothing owns it.
//
// The label is the only authority. It used to fall back through the HNC protocol
// labels and the name convention while the migration was in flight; those
// branches are gone, because the controller that adopts a namespace writes the
// label on the same pass that removes the old fields, so a namespace is never
// left with neither.
func Of(obj metav1.Object) (kind Kind, name string, ok bool) {
	return OfLabels(obj.GetLabels())
}

// OfLabels is Of for a bare label set, for the callers that hold labels rather
// than an object: a namespace predicate, a controller's map function.
func OfLabels(labels map[string]string) (kind Kind, name string, ok bool) {
	if v := labels[Label]; v != "" {
		return parse(v)
	}
	return "", "", false
}

// ManagedLabels reports whether a label set belongs to a namespace the platform
// owns. The name is not consulted: a claim of ownership has to come from a
// label, which is the whole point of having one.
func ManagedLabels(labels map[string]string) bool {
	_, _, ok := OfLabels(labels)
	return ok
}

// TenantOf reports which tenant the object belongs to, whether the tenant owns
// it directly or owns it through a project. A project-owned namespace answers
// with its tenant, which is what lets a reader select everything under a tenant
// and what lets an authorization decision honour tenant membership on a space.
func TenantOf(obj metav1.Object) (string, bool) {
	return TenantOfLabels(obj.GetLabels())
}

// TenantOfLabels is TenantOf for a bare label set.
func TenantOfLabels(labels map[string]string) (string, bool) {
	if v := labels[TenantKey]; v != "" {
		return v, true
	}

	// An owner that is itself a tenant answers the question without the derived
	// key. This is a derivation from the authority rather than a second source
	// of it, which is why it survives the fallbacks being deleted.
	if kind, name, ok := OfLabels(labels); ok && kind == KindTenant {
		return name, true
	}

	return "", false
}

// ProjectOf reports the project owning the object, if a project owns it.
func ProjectOf(obj metav1.Object) (string, bool) {
	kind, name, ok := Of(obj)
	if !ok || kind != KindProject {
		return "", false
	}
	return name, true
}

// LevelOf reports where the object sits in the tree.
func LevelOf(obj metav1.Object) (Level, bool) {
	if v := obj.GetLabels()[LevelKey]; v != "" {
		return Level(v), true
	}
	return "", false
}

// Managed reports whether the platform owns the object at all.
func Managed(obj metav1.Object) bool {
	_, _, ok := Of(obj)
	return ok
}

// Is reports whether the object is owned by the named tenant or project.
func Is(obj metav1.Object, kind Kind, name string) bool {
	k, n, ok := Of(obj)
	return ok && k == kind && n == name
}

// Inconsistency reports why a label set does not describe a namespace the way
// this package writes it, and returns "" when it does.
//
// The three keys are written together from one input, so they cannot drift on
// their own: a namespace that fails this check was written by something else,
// or by a version that did not yet write all three. The owner is the authority,
// so the derived keys are read against it and never the other way round.
//
// It deliberately does not check which level a project-owned namespace is.
// That is the one thing the owner does not say — a project owns its own
// namespace and every space beneath it — and the reason the level key exists;
// claiming to verify it would be claiming to know something the authority does
// not carry.
func Inconsistency(labels map[string]string) string {
	kind, name, owned := OfLabels(labels)

	if !owned {
		if labels[TenantKey] != "" || labels[LevelKey] != "" {
			return "carries the derived ownership labels without the owner they derive from"
		}
		return ""
	}

	tenant := labels[TenantKey]
	level := Level(labels[LevelKey])

	switch kind {
	case KindTenant:
		if tenant != name {
			return fmt.Sprintf("is owned by tenant %s but records tenant %q", name, tenant)
		}
		if level != LevelTenant {
			return fmt.Sprintf("is owned by tenant %s but records level %q", name, level)
		}
	case KindProject:
		if tenant == "" {
			return fmt.Sprintf("is owned by project %s without recording the tenant it sits in", name)
		}
		if level != LevelProject && level != LevelSpace && level != LevelSandbox {
			return fmt.Sprintf("is owned by project %s but records level %q", name, level)
		}
	}

	return ""
}

// Selector matches the namespaces a tenant or project owns.
func Selector(kind Kind, name string) labels.Selector {
	value := Tenant(name)
	if kind == KindProject {
		value = Project(name)
	}
	return labels.Set{Label: value}.AsSelector()
}

// TenantSelector matches every namespace under a tenant, spaces included. It is
// what replaces selecting on the HNC tenant label.
func TenantSelector(tenant string) labels.Selector {
	return labels.Set{TenantKey: tenant}.AsSelector()
}

// SpaceSelector matches a project's spaces without matching the project's own
// namespace. It is what replaces selecting on the project's depth label.
func SpaceSelector(project string) labels.Selector {
	return labels.Set{Label: Project(project), LevelKey: string(LevelSpace)}.AsSelector()
}

// ManagedSelector matches every namespace the platform owns.
func ManagedSelector() labels.Selector {
	req, err := labels.NewRequirement(Label, selection.Exists, nil)
	if err != nil {
		// a requirement on a constant key with no values cannot fail to build
		return labels.Nothing()
	}
	notStorage, err := labels.NewRequirement(constants.AgentStorageLabel, selection.DoesNotExist, nil)
	if err != nil {
		return labels.Nothing()
	}
	return labels.NewSelector().Add(*req, *notStorage)
}

// UnownedSelector matches the namespaces no tenant or project owns. They are not
// a failure — a namespace created by hand is not the platform's to claim — but a
// platform administrator has to be able to see that they exist.
func UnownedSelector() labels.Selector {
	req, err := labels.NewRequirement(Label, selection.DoesNotExist, nil)
	if err != nil {
		// a requirement on a constant key with no values cannot fail to build
		return labels.Nothing()
	}
	// A namespace the platform created to store a namespace-grain member's agent
	// objects is not an unmanaged namespace somebody left behind: it is internal
	// storage, and offering it for adoption would hand its objects to a project.
	notStorage, err := labels.NewRequirement(constants.AgentStorageLabel, selection.DoesNotExist, nil)
	if err != nil {
		return labels.Nothing()
	}
	return labels.NewSelector().Add(*req, *notStorage)
}

func parse(value string) (Kind, string, bool) {
	if strings.HasPrefix(value, tenantPrefix) {
		if name := strings.TrimPrefix(value, tenantPrefix); name != "" {
			return KindTenant, name, true
		}
		return "", "", false
	}
	if strings.HasPrefix(value, projectPrefix) {
		if name := strings.TrimPrefix(value, projectPrefix); name != "" {
			return KindProject, name, true
		}
		return "", "", false
	}
	return "", "", false
}
