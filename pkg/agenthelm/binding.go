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

// Package agenthelm owns the Helm half of the agent surface.
//
// It reads only releases a resource group explicitly binds, returns their
// values and manifests through a redaction layer, and reviews every write
// against the bound release and the group's scope before anything is sent to
// Helm. A write is never a direct operation: it is proposed as a change, and
// the executor re-reads the session, the binding and the live release
// immediately before it runs, refusing the whole change when any resource is
// outside the allowed scope.
//
// The package deliberately does not import pkg/apis/app/v1. The API types own
// where a binding is stored; this package owns what a binding means, so the
// two can move without an import cycle.
package agenthelm

import (
	"fmt"
	"sort"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Operation is one Helm write operation. Every value is a write: there is no
// direct Helm operation in the agent surface, so a plan carrying one is always
// submitted as a change request.
type Operation string

const (
	// OperationInstall installs a release that does not exist yet.
	OperationInstall Operation = "install"

	// OperationUpgrade changes an existing release.
	OperationUpgrade Operation = "upgrade"

	// OperationRollback returns an existing release to a previous revision.
	OperationRollback Operation = "rollback"

	// OperationUninstall removes an existing release.
	OperationUninstall Operation = "uninstall"
)

// Valid reports whether o is one of the four supported Helm writes.
func (o Operation) Valid() bool {
	switch o {
	case OperationInstall, OperationUpgrade, OperationRollback, OperationUninstall:
		return true
	default:
		return false
	}
}

// RequiresChange reports whether an operation goes through a change request.
// The answer is always true in this version, including for an environment that
// needs no human approvers: a zero-approver change is still a recorded change.
func (o Operation) RequiresChange() bool { return true }

// ResourceRef identifies one Kubernetes object a release manages or would
// manage. A namespace is empty only for a cluster-scoped kind.
type ResourceRef struct {
	APIVersion string `json:"apiVersion"`

	Kind string `json:"kind"`

	// Namespace is empty for a cluster-scoped object and for an object whose
	// chart omitted it; the release reader fills the latter with the release's
	// namespace unless the kind is known to be cluster-scoped.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	Name string `json:"name"`

	// UID and ResourceVersion are optional identity checks. A binding may pin
	// them; the review compares them when both sides carry them.
	// +optional
	UID string `json:"uid,omitempty"`

	// +optional
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

// GroupVersionKind parses APIVersion and Kind. An unparsable API version keeps
// the kind and leaves the group empty, which is a refusal-shaped value rather
// than a panic: the caller's policy check still sees a kind it knows nothing
// about.
func (r ResourceRef) GroupVersionKind() schema.GroupVersionKind {
	gv, err := schema.ParseGroupVersion(r.APIVersion)
	if err != nil {
		return schema.GroupVersionKind{Kind: r.Kind}
	}
	return gv.WithKind(r.Kind)
}

// GroupKind is the kind identity the group's kind policy speaks in.
func (r ResourceRef) GroupKind() schema.GroupKind {
	return r.GroupVersionKind().GroupKind()
}

// ClusterScoped reports whether the reference names a cluster-scoped object.
func (r ResourceRef) ClusterScoped() bool { return r.Namespace == "" }

// String names the object the way a refusal should.
func (r ResourceRef) String() string {
	if r.Namespace == "" {
		return fmt.Sprintf("%s %s", r.Kind, r.Name)
	}
	return fmt.Sprintf("%s %s/%s", r.Kind, r.Namespace, r.Name)
}

// Key is the stable identity of the object inside one materialized manifest
// set. It is not a UID; it is what lets a before/after diff pair two versions
// of the same named object.
func (r ResourceRef) Key() string {
	return r.APIVersion + "\x00" + r.Kind + "\x00" + r.Namespace + "\x00" + r.Name
}

// SameObject reports whether two references name the same object, ignoring
// UID and resourceVersion.
func (r ResourceRef) SameObject(other ResourceRef) bool {
	return r.APIVersion == other.APIVersion &&
		r.Kind == other.Kind &&
		r.Namespace == other.Namespace &&
		r.Name == other.Name
}

// ReleaseRef locates one Helm release. The UID and version belong to the
// binding rather than to the locator, because a locator that pinned them could
// not find a release after a legitimate upgrade.
type ReleaseRef struct {
	Cluster string `json:"cluster"`

	Namespace string `json:"namespace"`

	Name string `json:"name"`
}

// Validate requires every part of the locator. A release without a cluster or
// a namespace cannot be read through exactly one member credential, and a
// name is what Helm stores under.
func (r ReleaseRef) Validate() error {
	if r.Cluster == "" {
		return fmt.Errorf("the Helm release names no cluster")
	}
	if r.Namespace == "" {
		return fmt.Errorf("the Helm release names no namespace")
	}
	if r.Name == "" {
		return fmt.Errorf("the Helm release names no name")
	}
	return nil
}

// String names the release for a refusal or an audit record.
func (r ReleaseRef) String() string {
	return fmt.Sprintf("%s/%s", r.Namespace, r.Name)
}

// SameRelease reports whether two locators name the same release.
func (r ReleaseRef) SameRelease(other ReleaseRef) bool {
	return r.Cluster == other.Cluster && r.Namespace == other.Namespace && r.Name == other.Name
}

// ReleaseBinding is the explicit association between a resource group and one
// Helm release.
//
// The binding is the whole visibility statement: a release no group binds is
// not listed, not read and not changed. ReleaseUID and Version pin the
// instance the association was made against, so replacing a release with
// another object of the same name, or moving to a revision the binding never
// saw, is refused rather than silently inherited. Resources records the set
// the association was verified against, which lets an upgrade detect a
// release that has already drifted.
type ReleaseBinding struct {
	Cluster string `json:"cluster"`

	Namespace string `json:"namespace"`

	Name string `json:"name"`

	// ReleaseUID is the UID of the Helm storage object of the bound revision.
	// An empty value is allowed for a binding created before a revision was
	// observed, but every review still compares the live revision number.
	// +optional
	ReleaseUID string `json:"uid,omitempty"`

	// Version is the bound Helm revision. Zero means no revision was pinned.
	// +optional
	Version int `json:"revision,omitempty"`

	// ChartVersion is the chart version the binding was confirmed against.
	// An empty value leaves the chart version unchecked.
	// +optional
	ChartVersion string `json:"chartVersion,omitempty"`

	// Resources is the set of objects the release managed when the group was
	// associated with it. An empty list means the association did not record
	// one; the group kind policy still bounds every operation.
	// +optional
	Resources []ResourceRef `json:"resources,omitempty"`
}

// Binding is a short alias for ReleaseBinding.
type Binding = ReleaseBinding

// Ref returns the release locator of the binding.
func (b ReleaseBinding) Ref() ReleaseRef {
	return ReleaseRef{Cluster: b.Cluster, Namespace: b.Namespace, Name: b.Name}
}

// Validate requires the locator and rejects a negative revision. It does not
// require Resources: a release with no recorded object set is still a valid
// explicit association, just a less specific one.
func (b ReleaseBinding) Validate() error {
	if err := b.Ref().Validate(); err != nil {
		return err
	}
	if b.Version < 0 {
		return fmt.Errorf("the Helm release %s has a negative bound revision %d", b.Ref(), b.Version)
	}
	seen := make(map[string]bool, len(b.Resources))
	for _, resource := range b.Resources {
		if resource.Kind == "" || resource.Name == "" {
			return fmt.Errorf("the Helm binding for %s names an incomplete resource %q", b.Ref(), resource.String())
		}
		if seen[resource.Key()] {
			return fmt.Errorf("the Helm binding for %s lists %s more than once", b.Ref(), resource.String())
		}
		seen[resource.Key()] = true
	}
	return nil
}

// HasResource reports whether the binding recorded this exact object.
func (b ReleaseBinding) HasResource(ref ResourceRef) bool {
	for _, resource := range b.Resources {
		if resource.SameObject(ref) {
			return true
		}
	}
	return false
}

// ResourceSet returns the bound object set keyed by ResourceRef.Key.
func (b ReleaseBinding) ResourceSet() map[string]ResourceRef {
	out := make(map[string]ResourceRef, len(b.Resources))
	for _, resource := range b.Resources {
		out[resource.Key()] = resource
	}
	return out
}

// FindBinding returns the binding whose locator equals ref.
func FindBinding(bindings []ReleaseBinding, ref ReleaseRef) (ReleaseBinding, bool) {
	for _, binding := range bindings {
		if binding.Ref().SameRelease(ref) {
			return binding, true
		}
	}
	return ReleaseBinding{}, false
}

// BindingOf is FindBinding with the locator split into its parts.
func BindingOf(bindings []ReleaseBinding, cluster, namespace, name string) (ReleaseBinding, bool) {
	return FindBinding(bindings, ReleaseRef{Cluster: cluster, Namespace: namespace, Name: name})
}

// BindingsFor returns the bindings in one cluster and namespace, sorted by
// release name so an API answer is stable.
func BindingsFor(bindings []ReleaseBinding, cluster, namespace string) []ReleaseBinding {
	out := make([]ReleaseBinding, 0, len(bindings))
	for _, binding := range bindings {
		if binding.Cluster == cluster && binding.Namespace == namespace {
			out = append(out, binding)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// VerifyRelease answers whether a release read live is the instance the
// binding was made against. It compares the release identity, the pinned
// revision and, when the binding recorded one, the managed object set.
//
// Every mismatch is a refusal: inheriting a same-named release after it was
// replaced is how a scope that was reviewed for one object would silently
// cover another.
func (b ReleaseBinding) VerifyRelease(release *Release) error {
	if release == nil {
		return fmt.Errorf("the Helm release %s was not read", b.Ref())
	}
	if release.Name != b.Name || release.Namespace != b.Namespace {
		return fmt.Errorf("the binding names release %s, and the live release is %s/%s", b.Ref(), release.Namespace, release.Name)
	}
	if b.ReleaseUID != "" {
		if release.StorageUID == "" {
			return fmt.Errorf("the Helm release %s has no readable storage identity, and the binding pins %q", b.Ref(), b.ReleaseUID)
		}
		if b.ReleaseUID != release.StorageUID {
			return fmt.Errorf("the Helm release %s now has storage identity %q, and the binding pins %q", b.Ref(), release.StorageUID, b.ReleaseUID)
		}
	}
	if b.Version > 0 && release.Version != b.Version {
		return fmt.Errorf("the Helm release %s is at revision %d, and the binding pins revision %d", b.Ref(), release.Version, b.Version)
	}
	if b.ChartVersion != "" {
		if release.ChartVersion == "" {
			return fmt.Errorf("the Helm release %s has no readable chart version, and the binding pins %q", b.Ref(), b.ChartVersion)
		}
		if release.ChartVersion != b.ChartVersion {
			return fmt.Errorf("the Helm release %s now runs chart %q, and the binding pins %q", b.Ref(), release.ChartVersion, b.ChartVersion)
		}
	}
	if len(b.Resources) == 0 {
		return nil
	}

	bound := b.ResourceSet()
	live := make(map[string]ResourceRef, len(release.Resources))
	for _, resource := range release.Resources {
		live[resource.Key()] = resource
	}
	for _, resource := range release.Resources {
		boundRef, ok := bound[resource.Key()]
		if !ok {
			return fmt.Errorf("the Helm release %s manages %s, which is outside the explicit binding", b.Ref(), resource.String())
		}
		if boundRef.UID != "" && resource.UID != "" && boundRef.UID != resource.UID {
			return fmt.Errorf("the Helm release %s manages %s with UID %q, and the binding pins %q", b.Ref(), resource.String(), resource.UID, boundRef.UID)
		}
	}
	for key, resource := range bound {
		if _, ok := live[key]; !ok {
			return fmt.Errorf("the Helm binding for %s lists %s, which the release no longer manages", b.Ref(), resource.String())
		}
	}
	return nil
}

// clusterScopedKinds are the built-in cluster-scoped kinds the release reader
// knows without a discovery round trip. A custom resource that is cluster
// scoped must be named by the caller's loader hook or its manifest must carry
// evidence; treating an unknown empty namespace as namespaced is the narrower
// reading only for the built-in kinds below.
var clusterScopedKinds = map[string]bool{
	"APIService":                     true,
	"CertificateSigningRequest":      true,
	"ClusterRole":                    true,
	"ClusterRoleBinding":             true,
	"ClusterIssuer":                  true,
	"ComponentStatus":                true,
	"CSIDriver":                      true,
	"CSINode":                        true,
	"CustomResourceDefinition":       true,
	"FlowSchema":                     true,
	"IngressClass":                   true,
	"MutatingWebhookConfiguration":   true,
	"Namespace":                      true,
	"Node":                           true,
	"PersistentVolume":               true,
	"PriorityClass":                  true,
	"PriorityLevelConfiguration":     true,
	"RuntimeClass":                   true,
	"StorageClass":                   true,
	"ValidatingWebhookConfiguration": true,
	"VolumeAttachment":               true,
}

// IsClusterScopedKind reports whether a kind is known to be cluster scoped.
func IsClusterScopedKind(kind string) bool {
	return clusterScopedKinds[kind]
}
