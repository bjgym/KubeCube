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

package permission

import (
	"context"
	"fmt"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// GroupObjectsFunc is the enumeration a full-membership baseline reads: every
// listable namespaced object of the group's namespace, from which the
// inventory computes the declared members and the closure behind them.
//
// It is a function type rather than an interface because its one answer is a
// list: a caller supplies either the platform's walk or a test's fixture, and
// a nil field selects the label-only membership the loader answered with
// before the closure existed.
type GroupObjectsFunc func(ctx context.Context, session *appv1.AgentSession) ([]*unstructured.Unstructured, error)

// GroupFunc reads the group a session is scoped to, so the group's kind policy
// can be applied to every decision. A nil one leaves the decision without a
// kind policy, which is the old behavior for callers that have not wired it.
type GroupFunc func(ctx context.Context, session *appv1.AgentSession) (*appv1.ResourceGroup, error)

// Loader assembles the authorization state of one session.
//
// It reads the authorizations on the pivot and answers membership from the
// member cluster the group lives in. Both are read per request: the
// informer-backed cache that replaces this is a later change, and a cache that
// silently misses a withdrawal would be a cache that allows what a person
// removed.
type Loader struct {
	// Now is the clock TTLs are compared against. A nil one means time.Now.
	Now func() time.Time

	// Objects is where a full-membership baseline reads the group's namespace.
	// A nil one keeps the label-only answer, which is narrower than the group's
	// membership and never wider — the safe default when no enumeration is
	// configured.
	Objects GroupObjectsFunc

	// Authorizations reads the authorization objects on the pivot. A nil one
	// reads the platform's own client, which is what production runs with; a
	// test supplies a fake so the decision's shape does not need a cluster.
	Authorizations func(ctx context.Context, namespace string) ([]appv1.AgentPermission, error)

	// Group reads the ResourceGroup whose membership and kind policy bound the
	// session. A nil one skips the kind policy for callers that predate it.
	Group GroupFunc
}

// Resolve builds the resolver for one session.
//
// A failure to read the authorizations is reported rather than turned into an
// empty set: an empty set refuses everything, which looks identical to "there
// is nothing to read" and hides an outage behind a refusal.
func (l Loader) Resolve(ctx context.Context, session *appv1.AgentSession) (Resolver, error) {
	if session == nil {
		return nil, nil
	}

	list := &appv1.AgentPermissionList{}
	if l.Authorizations != nil {
		items, err := l.Authorizations(ctx, session.Namespace)
		if err != nil {
			return nil, err
		}
		list.Items = items
	} else {
		pivot := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
		if err := pivot.List(ctx, list, client.InNamespace(session.Namespace)); err != nil {
			return nil, err
		}
	}

	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}

	grants := make([]Grant, 0, len(list.Items))
	for i := range list.Items {
		grant, ok := grantOf(&list.Items[i], session, now)
		if !ok {
			continue
		}
		grants = append(grants, grant)
	}

	members, err := l.membershipOf(ctx, session)
	if err != nil {
		return nil, err
	}

	var kinds KindPolicy
	if l.Group != nil {
		group, err := l.Group(ctx, session)
		if err != nil {
			return nil, fmt.Errorf("reading the session's group: %w", err)
		}
		if group != nil {
			if uid := string(group.UID); uid != "" && session.Spec.GroupRef.UID != "" && uid != session.Spec.GroupRef.UID {
				return nil, fmt.Errorf("the group named by the session has been replaced")
			}
			kinds = KindPolicyOf(group.Spec.Scope)
		}
	}

	return Set{
		Grants:  grants,
		Members: members,
		Kinds:   kinds,
	}, nil
}

// membershipOf answers where a baseline's reach comes from.
//
// With an enumeration configured, the answer is the group's full membership —
// the declared members and the closure behind them — computed once per request
// from the same walk the agent's list and the human member list read. One
// computation is what keeps a person, a session and a decision from being told
// three different things about one group. A failed enumeration is refused, not
// read as an empty group: a group the platform cannot see is not a group that
// holds nothing.
//
// Without one, the answer is the label-only read, which checks the target's
// own label. It is narrower than the group's membership and never wider — the
// safe default when no enumeration is configured — and a derived object, which
// carries no label, stays outside it.
func (l Loader) membershipOf(ctx context.Context, session *appv1.AgentSession) (Membership, error) {
	if l.Objects == nil {
		return clusterMembership{session: session}, nil
	}

	groupUID := session.Spec.GroupRef.UID
	if groupUID == "" {
		return nil, fmt.Errorf("the session names no group UID, so its baseline cannot be evaluated")
	}
	objects, err := l.Objects(ctx, session)
	if err != nil {
		return nil, fmt.Errorf("reading the group's members: %w", err)
	}

	inventory := resourcegroup.TakeInventory(objects, groupUID)
	members := make(map[resourcegroup.Ref]bool, len(inventory.Declared)+len(inventory.Derived))
	for _, ref := range inventory.Members() {
		members[ref] = true
	}
	return closureMembership{members: members}, nil
}

// closureMembership is the membership the group's own rules computed: the
// declared members and everything their owner chains reached, as one lookup.
// The walk happened once when the set was assembled, so a decision costs a map
// read rather than a cluster round trip.
type closureMembership struct {
	members map[resourcegroup.Ref]bool
}

func (m closureMembership) Contains(_ context.Context, _ string, target Target) bool {
	return m.members[resourcegroup.Ref{
		APIVersion: apiVersionOf(target.GVK),
		Kind:       target.GVK.Kind,
		Namespace:  target.Namespace,
		Name:       target.Name,
	}]
}

// GrantOf is the decision side's test for one authorization, exported so that a
// reader can ask the same question the decision asks instead of copying the rule.
//
// Its second answer is whether the authorization applies to this session at all.
func GrantOf(permission *appv1.AgentPermission, session *appv1.AgentSession, now time.Time) (Grant, bool) {
	return grantOf(permission, session, now)
}

// grantOf converts one authorization into a grant, and reports whether it
// applies to this session at all.
func grantOf(permission *appv1.AgentPermission, session *appv1.AgentSession, now time.Time) (Grant, bool) {
	if permission.DeletionTimestamp != nil {
		return Grant{}, false
	}
	if permission.Status.Phase != "" && permission.Status.Phase != appv1.PermissionPhaseActive {
		return Grant{}, false
	}
	if permission.Spec.Effect != appv1.PermissionEffectAllow && permission.Spec.Effect != appv1.PermissionEffectDeny {
		return Grant{}, false
	}

	spec := permission.Spec
	grant := Grant{
		Name:        permission.Name,
		UID:         string(permission.UID),
		Effect:      spec.Effect,
		Tools:       spec.Tools,
		Operations:  append([]appv1.PermissionOperation(nil), spec.Operations...),
		Execution:   spec.Execution,
		Constraints: *spec.Constraints.DeepCopy(),
	}

	if spec.Source == appv1.PermissionSourceBaseline {
		if spec.GroupRef == nil || spec.GroupRef.UID != session.Spec.GroupRef.UID {
			return Grant{}, false
		}
		grant.Baseline = true
		grant.GroupUID = spec.GroupRef.UID
		return grant, true
	}

	subjectOK := spec.SessionRef != nil && spec.SessionRef.UID == string(session.UID)
	if !subjectOK && spec.GroupRef != nil && spec.GroupRef.UID != "" && spec.GroupRef.UID == session.Spec.GroupRef.UID {
		subjectOK = true
	}
	if !subjectOK {
		return Grant{}, false
	}

	scope, err := ScopeOf(spec)
	if err != nil {
		return Grant{}, false
	}
	grant.Scope = scope

	if spec.TTL != nil && spec.TTL.Duration > 0 {
		// The expiry is the object's own age plus its TTL rather than a stored
		// timestamp, so a record that was edited cannot extend its own life.
		grant.ExpiresAt = permission.CreationTimestamp.Add(spec.TTL.Duration)
		if !now.Before(grant.ExpiresAt) {
			return Grant{}, false
		}
	}

	return grant, true
}

// clusterMembership answers membership from the member cluster's labels: an
// object is a member of a group when it carries that group's UID.
//
// Reading it per request is what keeps a baseline honest when a label is
// stripped. The owner chain is not walked here: a derived object carries no
// label of its own, so this is narrower than the group's full membership, never
// wider.
type clusterMembership struct {
	session *appv1.AgentSession
}

func (m clusterMembership) Contains(ctx context.Context, groupUID string, target Target) bool {
	cluster := m.session.Spec.GroupRef.Cluster
	if cluster == "" || groupUID == "" {
		return false
	}

	mapping, err := clients.Interface().Kubernetes(cluster).RESTMapper().RESTMapping(target.GVK.GroupKind(), target.GVK.Version)
	if err != nil {
		return false
	}

	dynamicClient, err := dynamicClientFor(cluster)
	if err != nil {
		return false
	}

	list, err := dynamicClient.Resource(mapping.Resource).Namespace(target.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: labels.SelectorFromSet(labels.Set{resourcegroup.Label: groupUID}).String(),
	})
	if err != nil {
		return false
	}

	for i := range list.Items {
		item := &list.Items[i]
		if item.GetName() != target.Name {
			continue
		}
		return gvkOf(item) == target.GVK
	}
	return false
}

// dynamicClientFor builds a dynamic client for one cluster's REST config.
func dynamicClientFor(cluster string) (dynamic.Interface, error) {
	internal, err := multicluster.Interface().Get(cluster)
	if err != nil {
		return nil, err
	}
	return dynamic.NewForConfig(internal.Config)
}

// apiVersionOf writes a GVK's group and version back into the apiVersion
// string a reference carries: the two names are one fact, and a membership
// check that compares them in two shapes would match objects it should refuse.
func apiVersionOf(gvk schema.GroupVersionKind) string {
	if gvk.Group == "" {
		return gvk.Version
	}
	return gvk.Group + "/" + gvk.Version
}

// gvkOf reads an object's type back from the apiVersion/kind it carries, which
// is what a list returns.
func gvkOf(obj *unstructured.Unstructured) schema.GroupVersionKind {
	group, version := "", obj.GetAPIVersion()
	if index := strings.Index(version, "/"); index >= 0 {
		group = version[:index]
		version = version[index+1:]
	}
	return schema.GroupVersionKind{Group: group, Version: version, Kind: obj.GetKind()}
}
