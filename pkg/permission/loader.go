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
	authorizationv1 "k8s.io/api/authorization/v1"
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
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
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

	// Facts reads the session's three-level scope, selection and capabilities.
	// A nil one keeps the legacy ResourceGroup meaning of GroupRef, which is
	// what every session written before the new model has.
	Facts FactsFunc

	// Scope resolves a scoped session's live boundary: the namespaces a tenant
	// or project owns, and the identity of the scope object. A nil one uses the
	// platform's own client. A test supplies a fake so no cluster is needed.
	Scope ScopeResolver

	// TargetProtection reads the protection rules of the group a target belongs
	// to. It is what lets a project session honour a resource group's explicit
	// deny and environment protection. A nil one leaves the target unprotected,
	// which is the old behavior for callers that have not wired it.
	TargetProtection TargetProtectionFunc

	// Live is the owner's real permission check. A session's explicit addition
	// is refused unless a live authority can confirm the delegable ceiling, so
	// a caller that wants additions to work wires this field to an owner RBAC
	// check. A nil field leaves ordinary grants unchanged but refuses additions.
	Live LiveAuthorizer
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

	facts := scope.LegacyFacts(session.Spec.GroupRef)
	if l.Facts != nil {
		var err error
		facts, err = l.Facts(ctx, session)
		if err != nil {
			return nil, err
		}
	} else {
		var err error
		facts, err = scope.FactsOf(session)
		if err != nil {
			return nil, err
		}
	}
	if err := facts.Valid(); err != nil {
		return nil, err
	}

	// A scoped resource-group session may have moved its identity into Scope
	// while an old GroupRef is still present. The effective session carries the
	// scope's identity so the existing grant and membership code reads one
	// source of truth.
	effective := session
	if facts.Scoped && facts.Scope.Kind == scope.KindResourceGroup {
		copied := *session
		copied.Spec = session.Spec
		copied.Spec.GroupRef = appv1.GroupRef{
			Name:      facts.Scope.Ref.Name,
			UID:       facts.Scope.Ref.UID,
			Cluster:   facts.Scope.Ref.Cluster,
			Namespace: facts.Scope.Ref.Namespace,
		}
		effective = &copied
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
		// A grant written for another cluster is not a grant for a target in
		// this session's cluster. The legacy path keeps its old behavior when
		// the session never named a cluster.
		if facts.Scoped && facts.Scope.Ref.Cluster != "" &&
			list.Items[i].Spec.Cluster != "" && list.Items[i].Spec.Cluster != facts.Scope.Ref.Cluster {
			continue
		}
		// A tenant or project session is not granted by a resource group's
		// positive authorization. Its group baseline and group-scoped manual
		// grants are group positives; only a grant naming this session (or,
		// once the API carries it, this scope) applies. Explicit group denies
		// still reach it through TargetProtection.
		if facts.Scoped && facts.Scope.Kind != scope.KindResourceGroup {
			if list.Items[i].Spec.Source == appv1.PermissionSourceBaseline {
				continue
			}
			if list.Items[i].Spec.GroupRef != nil &&
				(list.Items[i].Spec.SessionRef == nil || list.Items[i].Spec.SessionRef.UID != string(session.UID)) {
				continue
			}
		}
		grant, ok := grantOf(&list.Items[i], effective, now)
		if !ok {
			continue
		}
		grants = append(grants, grant)
	}

	var members Membership
	if facts.Scope.Kind == scope.KindResourceGroup {
		var err error
		members, err = l.membershipOf(ctx, effective)
		if err != nil {
			return nil, err
		}
	}

	var kinds KindPolicy
	var readPolicy appv1.ReadPolicy
	var operationLimits []appv1.OperationLimit
	var environmentPolicy appv1.EnvironmentPolicy
	var sessionGroup *appv1.ResourceGroup
	if l.Group != nil && facts.Scope.Kind == scope.KindResourceGroup {
		group, err := l.Group(ctx, effective)
		if err != nil {
			return nil, fmt.Errorf("reading the session's group: %w", err)
		}
		if group != nil {
			if uid := string(group.UID); uid != "" && effective.Spec.GroupRef.UID != "" && uid != effective.Spec.GroupRef.UID {
				return nil, fmt.Errorf("the group named by the session has been replaced")
			}
			sessionGroup = group
			kinds = KindPolicyOf(group.Spec.Scope)
			readPolicy = *group.Spec.ReadPolicy.DeepCopy()
			operationLimits = append([]appv1.OperationLimit(nil), group.Spec.OperationLimits...)
			environmentPolicy = *group.Spec.EnvironmentPolicy.DeepCopy()
		}
	}

	protection := l.TargetProtection
	if protection == nil && facts.Scoped {
		protection = defaultTargetProtection
	}

	resolution := ScopeResolution{}
	if facts.Scoped {
		var err error
		if l.Scope != nil {
			resolution, err = l.Scope(ctx, session, facts.Scope)
		} else {
			resolution, err = defaultScopeResolution(ctx, session, facts.Scope)
		}
		if err != nil {
			return nil, err
		}
		if facts.Scope.Kind == scope.KindResourceGroup {
			if resolution.GroupUID != "" && resolution.GroupUID != facts.Scope.Ref.UID {
				return nil, fmt.Errorf("the resolved group %s is not the session's group %s", resolution.GroupUID, facts.Scope.Ref.UID)
			}
			resolution.GroupUID = facts.Scope.Ref.UID
		}
		if facts.Scope.Kind == scope.KindResourceGroup && len(resolution.Namespaces) == 0 &&
			facts.Permissions != nil && len(facts.Permissions.Additions) > 0 && sessionGroup != nil {
			// An addition outside the group must stay within the namespaces of
			// the project that owns the group. An unreadable boundary leaves
			// the list empty, and the decision then refuses the outside
			// addition rather than guessing that the whole cluster is
			// delegable. A failure here does not break the rest of the session.
			if namespaces, err := groupProjectNamespaces(ctx, sessionGroup); err == nil {
				resolution.Namespaces = namespaces
			}
		}
	}

	if l.Live == nil && facts.Permissions != nil && len(facts.Permissions.Additions) > 0 {
		l.Live = LiveAuthorizerFunc(func(ctx context.Context, op appv1.PermissionOperation, t Target) (bool, string) {
			operation := string(op)
			if op == appv1.OperationApply && t.UID != "" {
				operation = "update"
			}
			_, added := scope.SessionOperationAllowed(facts.Permissions, t.Cluster, t.GVK.Group, t.GVK.Kind, t.Namespace, t.Name, t.UID, operation)
			if !added {
				return true, ""
			}
			if CanDelegateSessionObject(ctx, session.Spec.Owner.User, t.Cluster, t.Namespace, t.GVK, t.Name, string(op)) {
				return true, ""
			}
			return false, "the owner cannot delegate this operation"
		})
	}
	return Set{
		Grants:                  grants,
		Members:                 members,
		Kinds:                   kinds,
		Scope:                   facts.Scope,
		Scoped:                  facts.Scoped,
		Selection:               facts.Selection,
		Capabilities:            facts.Capabilities,
		Permissions:             facts.Permissions,
		Namespaces:              resolution.Namespaces,
		basicReads:              basicReadOperations(session, facts),
		Protection:              protection,
		Live:                    l.Live,
		ReadPolicy:              readPolicy,
		OperationLimits:         operationLimits,
		EnvironmentPolicy:       environmentPolicy,
		EnvironmentCapabilities: append([]appv1.EnvironmentCapability(nil), session.Spec.EnvironmentCapabilities...),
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
	graph := resourcegroup.NewOwnerGraph(objects)
	members := make(map[resourcegroup.Ref]bool, len(inventory.Declared)+len(inventory.Derived))
	environment := make(map[resourcegroup.Ref]bool, len(inventory.Declared))
	for _, ref := range inventory.Members() {
		members[ref] = true
		if environmentOwned(ref, graph) {
			environment[ref] = true
		}
	}
	return closureMembership{members: members, environment: environment}, nil
}

// environmentOwned reports whether a member is an environment anchor or is
// reached through one. The walk is bounded by the graph and stops at the first
// anchor, so a malformed cycle cannot make the decision loop.
func environmentOwned(ref resourcegroup.Ref, graph *resourcegroup.OwnerGraph) bool {
	seen := make(map[resourcegroup.Ref]bool)
	current := ref
	for {
		if seen[current] {
			return false
		}
		seen[current] = true
		if current.Kind == resourcegroup.AnchorKind {
			return true
		}
		parent, ok := graph.OwnerOf(current)
		if !ok {
			return false
		}
		current = parent
	}
}

// closureMembership is the membership the group's own rules computed: the
// declared members and everything their owner chains reached, as one lookup.
// The walk happened once when the set was assembled, so a decision costs a map
// read rather than a cluster round trip.
type closureMembership struct {
	members     map[resourcegroup.Ref]bool
	environment map[resourcegroup.Ref]bool
}

func (m closureMembership) Contains(_ context.Context, _ string, target Target) bool {
	return m.members[refOfTarget(target)]
}

// EnvironmentOwned is the optional membership answer the decision uses to
// protect an environment's whole lifecycle from generic writes.
func (m closureMembership) EnvironmentOwned(_ context.Context, _ string, target Target) bool {
	return m.environment[refOfTarget(target)]
}

// refOfTarget turns the target a decision is about into the reference the
// membership maps are keyed by.
func refOfTarget(target Target) resourcegroup.Ref {
	return resourcegroup.Ref{
		APIVersion: apiVersionOf(target.GVK),
		Kind:       target.GVK.Kind,
		Namespace:  target.Namespace,
		Name:       target.Name,
	}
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
		Cluster:     spec.Cluster,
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

// CanDelegateSessionObject requires the authority to grant agent permissions
// in this namespace as well as access to the concrete member operation.
func CanDelegateSessionObject(ctx context.Context, owner, cluster, namespace string, gvk schema.GroupVersionKind, name, op string) bool {
	if owner == "" || cluster == "" || namespace == "" || name == "" || !clients.Ready() {
		return false
	}
	client := clients.Interface().Kubernetes(cluster)
	if client == nil || client.ClientSet() == nil || client.RESTMapper() == nil {
		return false
	}
	mapping, err := client.RESTMapper().RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return false
	}
	check := func(attrs authorizationv1.ResourceAttributes) bool {
		attrs.Namespace = namespace
		result, err := client.ClientSet().AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{User: owner, ResourceAttributes: &attrs},
		}, metav1.CreateOptions{})
		return err == nil && result != nil && result.Status.Allowed && !result.Status.Denied && result.Status.EvaluationError == ""
	}
	if !check(authorizationv1.ResourceAttributes{Group: appv1.GroupVersion.Group, Version: "v1", Resource: "agentpermissions", Verb: "create"}) {
		return false
	}
	a := authorizationv1.ResourceAttributes{Group: gvk.Group, Version: gvk.Version, Resource: mapping.Resource.Resource, Name: name, Verb: op}
	switch op {
	case "get", "delete", "update":
	case "yaml":
		a.Verb = "get"
	case "logs", "exec":
		if gvk.Kind != "Pod" || gvk.Group != "" {
			return false
		}
		a.Verb, a.Subresource = "get", "log"
		if op == "exec" {
			a.Verb, a.Subresource = "create", "exec"
		}
	case "apply", "restart", "set_image", "scale":
		a.Verb = "patch"
		if op == "scale" {
			a.Subresource = "scale"
		}
	default:
		return false
	}
	return check(a)
}
