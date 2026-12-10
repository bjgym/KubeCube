/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package permission

import (
	"context"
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
	pivot := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	if err := pivot.List(ctx, list, client.InNamespace(session.Namespace)); err != nil {
		return nil, err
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

	return Set{
		Grants:  grants,
		Members: clusterMembership{session: session},
	}, nil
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
		Name:   permission.Name,
		Effect: spec.Effect,
		Tools:  spec.Tools,
	}

	if spec.Source == appv1.PermissionSourceBaseline {
		if spec.GroupRef == nil || spec.GroupRef.UID != session.Spec.GroupRef.UID {
			return Grant{}, false
		}
		grant.Baseline = true
		grant.GroupUID = spec.GroupRef.UID
		return grant, true
	}

	if spec.SessionRef == nil || spec.SessionRef.UID != string(session.UID) {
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
