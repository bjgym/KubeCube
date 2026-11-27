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

package resourcegroup

import (
	"context"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
)

// MemberLister reads every object of one namespace from one cluster.
//
// It returns the whole namespace rather than the labelled objects, because the
// membership is not only what carries the label: an object a declared member
// owns is reached through its ownerReference chain, and those children (a
// ReplicaSet, a Pod) cannot be labelled by whoever created their owner.
//
// It is an interface because the pivot's own client cannot read a member
// cluster, and because a unit test supplies the objects directly instead of
// standing up a cluster.
type MemberLister interface {
	List(ctx context.Context, cluster, namespace string) ([]*unstructured.Unstructured, error)
}

// ClusterLister is the MemberLister the controller runs with: it reads the
// cluster the group names, walking that cluster's discovery so the objects it
// finds are not limited to the kinds the pivot happens to know.
type ClusterLister struct {
	Clients clients.Clients
}

// List returns every object of one namespace of one cluster.
func (l ClusterLister) List(ctx context.Context, cluster, namespace string) ([]*unstructured.Unstructured, error) {
	if l.Clients == nil {
		return nil, fmt.Errorf("no client set is configured")
	}

	kube := l.Clients.Kubernetes(cluster)
	if kube == nil {
		return nil, fmt.Errorf("cluster %q has no client", cluster)
	}

	// The discovery answer is cached in the multicluster client: a group is
	// observed on a resync interval, and asking every member cluster's API server
	// for its whole resource list each time would cost more than the observation
	// is worth.
	resources, err := kube.CacheDiscovery().ServerPreferredNamespacedResources()
	if err != nil {
		// Discovery can answer with everything it reached and an error for the
		// groups it could not; the partial answer is used and the failure is
		// logged, and a complete failure is refused below rather than read as an
		// empty cluster.
		clog.Warn("resourcegroup: discovery of cluster %q was partial: %v", cluster, err)
	}
	if len(resources) == 0 {
		return nil, fmt.Errorf("cluster %q serves no namespaced resource: %v", cluster, err)
	}

	var (
		objects []*unstructured.Unstructured
		listed  int
		lastErr error
	)

	for _, list := range resources {
		if list == nil {
			continue
		}
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			continue
		}
		for _, resource := range list.APIResources {
			if !listable(resource) {
				continue
			}

			items := &unstructured.UnstructuredList{}
			items.SetGroupVersionKind(gv.WithKind(resource.Kind + "List"))
			if err := kube.Direct().List(ctx, items, client.InNamespace(namespace)); err != nil {
				if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) ||
					apierrors.IsMethodNotSupported(err) || meta.IsNoMatchError(err) {
					continue
				}
				lastErr = err
				continue
			}

			listed++
			for i := range items.Items {
				objects = append(objects, &items.Items[i])
			}
		}
	}

	if listed == 0 {
		return nil, fmt.Errorf("cannot list any resource of namespace %q in cluster %q: %w", namespace, cluster, lastErr)
	}
	return objects, nil
}

// listable reports whether a resource can be listed as an object.
func listable(resource metav1.APIResource) bool {
	// A name with a slash is a subresource (pods/log), not an object of its own.
	if strings.Contains(resource.Name, "/") {
		return false
	}
	// Events are neither members nor owners, and a busy namespace holds many.
	if resource.Kind == "Event" {
		return false
	}
	for _, verb := range resource.Verbs {
		if verb == "list" {
			return true
		}
	}
	return false
}
