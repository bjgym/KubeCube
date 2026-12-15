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

package agent

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// MemberConfig builds the client configuration one request uses against a
// member cluster.
//
// The platform holds the member credentials and the agent never does: a request
// that reaches a member cluster on behalf of a session is the owner's request,
// with this feature's marker group added so that a member-side admission rule
// can tell it apart. The group is a marker, not a permission — what the request
// may do is still the owner's own RBAC, which is why the user name must be
// present and an empty one is refused rather than left to become anonymous.
func MemberConfig(cluster, owner, sessionUID string) (*rest.Config, error) {
	if cluster == "" {
		return nil, fmt.Errorf("no cluster was given")
	}
	if owner == "" {
		return nil, fmt.Errorf("no owner was given, so a member request would have nobody to be")
	}

	internal, err := multicluster.Interface().Get(cluster)
	if err != nil {
		return nil, fmt.Errorf("the cluster %q is not available: %w", cluster, err)
	}
	if internal == nil || internal.Config == nil {
		return nil, fmt.Errorf("the cluster %q holds no client configuration", cluster)
	}
	// Agent sessions assume member-side RBAC decides what the session owner may
	// do, and add the session's marker group for member webhooks. A
	// namespace-grain credential cannot impersonate users (cluster-scoped
	// permission) and its member carries no KubeCube webhooks or session
	// machinery, so forwarding the owner's name would simply 403. Refuse the
	// surface explicitly until the grain has its own agent authorization model.
	if _, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster); isNamespaceGrain {
		return nil, fmt.Errorf("the cluster %q is a namespace-grain member; agent sessions are not available for namespace-grain members", cluster)
	}

	config := rest.CopyConfig(internal.Config)
	config.Impersonate = rest.ImpersonationConfig{UserName: owner}
	if sessionUID != "" {
		config.Impersonate.Groups = []string{constants.AgentGroupPrefix + sessionUID}
	}

	return config, nil
}

// memberAccess is one request's way into a member cluster: the impersonated
// configuration, the mapper that names types, and the clients built from them.
//
// The mapper comes from the infrastructure client rather than from the
// impersonated one, because resolving a kind is discovery and not something the
// owner's RBAC should be able to refuse; the reads that follow use the
// impersonated clients and are decided by the owner's RBAC.
type memberAccess struct {
	cluster   string
	mapper    meta.RESTMapper
	discovery discovery.DiscoveryInterface
	dynamic   dynamic.Interface
	clientset kubernetes.Interface
}

// memberAccessFor builds the access one request uses in one member cluster.
func memberAccessFor(cluster, owner, sessionUID string) (*memberAccess, error) {
	config, err := MemberConfig(cluster, owner, sessionUID)
	if err != nil {
		return nil, err
	}

	mapper, err := memberMapperOf(cluster)
	if err != nil {
		return nil, err
	}

	dynamicClient, err := newMemberDynamic(config)
	if err != nil {
		return nil, fmt.Errorf("building the dynamic client for cluster %q: %w", cluster, err)
	}

	clientset, err := newMemberClientset(config)
	if err != nil {
		return nil, fmt.Errorf("building the client set for cluster %q: %w", cluster, err)
	}

	var discoveryClient discovery.DiscoveryInterface
	if cli := clients.Interface().Kubernetes(cluster); cli != nil {
		discoveryClient = cli.Discovery()
	}

	return &memberAccess{
		cluster:   cluster,
		mapper:    mapper,
		discovery: discoveryClient,
		dynamic:   dynamicClient,
		clientset: clientset,
	}, nil
}

// memberMapperOf resolves a cluster's REST mapper.
//
// A missing mapper is an error rather than a fallback to the pivot: the caller
// asked about a member cluster's objects, and answering from another cluster's
// idea of what a kind is would decide about a different object.
var memberMapperOf = func(cluster string) (meta.RESTMapper, error) {
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		return nil, fmt.Errorf("the cluster %q has no client", cluster)
	}
	mapper := cli.RESTMapper()
	if mapper == nil {
		return nil, fmt.Errorf("the cluster %q has no REST mapper, so a kind cannot be resolved", cluster)
	}
	return mapper, nil
}

// newMemberDynamic and newMemberClientset build the clients a member request
// runs on. They are variables so a test can supply fake clients, which a fake
// cluster cannot build from a REST configuration.
var (
	newMemberDynamic = func(config *rest.Config) (dynamic.Interface, error) {
		return dynamic.NewForConfig(config)
	}
	newMemberClientset = func(config *rest.Config) (kubernetes.Interface, error) {
		return kubernetes.NewForConfig(config)
	}
)

// resolve names one object's type from what a route carries.
//
// The path segment may be a kind or a plural resource: the console links one and
// the surface sends the other, and a reader that only understood one would
// refuse half the calls that name the same object. The api version, when given,
// is what distinguishes two API groups carrying the same kind.
func (m *memberAccess) resolve(apiVersion, segment string) (schema.GroupVersionKind, schema.GroupVersionResource, error) {
	if apiVersion != "" {
		return resolveType(m.mapper, apiVersion, segment)
	}
	return resolveTypeByKind(m.mapper, m.discovery, segment)
}

// resolveType maps one apiVersion and one segment — a kind or a plural resource —
// to a type.
func resolveType(mapper meta.RESTMapper, apiVersion, segment string) (schema.GroupVersionKind, schema.GroupVersionResource, error) {
	if segment == "" {
		return schema.GroupVersionKind{}, schema.GroupVersionResource{}, fmt.Errorf("no kind or resource was named")
	}

	group, version, err := splitAPIVersion(apiVersion)
	if err != nil {
		return schema.GroupVersionKind{}, schema.GroupVersionResource{}, err
	}

	// A kind is tried first: it is what a manifest, a member declaration and the
	// agent's own arguments carry.
	if mapping, err := mapper.RESTMapping(schema.GroupKind{Group: group, Kind: segment}, version); err == nil {
		return mapping.GroupVersionKind, mapping.Resource, nil
	}

	// A plural resource is what a console link carries.
	asked := schema.GroupVersionResource{Group: group, Version: version, Resource: segment}
	if gvk, err := mapper.KindFor(asked); err == nil {
		if mapping, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version); err == nil {
			return mapping.GroupVersionKind, mapping.Resource, nil
		}
		return gvk, asked, nil
	}

	return schema.GroupVersionKind{}, schema.GroupVersionResource{},
		fmt.Errorf("%q is neither a kind nor a resource of %s", segment, apiVersion)
}

// resolveTypeByKind names a type from a kind alone, for the routes that carry no
// api version. It walks what the cluster serves rather than guessing a group,
// because the same kind name can exist in two groups.
func resolveTypeByKind(mapper meta.RESTMapper, discoveryClient discovery.DiscoveryInterface, segment string) (schema.GroupVersionKind, schema.GroupVersionResource, error) {
	if segment == "" {
		return schema.GroupVersionKind{}, schema.GroupVersionResource{}, fmt.Errorf("no kind or resource was named")
	}

	// The core group can be resolved without discovery.
	if mapping, err := mapper.RESTMapping(schema.GroupKind{Kind: segment}); err == nil {
		return mapping.GroupVersionKind, mapping.Resource, nil
	}

	if discoveryClient == nil {
		return schema.GroupVersionKind{}, schema.GroupVersionResource{},
			fmt.Errorf("the kind %q cannot be resolved without an apiVersion", segment)
	}

	resourceLists, err := discoveryClient.ServerPreferredNamespacedResources()
	if err != nil {
		return schema.GroupVersionKind{}, schema.GroupVersionResource{}, fmt.Errorf("reading what the cluster serves: %w", err)
	}

	for _, resourceList := range resourceLists {
		group, version, err := splitAPIVersion(resourceList.GroupVersion)
		if err != nil {
			continue
		}
		for _, resource := range resourceList.APIResources {
			if strings.Contains(resource.Name, "/") {
				continue
			}
			if !strings.EqualFold(resource.Kind, segment) && resource.Name != segment {
				continue
			}
			gvk := schema.GroupVersionKind{Group: group, Version: version, Kind: resource.Kind}
			return gvk, schema.GroupVersionResource{Group: group, Version: version, Resource: resource.Name}, nil
		}
	}

	return schema.GroupVersionKind{}, schema.GroupVersionResource{},
		fmt.Errorf("the kind %q is served by no resource of this cluster", segment)
}

// splitAPIVersion reads an apiVersion the way Kubernetes spells it: "apps/v1"
// carries a group, "v1" is the core group and carries none.
func splitAPIVersion(apiVersion string) (group, version string, err error) {
	if apiVersion == "" {
		return "", "", fmt.Errorf("no apiVersion was given, and a kind without one does not identify a type")
	}
	if index := strings.Index(apiVersion, "/"); index >= 0 {
		group, version = apiVersion[:index], apiVersion[index+1:]
		if group == "" || version == "" {
			return "", "", fmt.Errorf("the apiVersion %q is missing its group or its version", apiVersion)
		}
		return group, version, nil
	}
	return "", apiVersion, nil
}
