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

package resources

import (
	"fmt"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/discovery"
	kubernetesclient "k8s.io/client-go/kubernetes"
	metricsversioned "k8s.io/metrics/pkg/client/clientset/versioned"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/conversion"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
)

// WrapWithVersionConvertor is the one doorway a typed resource handler walks
// to keep its appsv1/corev1 spellings while speaking to a cluster that may
// answer in another version: reads and writes convert on the way through,
// with the binding table and the cluster's own discovery deciding the served
// version. The handler's code does not change; what changes is that its
// objects round-trip through the version the cluster actually answers.
//
// It sits in this package — not in the handlers — so the identical two-line
// call sites cannot drift into slightly different ideas of how to convert,
// and so a reneged wrapper is one deletion.
//
// A nil answer means the cluster's discovery or REST mapper could not back a
// converter; the caller decides whether that is an error or a pass-through.
func WrapWithVersionConvertor(kubernetes mgrclient.Client) mgrclient.Client {
	if kubernetes == nil {
		return nil
	}

	convertor, err := conversion.NewVersionConvertor(kubernetes.CacheDiscovery(), kubernetes.RESTMapper())
	if err != nil {
		return nil
	}

	return &versionConvertedClient{
		wrapped:    conversion.WrapClient(kubernetes.Direct(), convertor, true),
		cache:      conversion.WrapCache(kubernetes.Cache(), convertor),
		underlying: kubernetes,
		convertor:  convertor,
	}
}

// errForWrapFailure is the message a handler reports when its cluster cannot
// back a version converter. It names the cluster because the fix is about
// that cluster's answer, not about the request.
func ErrForWrapFailure(cluster string) error {
	return fmt.Errorf("cluster %s cannot back a version converter: its discovery or REST mapper did not answer", cluster)
}

// versionConvertedClient pairs the converting client with a converting cache:
// controller-runtime hands reads from two doors, List/Get through the client
// and List/Get through the informer-backed cache, and wrapping one without the
// other means every cached read skips the conversion — the exact hole this
// wrapper exists to close. Everything else (metrics, clientset, discovery)
// passes to the cluster's own client untouched: those surfaces speak
// unversioned metrics and raw HTTP, not typed objects.
type versionConvertedClient struct {
	wrapped    client.Client
	cache      cache.Cache
	underlying mgrclient.Client
	convertor  *conversion.VersionConverter
}

func (c *versionConvertedClient) Cache() cache.Cache {
	return c.cache
}

func (c *versionConvertedClient) Direct() client.Client {
	return c.wrapped
}

func (c *versionConvertedClient) Metrics() metricsversioned.Interface {
	return c.underlying.Metrics()
}

func (c *versionConvertedClient) ClientSet() kubernetesclient.Interface {
	return c.underlying.ClientSet()
}

func (c *versionConvertedClient) Discovery() discovery.DiscoveryInterface {
	return c.underlying.Discovery()
}

func (c *versionConvertedClient) CacheDiscovery() discovery.CachedDiscoveryInterface {
	return c.underlying.CacheDiscovery()
}

func (c *versionConvertedClient) RESTMapper() meta.RESTMapper {
	return c.underlying.RESTMapper()
}
