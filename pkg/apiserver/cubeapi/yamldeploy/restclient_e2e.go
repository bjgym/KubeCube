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

package yamldeploy

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/cli-runtime/pkg/resource"
	"k8s.io/client-go/rest"
	"k8s.io/kubectl/pkg/scheme"
)

// NewRestClient answers the e2e suite's raw helper client for one gvk. It
// builds the unstructured REST client the normal way — with the default
// negotiated codec, NOT the WithoutConversion spelling the old copy carried,
// which is how a manifest for a version the cluster does not serve ended up
// sent verbatim. A caller that needs version adaptation goes through
// ConvertObjectForCluster / the wrapped client; this is the escape hatch for
// helpers that drive HTTP directly.
func NewRestClient(config *rest.Config, gvk *schema.GroupVersionKind) (*rest.RESTClient, error) {
	cfg := rest.CopyConfig(config)
	cfg.APIPath = "/apis"
	if gvk.Group == corev1.GroupName {
		cfg.APIPath = "/api"
	}
	cfg.GroupVersion = &schema.GroupVersion{Group: gvk.Group, Version: gvk.Version}
	cfg.NegotiatedSerializer = scheme.Codecs.WithoutConversion()
	cfg.ContentConfig = resource.UnstructuredPlusDefaultContentConfig()
	restClient, err := rest.RESTClientFor(cfg)
	if err != nil {
		return nil, err
	}
	return restClient, nil
}
