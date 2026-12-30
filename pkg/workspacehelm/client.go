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

// Package workspacehelm runs Helm operations with a human member-cluster
// credential. The API owns approval and tenancy. This package never falls
// back to a service account, a local kubeconfig or an unscoped REST mapper.
package workspacehelm

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"helm.sh/helm/v3/pkg/action"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/discovery"
	memorycache "k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

var (
	ErrScope   = errors.New("Helm operation would leave the selected namespace or refers to an unknown resource")
	ErrChanged = errors.New("Helm revision, storage identity or approved content changed; review the change again")
	ErrInvalid = errors.New("invalid Helm operation, chart or values")
	ErrAction  = errors.New("Helm action failed; inspect the release and workload events before retrying")
	ErrRender  = errors.New("Helm preflight failed; check the chart, values, object ownership and member permissions")
)

// Client is scoped to one user, cluster and namespace.
type Client struct {
	readOnly  bool
	namespace string
	cfg       *action.Configuration
	mapper    meta.RESTMapper
	secrets   corev1.SecretInterface
	live      dynamic.Interface
}

// restGetter passes the impersonated config to Helm's Kubernetes client.
// Its in-memory namespace loader never reads the host's kubeconfig.
type restGetter struct {
	cfg    *rest.Config
	disc   discovery.CachedDiscoveryInterface
	mapper meta.RESTMapper
	ns     string
}

func (g *restGetter) ToRESTConfig() (*rest.Config, error) { return rest.CopyConfig(g.cfg), nil }
func (g *restGetter) ToDiscoveryClient() (discovery.CachedDiscoveryInterface, error) {
	return g.disc, nil
}
func (g *restGetter) ToRESTMapper() (meta.RESTMapper, error) { return g.mapper, nil }
func (g *restGetter) ToRawKubeConfigLoader() clientcmd.ClientConfig {
	return clientcmd.NewNonInteractiveClientConfig(clientcmdapi.Config{}, "", &clientcmd.ConfigOverrides{Context: clientcmdapi.Context{Namespace: g.ns}}, nil)
}

// This guard also applies to lookups done by templates before the manifest
// can be inspected. Permit only discovery and namespaced API resources.
type scopedTransport struct {
	readOnly        bool
	base, namespace string
	next            http.RoundTripper
}

func (t scopedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !t.allowed(r.Method, r.URL.Path) {
		return nil, ErrScope
	}
	return t.next.RoundTrip(r)
}
func (t scopedTransport) allowed(method, p string) bool {
	if !strings.HasPrefix(p, t.base+"/") || path.Clean(p) != strings.TrimSuffix(p, "/") {
		return false
	}
	route := strings.TrimPrefix(p, t.base+"/")
	read := method == http.MethodGet || method == http.MethodHead
	if !read && t.readOnly {
		return false
	}
	if route == "version" || route == "openapi/v2" || route == "openapi/v3" || strings.HasPrefix(route, "openapi/v3/") {
		return read
	}
	parts := strings.Split(strings.TrimSuffix(route, "/"), "/")
	var offset int
	switch parts[0] {
	case "api":
		offset = 2
	case "apis":
		offset = 3
	default:
		return false
	}
	if len(parts) <= offset {
		return read
	}
	return len(parts) >= offset+3 && parts[offset] == "namespaces" && parts[offset+1] == t.namespace
}

// UserConfig binds Helm writes and resource reads to the same identity.
// Never mutate a shared member-cluster configuration.
func UserConfig(base *rest.Config, user string) *rest.Config {
	cfg := rest.CopyConfig(base)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: user}
	return cfg
}

func New(config *rest.Config, namespace string) (*Client, error) {
	return newClient(config, namespace, false)
}

// NewReadOnly is for an already authorized restricted member. It has no
// action capability, even if the configured credential is an administrator.
func NewReadOnly(config *rest.Config, namespace string) (*Client, error) {
	return newClient(config, namespace, true)
}

func newClient(config *rest.Config, namespace string, readOnly bool) (*Client, error) {
	if config == nil || (!readOnly && config.Impersonate.UserName == "") || len(validation.IsDNS1123Label(namespace)) != 0 {
		return nil, ErrScope
	}
	origin, err := url.Parse(config.Host)
	if err != nil || origin.Host == "" || origin.User != nil {
		return nil, ErrScope
	}
	cfg := rest.CopyConfig(config)
	if readOnly {
		// Namespace-grain members can only use the stored credential.
		cfg.Impersonate = rest.ImpersonationConfig{}
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Minute
	}
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return scopedTransport{readOnly: readOnly, base: strings.TrimSuffix(origin.Path, "/"), namespace: namespace, next: next}
	})
	discoveryClient, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, err
	}
	disc := memorycache.NewMemCacheClient(discoveryClient)
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(disc)
	getter := &restGetter{cfg: cfg, disc: disc, mapper: mapper, ns: namespace}
	core, err := corev1.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	live, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	actions := new(action.Configuration)
	if err := actions.Init(getter, namespace, "secret", func(string, ...interface{}) {}); err != nil {
		return nil, err
	}
	return &Client{readOnly: readOnly, namespace: namespace, cfg: actions, mapper: mapper, secrets: core.Secrets(namespace), live: live}, nil
}

// actionConfig isolates Helm's mutable capability cache, driver and history
// settings for each call. Storage uses the same namespace-bound credential.
func (c *Client) actionConfig(ctx context.Context) (*action.Configuration, error) {
	if c.readOnly {
		return nil, ErrScope
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := *c.cfg
	store := *c.cfg.Releases
	cfg.Releases = &store
	return &cfg, nil
}

type createdSecret struct {
	corev1.SecretInterface
	ctx    context.Context
	result *v1.Secret
}

func (s *createdSecret) Create(_ context.Context, secret *v1.Secret, options metav1.CreateOptions) (*v1.Secret, error) {
	var err error
	s.result, err = s.SecretInterface.Create(s.ctx, secret, options)
	return s.result, err
}
