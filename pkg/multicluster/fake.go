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

package multicluster

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
)

var _ Manager = &FakerManagerImpl{}

// FakerManagerImpl implements Manager
type FakerManagerImpl struct {
	sync.RWMutex
	Clusters map[string]*InternalCluster
}

var (
	isFake bool

	fakeMultiClusterMgr Manager
)

// InitFakeMultiClusterMgrWithOpts must be called at first in testing
func InitFakeMultiClusterMgrWithOpts(opts *fake.Options) {
	m := &FakerManagerImpl{Clusters: make(map[string]*InternalCluster)}

	c := new(InternalCluster)
	c.Client = fake.NewFakeClients(opts)
	c.Config = &rest.Config{Host: "127.0.0.1", ContentConfig: rest.ContentConfig{GroupVersion: &v1.SchemeGroupVersion, NegotiatedSerializer: scheme.Codecs}}

	ts, err := rest.TransportFor(c.Config)
	if err != nil {
		clog.Fatal("load RoundTripper failed: %v", err)
	}
	c.transport = ts
	err = m.Add(constants.LocalCluster, c)
	if err != nil {
		clog.Fatal("init multi cluster mgr failed: %v", err)
	}

	isFake = true
	fakeMultiClusterMgr = m
}

func (m *FakerManagerImpl) Add(cluster string, c *InternalCluster) error {
	m.Lock()
	defer m.Unlock()

	if c.Client == nil {
		return fmt.Errorf("add: %s, warden and client should not be nil", cluster)
	}

	_, ok := m.Clusters[cluster]
	if ok {
		return fmt.Errorf("add: internal cluster %s aready exist", cluster)
	}

	m.Clusters[cluster] = c

	return nil
}

func (m *FakerManagerImpl) Get(cluster string) (*InternalCluster, error) {
	m.RLock()
	defer m.RUnlock()

	c, ok := m.Clusters[cluster]
	if !ok {
		return nil, fmt.Errorf("get: internal cluster %s not found", cluster)
	}

	return c, nil
}

func (m *FakerManagerImpl) Del(cluster string) error {
	m.Lock()
	defer m.Unlock()

	_, ok := m.Clusters[cluster]
	if !ok {
		return fmt.Errorf("delete: internal cluster %s not found", cluster)
	}

	delete(m.Clusters, cluster)

	return nil
}

func (m *FakerManagerImpl) FuzzyCopy() map[string]*FuzzyCluster {
	m.RLock()
	defer m.RUnlock()

	clusters := make(map[string]*FuzzyCluster)
	for name, v := range m.Clusters {
		fuzzy := &FuzzyCluster{
			Name:   name,
			Client: v.Client,
			Config: v.Config,
		}
		if v.RawCluster != nil {
			fuzzy.RawCluster = v.RawCluster
			if cfg, err := kubeconfig.LoadKubeConfigFromBytes(v.RawCluster.Spec.KubeConfig); err == nil {
				fuzzy.Config = cfg
			}
		}
		clusters[name] = fuzzy
	}

	return clusters
}

// ScoutFor do nothing in testing
func (m *FakerManagerImpl) ScoutFor(ctx context.Context, cluster string) error {
	return nil
}

func (m *FakerManagerImpl) GetClient(cluster string) (client.Client, error) {
	c, err := m.Get(cluster)
	if err != nil {
		return nil, err
	}

	return c.Client, err
}

func (m *FakerManagerImpl) GetTransport(cluster string) (http.RoundTripper, error) {
	c, err := m.Get(cluster)
	if err != nil {
		return nil, err
	}
	return c.transport, err
}

func (m *FakerManagerImpl) ListClustersByType(t clusterType) []*InternalCluster {
	m.RLock()
	defer m.RUnlock()

	var clusters []*InternalCluster
	for name, v := range m.Clusters {
		if v.Type == t || (t == AllCluster && name != constants.LocalCluster) {
			clusters = append(clusters, v)
		}
	}

	return clusters
}

func (m *FakerManagerImpl) ListClustersNameByType(t clusterType) []string {
	m.RLock()
	defer m.RUnlock()

	var clusterNames []string
	for name, v := range m.Clusters {
		if v.Type == t || (t == AllCluster && name != constants.LocalCluster) {
			clusterNames = append(clusterNames, v.Name)
		}
	}

	return clusterNames
}

func (m *FakerManagerImpl) Version(cluster string) (*version.Info, error) {
	return nil, nil
}
