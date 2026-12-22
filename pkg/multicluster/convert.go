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
	"sync"

	"github.com/kubecube-io/kubecube/pkg/conversion"
)

var _ conversion.MultiVersionConverter = &DefaultMultiVersionConverter{}

// DefaultMultiVersionConverterRef is the process-wide converter cache. One
// instance serves every reader so an invalidation issued by the scout is seen
// by every handler — two independent caches would turn one stale answer into
// two, each with its own expiry story.
//
// A var set by the constructor rather than a sync.Once: cube has exactly one
// apiserver process and exactly one construction point, and the scout's
// invalidation hook has to find whatever cache the handlers are actually
// reading.
var DefaultMultiVersionConverterRef conversion.MultiVersionConverter

type DefaultMultiVersionConverter struct {
	rw              sync.RWMutex
	versionConverts map[string]*conversion.VersionConverter
	multiClusterMgr Manager
}

func NewDefaultMultiVersionConverter(m Manager) conversion.MultiVersionConverter {
	c := &DefaultMultiVersionConverter{
		versionConverts: map[string]*conversion.VersionConverter{},
		multiClusterMgr: m,
	}
	DefaultMultiVersionConverterRef = c
	return c
}

func (m *DefaultMultiVersionConverter) GetVersionConvert(cluster string) (*conversion.VersionConverter, error) {
	m.rw.RLock()
	c, find := m.versionConverts[cluster]
	m.rw.RUnlock()
	if find {
		return c, nil
	}

	// new cluster version convert if do not exist
	ic, err := m.multiClusterMgr.Get(cluster)
	if err != nil {
		return nil, err
	}

	newc, err := conversion.NewVersionConvertor(ic.Client.CacheDiscovery(), nil)
	if err != nil {
		return nil, err
	}

	m.rw.Lock()
	m.versionConverts[cluster] = newc
	m.rw.Unlock()

	return newc, nil
}

// InvalidateVersionConverter drops the cached converter for one cluster, so
// the next ask rebuilds it from that cluster's discovery as it answers NOW.
//
// It exists because a converter is a snapshot: it records what the cluster
// served when it was built. A member upgraded in place starts serving a
// different surface while the old converter keeps answering with the old one,
// and nothing in-process would ever notice — the cache had no expiry and the
// error a stale answer produces is a 404 from the member, which looks like a
// broken cluster rather than a stale cache. The scout reports the observed
// version change (pkg/multicluster/scout, on a heartbeat carrying a different
// GitVersion than the last); the parent package wires that report into this
// function when it constructs the scout, because the scout cannot import the
// package that imports it.
//
// An unknown cluster is not an error: dropping nothing is exactly right.
func InvalidateVersionConverter(cluster string) {
	if DefaultMultiVersionConverterRef == nil {
		return
	}
	if c, ok := DefaultMultiVersionConverterRef.(*DefaultMultiVersionConverter); ok {
		c.invalidate(cluster)
	}
}

func (m *DefaultMultiVersionConverter) invalidate(cluster string) {
	m.rw.Lock()
	delete(m.versionConverts, cluster)
	m.rw.Unlock()
}
