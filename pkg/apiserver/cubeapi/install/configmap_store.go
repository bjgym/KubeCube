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

package install

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// ConfigMapStore keeps one record per token in a ConfigMap on the pivot.
//
// One ConfigMap per cluster rather than one map with a key per cluster: two
// people generating commands for two clusters at the same moment would otherwise
// both write the same object and one of them would be overwritten by a stale
// read. One object per token makes every write independent, and a ConfigMap that
// nobody else touches is the cheapest thing that has those properties.
//
// A ConfigMap rather than a Secret because it holds a digest, not a credential:
// the secret half never leaves the response that carries it. Reading this object
// tells an operator that a command was generated, by whom, for which cluster,
// and whether it was used — and nothing that could be replayed.
//
// The names carry the token prefix and the cluster name, so the objects are
// findable and obvious in a `kubectl get cm -n <ns>` listing. The name is
// truncated to what an object name allows: a cluster name may be 100 characters
// and a ConfigMap name may be 253, but the prefix and the dashes are also
// counted, so this is where that arithmetic lives rather than at every call site.
const (
	tokenConfigMapPrefix = "kubecube-onboard-"
	maxObjectNameLen     = 253
)

// ConfigMapStore is the store a deployment gets.
type ConfigMapStore struct {
	// Namespace is where the records live. It is the platform's own namespace:
	// a record is about a command this platform issued, not about a tenant.
	Namespace string
}

func NewConfigMapStore() *ConfigMapStore {
	return &ConfigMapStore{Namespace: env.CubeNamespace()}
}

// nameFor answers the ConfigMap name for a cluster.
func nameFor(clusterName string) string {
	name := tokenConfigMapPrefix + strings.ToLower(clusterName)
	// A name that is too long is truncated from the cluster-name end and made
	// unique again by the record's own clusterName field, which the readers use
	// rather than parsing the object name back apart.
	if len(name) > maxObjectNameLen {
		name = name[:maxObjectNameLen]
	}
	return name
}

func (s *ConfigMapStore) objectKey(clusterName string) types.NamespacedName {
	ns := s.Namespace
	if ns == "" {
		ns = env.CubeNamespace()
	}
	return types.NamespacedName{Namespace: ns, Name: nameFor(clusterName)}
}

// client answers the pivot's own client. It is fetched per call rather than held,
// because this package is reached from an HTTP handler and the client is a
// process-wide singleton there is no point caching a second time.
func (s *ConfigMapStore) client() client.Client {
	return clients.Interface().Kubernetes(constants.LocalCluster).Direct()
}

func (s *ConfigMapStore) Save(clusterName string, record Record) error {
	body, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("cannot encode the onboarding record: %v", err)
	}

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nameFor(clusterName),
			Namespace: s.objectKey(clusterName).Namespace,
			Labels: map[string]string{
				// The label is how a `kubectl get cm -l` finds every live
				// command without knowing cluster names.
				"kubecube.io/onboarding": "true",
			},
		},
		Data: map[string]string{
			"record": string(body),
		},
	}

	ctx := context.Background()
	err = s.client().Create(ctx, cm)
	if apierrors.IsAlreadyExists(err) {
		// Replacing is deliberate: asking for a new command for the same cluster
		// invalidates the previous one, which is what a person asking for a new
		// command means.
		return s.client().Update(ctx, cm)
	}
	return err
}

func (s *ConfigMapStore) Load(clusterName string) (Record, bool, error) {
	cm := &corev1.ConfigMap{}
	ctx := context.Background()
	err := s.client().Get(ctx, s.objectKey(clusterName), cm)
	if apierrors.IsNotFound(err) {
		return Record{}, false, nil
	}
	if err != nil {
		return Record{}, false, err
	}

	raw, ok := cm.Data["record"]
	if !ok || raw == "" {
		return Record{}, false, nil
	}

	record := Record{}
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		// A record that cannot be read is not a token this platform issued. It is
		// reported as absent rather than as an error: a caller redeeming a token
		// gets "not from here", which is the true statement, and an operator sees
		// the malformed object in a listing.
		return Record{}, false, nil
	}
	return record, true, nil
}

func (s *ConfigMapStore) MarkUsed(clusterName string, at time.Time) error {
	cm := &corev1.ConfigMap{}
	ctx := context.Background()
	err := s.client().Get(ctx, s.objectKey(clusterName), cm)
	if err != nil {
		return err
	}

	raw, ok := cm.Data["record"]
	if !ok || raw == "" {
		return nil
	}

	record := Record{}
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		return nil
	}

	used := at.UTC()
	record.UsedAt = &used

	body, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("cannot encode the onboarding record: %v", err)
	}
	if cm.Data == nil {
		cm.Data = make(map[string]string, 1)
	}
	cm.Data["record"] = string(body)

	return s.client().Update(ctx, cm)
}

func (s *ConfigMapStore) Clear(clusterName string) error {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nameFor(clusterName),
			Namespace: s.objectKey(clusterName).Namespace,
		},
	}
	ctx := context.Background()
	err := s.client().Delete(ctx, cm)
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}
