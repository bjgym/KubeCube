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

package reporter

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/kubecube-io/kubecube/pkg/multicluster/scout"
	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
)

const inClusterNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// configMapHeartbeatWriter publishes a namespace-grain warden's heartbeat into
// the managed namespace instead of posting it to the pivot's HTTP API.
//
// A namespace-grain member hands the platform a credential the pivot uses to
// dial the member. The reverse path is not part of that credential and is not
// guaranteed to exist: sit-98 sits behind a VPN the pivot can reach, while the
// member has no route to the pivot's private address. Publishing into the
// namespace uses only the credential's own direction — the agent's
// ServiceAccount already has ConfigMap writes through the Role the grain
// installs, and the pivot reads it with the submitted credential.
type configMapHeartbeatWriter struct {
	client    kubernetes.Interface
	namespace string
	name      string
}

func newConfigMapHeartbeatWriter(client kubernetes.Interface, namespace, name string) *configMapHeartbeatWriter {
	return &configMapHeartbeatWriter{client: client, namespace: namespace, name: name}
}

// newInClusterHeartbeatWriter builds the writer from the Pod's own
// ServiceAccount. The namespace comes from the projected serviceaccount file,
// so the Deployment does not need a flag carrying a value the RoleBinding
// already pins; running in a namespace is what makes it a namespace-grain
// member's agent.
func newInClusterHeartbeatWriter(name string) (*configMapHeartbeatWriter, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("namespace-grain heartbeat: in-cluster config: %w", err)
	}
	raw, err := os.ReadFile(inClusterNamespaceFile)
	if err != nil {
		return nil, fmt.Errorf("namespace-grain heartbeat: read pod namespace: %w", err)
	}
	namespace := strings.TrimSpace(string(raw))
	if namespace == "" {
		return nil, fmt.Errorf("namespace-grain heartbeat: pod namespace is empty")
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("namespace-grain heartbeat: client: %w", err)
	}
	return newConfigMapHeartbeatWriter(client, namespace, name), nil
}

// Write upserts the heartbeat ConfigMap. The whole WardenInfo is stored under
// one key: it already carries the report time and the capability profile, and
// keeping it in one value makes a heartbeat atomic to the reader — a JSON
// document either parses or it does not.
func (w *configMapHeartbeatWriter) Write(ctx context.Context, info scout.WardenInfo) error {
	payload, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("encode heartbeat: %w", err)
	}
	value := string(payload)

	cms := w.client.CoreV1().ConfigMaps(w.namespace)
	cm, err := cms.Get(ctx, w.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		cm, err = cms.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: w.name, Namespace: w.namespace},
			Data:       map[string]string{namespacegrain.HeartbeatDataKey: value},
		}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			// Another replica or a previous beat created it between the Get
			// and the Create; fall through to an update.
			cm, err = cms.Get(ctx, w.name, metav1.GetOptions{})
		}
		if err != nil {
			return fmt.Errorf("create heartbeat configmap %s/%s: %w", w.namespace, w.name, err)
		}
	}
	if err != nil {
		return fmt.Errorf("read heartbeat configmap %s/%s: %w", w.namespace, w.name, err)
	}

	if cm.Data != nil && cm.Data[namespacegrain.HeartbeatDataKey] == value {
		return nil
	}
	if cm.Data == nil {
		cm.Data = make(map[string]string)
	}
	cm.Data[namespacegrain.HeartbeatDataKey] = value
	if _, err := cms.Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		return fmt.Errorf("update heartbeat configmap %s/%s: %w", w.namespace, w.name, err)
	}
	return nil
}
