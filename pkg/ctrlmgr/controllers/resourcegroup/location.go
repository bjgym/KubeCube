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

package resourcegroup

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	rg "github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// LocationReader answers where a group sits: the labels of its namespace, then
// the project that owns it, then the cluster it names.
//
// It is an interface because the three objects live on the pivot, and a unit
// test supplies them directly instead of standing up a cluster. Every answer
// may be empty: an unlabelled place is not an error, it is a location that
// records nothing, and the derivation turns that into production.
type LocationReader interface {
	// NamespaceLabels reads the labels of the namespace a group lives in.
	NamespaceLabels(ctx context.Context, cluster, namespace string) (map[string]string, error)

	// ProjectLabels reads the labels of the project owning that namespace.
	ProjectLabels(ctx context.Context, project string) (map[string]string, error)

	// ClusterLabels reads the labels of the cluster a group names.
	ClusterLabels(ctx context.Context, cluster string) (map[string]string, error)
}

// ClusterLocationReader is the LocationReader the controller runs with.
//
// The namespace is read from the cluster the group names, because that is where
// a space actually lives; the project and the cluster objects live on the pivot.
// A namespace the platform does not own has no project, and a cluster that does
// not exist has no labels: both are answered with nothing rather than refused,
// because neither stops the derivation from reaching the default.
type ClusterLocationReader struct {
	Clients clients.Clients
}

func (l ClusterLocationReader) NamespaceLabels(ctx context.Context, cluster, namespace string) (map[string]string, error) {
	kube := l.Clients.Kubernetes(cluster)
	if kube == nil {
		return nil, fmt.Errorf("cluster %q has no client", cluster)
	}

	ns := &corev1.Namespace{}
	if err := kube.Direct().Get(ctx, types.NamespacedName{Name: namespace}, ns); err != nil {
		return nil, err
	}
	return ns.GetLabels(), nil
}

func (l ClusterLocationReader) ProjectLabels(ctx context.Context, project string) (map[string]string, error) {
	if project == "" {
		return nil, nil
	}

	pivot := l.Clients.Kubernetes(constants.LocalCluster)
	if pivot == nil {
		return nil, fmt.Errorf("the platform's own cluster has no client")
	}

	object := &tenantv1.Project{}
	if err := pivot.Direct().Get(ctx, types.NamespacedName{Name: project}, object); err != nil {
		return nil, err
	}
	return object.GetLabels(), nil
}

func (l ClusterLocationReader) ClusterLabels(ctx context.Context, cluster string) (map[string]string, error) {
	if cluster == "" {
		return nil, nil
	}

	pivot := l.Clients.Kubernetes(constants.LocalCluster)
	if pivot == nil {
		return nil, fmt.Errorf("the platform's own cluster has no client")
	}

	object := &clusterv1.Cluster{}
	if err := pivot.Direct().Get(ctx, types.NamespacedName{Name: cluster}, object); err != nil {
		return nil, err
	}
	return object.GetLabels(), nil
}

// environmentOf reads where a group sits, in the order the derivation needs:
// the narrowest place that records an environment wins.
//
// Its second answer says whether the question was answered at all. A namespace
// that could not be read is reported as unanswered rather than as production:
// "the read failed" is not the observation "this is production", and writing
// production over staging because of one failed GET would quietly ask two
// reviewers for a change one reviewer is supposed to decide. The caller keeps
// whatever it recorded last.
func (r *Reconciler) environmentOf(ctx context.Context, group *appv1.ResourceGroup) (appv1.Environment, bool) {
	if r.Namespaces == nil {
		return group.Status.Environment, false
	}

	// The labels are the member namespace's: a namespace-grain group's
	// metadata.namespace is the pivot storage key, which carries no tenancy. A
	// group whose address cannot be resolved keeps the last recorded answer
	// rather than being labelled production.
	namespace, err := agentgrain.TargetNamespaceOfGroup(group)
	if err != nil {
		clog.Info("resourcegroup: the member namespace of group %s/%s could not be resolved for its environment: %v",
			group.Spec.Cluster, group.Namespace, err)
		return group.Status.Environment, false
	}

	namespaceLabels, err := r.Namespaces.NamespaceLabels(ctx, group.Spec.Cluster, namespace)
	if err != nil {
		clog.Info("resourcegroup: the namespace %s/%s could not be read for its environment: %v",
			group.Spec.Cluster, namespace, err)
		return group.Status.Environment, false
	}

	// The project and the cluster only add detail the namespace did not already
	// record, so failing to read one of them does not fail the answer: the
	// derivation continues with what it has.
	var projectLabels, clusterLabels map[string]string
	if kind, project, ok := ownership.OfLabels(namespaceLabels); ok && kind == ownership.KindProject {
		if labels, err := r.Namespaces.ProjectLabels(ctx, project); err == nil {
			projectLabels = labels
		}
	}
	if labels, err := r.Namespaces.ClusterLabels(ctx, group.Spec.Cluster); err == nil {
		clusterLabels = labels
	}

	return rg.DeriveEnvironment(namespaceLabels, projectLabels, clusterLabels), true
}
