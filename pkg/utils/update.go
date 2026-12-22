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

package utils

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
)

func UpdateClusterStatus(ctx context.Context, cli client.Client, cluster *clusterv1.Cluster, updateFn func(cluster *clusterv1.Cluster)) error {
	updateFn(cluster)

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		newCluster := &clusterv1.Cluster{}
		err := cli.Get(ctx, types.NamespacedName{Name: cluster.Name}, newCluster)
		if err != nil {
			return err
		}

		newCluster.Status = cluster.Status

		err = cli.Status().Update(ctx, newCluster, &client.SubResourceUpdateOptions{})
		if err != nil {
			return err
		}
		return nil
	})
}

func UpdateClusterStatusByState(ctx context.Context, cli client.Client, cluster *clusterv1.Cluster, state clusterv1.ClusterState) error {
	updateFn := func(cluster *clusterv1.Cluster) {
		reason := fmt.Sprintf("cluster(%v) is %s", cluster.Name, state)
		cluster.Status.State = &state
		cluster.Status.Reason = reason
	}

	return UpdateClusterStatus(ctx, cli, cluster, updateFn)
}

// RetryConflictUpdate is the general form of the per-object retry helpers
// above: fetch fresh, hand the fresh copy to the caller's mutation, write it
// back, and do it again when the server answers the write with a conflict.
//
// It exists because a business handler needed this shape and reached for
// client-go/util/retry directly — which put the version-carrying dependency
// on the wrong side of pkg/conversion's boundary. The fetch-fresh-write loop
// is conflict plumbing, not a version decision, so it belongs here, next to
// the other update helpers; the handler supplies only what the mutation
// needs to see: the fresh object.
//
// The mutator runs on the copy that will be written, so mutations that read
// the object's live state (its UID, its current data) stay correct across
// retries instead of against the request's stale snapshot.
func RetryConflictUpdate(ctx context.Context, cli client.Client, key types.NamespacedName, newObj client.Object, mutate func(obj client.Object)) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := cli.Get(ctx, key, newObj); err != nil {
			return err
		}

		mutate(newObj)

		return cli.Update(ctx, newObj)
	})
}
