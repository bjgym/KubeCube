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

package alerttest

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

func claimAttempt(ctx context.Context, req testRequest, now time.Time) error {
	return claimLease(ctx, clients.Interface().Kubernetes(constants.LocalCluster).Direct(), env.CubeNamespace(), req, now)
}

const claimLabel = "kubecube.io/alert-channel-test"

// One compare-and-swap lease per saved channel and phase across users and
// replicas. Keep it even after timeouts: the provider may have accepted a send.
func claimLease(ctx context.Context, c client.Client, ns string, req testRequest, now time.Time) error {
	t := req.Target
	if ns == "" || now.Sub(req.RequestedAt) > 45*time.Second {
		return errUnavailable
	}
	key, _ := json.Marshal([]any{t.Cluster, t.Namespace, t.UID, t.Receiver, t.Channel, t.Number, req.Phase})
	name := fmt.Sprintf("kubecube-alert-test-%x", sha256.Sum256(key))
	lease := &coordv1.Lease{}
	err := c.Get(ctx, types.NamespacedName{Name: name, Namespace: ns}, lease)
	newClaim := apierrors.IsNotFound(err)
	switch {
	case newClaim:
		lease.ObjectMeta = metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{claimLabel: "true"}}
	case err != nil || lease.ResourceVersion == "" || lease.Labels[claimLabel] != "true" || lease.Spec.HolderIdentity == nil || lease.Spec.RenewTime == nil || lease.DeletionTimestamp != nil:
		return errUnavailable
	case *lease.Spec.HolderIdentity == req.RequestID || now.Sub(lease.Spec.RenewTime.Time) < time.Minute:
		return errDuplicate
	}
	stamp := metav1.NewMicroTime(now)
	seconds := int32(60)
	lease.Spec = coordv1.LeaseSpec{HolderIdentity: &req.RequestID, RenewTime: &stamp, LeaseDurationSeconds: &seconds}
	if newClaim {
		err = c.Create(ctx, lease)
	} else {
		err = c.Update(ctx, lease)
	}
	if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
		return errDuplicate
	}
	if err != nil {
		return errUnavailable
	}
	return nil
}
