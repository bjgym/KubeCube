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

package cluster

import (
	"net/http"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// retryCluster is the manual reconnect an operator asks for when a member is
// abnormal or stuck.
//
// The controller already retries on its own: an unreachable cluster enters the
// reconciler's retry queue, and a heartbeat that resumes flips the state back
// to normal through the scout. What it did not offer was a hand-applied retry
// for the states outside that loop — a deploy that failed on an authorization
// answer (the sit-98 report), where the record sat in initFailed while the
// reconciler's automatic requeues only repeated the same refusal. This endpoint
// clears the failure state and lets the reconciler run the takeover from the
// top: same record, same credential, fresh reconcile.
//
// It deliberately does not rewrite the kubeconfig. A credential that is wrong
// re-fails with the same structured reason; replacing it is the edit flow's
// job, not a retry's.
func (h *handler) retryCluster(c *gin.Context) {
	name := c.Param("cluster")
	cluster := &clusterv1.Cluster{}
	err := h.Direct().Get(c.Request.Context(), client.ObjectKey{Name: name}, cluster)
	if err != nil {
		if apierrors.IsNotFound(err) {
			response.FailReturn(c, errcode.CustomReturn(http.StatusNotFound, "cluster %v not found", name))
			return
		}
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError, err.Error()))
		return
	}

	if !cluster.Spec.IsMemberCluster {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"%v is the pivot cluster; it has no takeover to retry", name))
		return
	}
	if cluster.DeletionTimestamp != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"%v is being removed; a retry does not apply", name))
		return
	}

	state := clusterv1.ClusterState("")
	if cluster.Status.State != nil {
		state = *cluster.Status.State
	}
	switch state {
	case clusterv1.ClusterInitFailed, clusterv1.ClusterAbnormal, clusterv1.ClusterReconnectedFailed, clusterv1.ClusterProcessing:
		// All four are retryable: processing (a stalled takeover), the three
		// failure states. Normal needs no retry, and deleting is answered above.
	default:
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"cluster %v is %s and healthy; there is nothing to retry", name, state))
		return
	}

	err = utils.RetryConflictUpdate(c.Request.Context(), h.Direct(), client.ObjectKey{Name: name}, cluster,
		func(obj client.Object) {
			fresh := obj.(*clusterv1.Cluster)
			processing := clusterv1.ClusterProcessing
			fresh.Status.State = &processing
			fresh.Status.Reason = "manual retry requested; re-running the takeover"
		})
	if err != nil {
		clog.Error("retry cluster %v: %v", name, err)
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError, err.Error()))
		return
	}

	clog.Info("cluster %v retry requested by %v", name, c.GetString(constants.UserName))
	response.SuccessJsonReturn(c, "success")
}
