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
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// removeCluster deletes the Cluster record on the pivot.
//
// The record's finalizer carries the real teardown: on deletion the controller
// removes the member-side resources (the kubecube-system namespace for a
// cluster-grain member, the installed objects inside the managed namespace for
// a namespace-grain member) and only then releases the record. This endpoint
// therefore does the one thing the console could not do at all — the 移除集群
// 记录 dialog was a manual, and the operator's only fallback was kubectl.
//
// A cluster stuck in initFailed deletes cleanly: it never entered the
// multicluster manager, so the finalizer's cleanup finds nothing to do and
// releases the record immediately. A reachable member runs its teardown first.
// A member that went dark after onboarding is the one case the finalizer can
// hold the record on: the namespace delete against it retries until the member
// answers, which is the honest behavior — the record is the platform's claim
// on that cluster, and it does not vanish silently because the cluster did.
func (h *handler) removeCluster(c *gin.Context) {
	name := c.Param("cluster")
	if name == "" {
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}
	if name == constants.LocalCluster {
		response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest,
			"the pivot cluster's own record cannot be removed; it is the platform itself"))
		return
	}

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
			"%v is the pivot cluster, not a member; its record cannot be removed", name))
		return
	}

	clog.Info("remove cluster record %v by %v", name, c.GetString(constants.UserName))
	err = h.Direct().Delete(c.Request.Context(), cluster)
	if err != nil {
		if apierrors.IsNotFound(err) {
			// A concurrent removal already finished; the caller's goal holds.
			response.SuccessJsonReturn(c, "success")
			return
		}
		clog.Error("remove cluster %v failed: %v", name, err)
		response.FailReturn(c, errcode.CustomReturn(http.StatusInternalServerError,
			"remove cluster %v failed: %v; if the member cluster is unreachable, the record releases as soon as the finalizer's cleanup can run", name, err))
		return
	}

	response.SuccessJsonReturn(c, "success")
}
