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

package agent

import (
	"net/http"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// listAgentPermissions answers the authorizations recorded in one namespace.
//
// This release reads them only: an authorization is what an agent's read is
// checked against, and the surface that lets a person write one is the release
// that compiles and evaluates them. Reading is still needed here because a
// reviewer, and the console beside the session, has to see what is in force.
func (h *Handler) listAgentPermissions(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace := c.Query("namespace")

	if !authorizeNow(c, constants.LocalCluster, user, constants.ListVerb, namespace, "agentpermissions", "") {
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	list := &appv1.AgentPermissionList{}
	opts := []client.ListOption{}
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	if err := cli.Direct().List(c.Request.Context(), list, opts...); err != nil {
		fail(c, http.StatusInternalServerError, "listing agent permissions: %s", err.Error())
		return
	}

	succeed(c, listResult{Total: len(list.Items), Items: list.Items})
}

// getAgentPermission answers one authorization.
func (h *Handler) getAgentPermission(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	permission := &appv1.AgentPermission{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(namespace, name), permission); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the authorization was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "reading the authorization: %s", err.Error())
		return
	}

	// An authorization names the cluster its objects live in; the RBAC that
	// decides who may read it lives in the same cluster. An authorization that
	// names none is the pivot's, because that is where it was written.
	cluster := permission.Spec.Cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	if !authorizeNow(c, cluster, user, constants.GetVerb, namespace, "agentpermissions", "") {
		return
	}

	succeed(c, permission)
}
