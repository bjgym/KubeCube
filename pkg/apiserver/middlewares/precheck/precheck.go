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

package precheck

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// PreCheck do cluster health check, early return
// if cluster if unhealthy
//
// The maintenance endpoints are exempt: retry and remove exist precisely for
// clusters the multicluster manager does not know — an initFailed member never
// entered the manager, and removing or re-running its takeover is the answer
// — so a health check that reads the manager would refuse the two requests
// whose whole purpose is that cluster. Authentication still applies to them;
// only this health gate does not.
func PreCheck() gin.HandlerFunc {
	return func(c *gin.Context) {
		if maintenancePath(c.FullPath()) {
			return
		}
		cluster := fetchCluster(c)

		clog.Debug("request path: %v, request cluster: %v", c.FullPath(), cluster)

		if len(cluster) > 0 {
			_, err := multicluster.Interface().Get(cluster)
			if err != nil {
				clog.Warn("cluster %v unhealthy, err: %v", cluster, err.Error())
				response.FailReturn(c, errcode.CustomReturn(http.StatusBadRequest, "cluster %v unhealthy", cluster))
				return
			}
		}
	}
}

// maintenancePaths are the cluster-record maintenance endpoints served against
// clusters that may not be in the manager. Matched on the route template gin
// reports, so a query-string cluster name cannot slip past the gate.
var maintenancePaths = map[string]bool{
	"/api/v1/cube/clusters/:cluster/retry": true,
	"/api/v1/cube/clusters/:cluster":       true,
}

// maintenancePath answers whether the request targets one of them.
func maintenancePath(fullPath string) bool {
	return maintenancePaths[fullPath]
}

// fetchCluster fetch cluster in request
func fetchCluster(c *gin.Context) string {
	const key = "cluster"

	switch {
	case len(c.Param(key)) > 0:
		return c.Param(key)
	case len(c.Query(key)) > 0:
		return c.Query(key)
	case len(c.PostForm(key)) > 0:
		return c.PostForm(key)
	default:
		return ""
	}
}
