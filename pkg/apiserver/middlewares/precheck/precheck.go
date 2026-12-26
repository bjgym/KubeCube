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
			manager := multicluster.Interface()
			if manager == nil {
				response.FailReturn(c, errcode.CustomReturn(http.StatusServiceUnavailable, "cluster manager is not ready"))
				return
			}
			_, err := manager.Get(cluster)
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
