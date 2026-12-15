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
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// The maintenance endpoints exist for clusters the multicluster manager does
// not know — an initFailed member never entered it, and retry/remove are the
// answer for exactly that record. The health gate would refuse both requests
// with "cluster %v unhealthy" before they reached their handlers, which is the
// sit-98 report a second time: the feature exists and the gate eats it.

func routerWithGate() (*gin.Engine, *string) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(PreCheck())
	reached := ""
	r.POST("/api/v1/cube/clusters/:cluster/retry", func(c *gin.Context) {
		reached = "retry:" + c.Param("cluster")
		c.Status(http.StatusOK)
	})
	r.DELETE("/api/v1/cube/clusters/:cluster", func(c *gin.Context) {
		reached = "remove:" + c.Param("cluster")
		c.Status(http.StatusOK)
	})
	r.GET("/api/v1/cube/proxy/clusters/:cluster/*url", func(c *gin.Context) {
		reached = "proxy:" + c.Param("cluster")
		c.Status(http.StatusOK)
	})
	return r, &reached
}

func TestMaintenanceEndpointsPassTheGate(t *testing.T) {
	r, reached := routerWithGate()

	// Retry against a cluster the manager does not know must reach its handler.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/cube/clusters/sit-98/retry", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("retry answered %d: the gate must exempt the maintenance endpoints", w.Code)
	}
	if *reached != "retry:sit-98" {
		t.Errorf("handler saw %q, want the retry handler", *reached)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/v1/cube/clusters/sit-98", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("remove answered %d: the gate must exempt the maintenance endpoints", w.Code)
	}
	if *reached != "remove:sit-98" {
		t.Errorf("handler saw %q, want the remove handler", *reached)
	}
}

func TestProxyGateStillGuardsUnknownCluster(t *testing.T) {
	r, reached := routerWithGate()

	// The proxy is not a maintenance endpoint: a request for a cluster the
	// manager does not know is still refused there — that is its working form.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/cube/proxy/clusters/no-such-cluster/api/v1/pods", nil))
	if w.Code == http.StatusOK {
		t.Fatal("proxy request for an unknown cluster passed the health gate; the exemption must not leak past the maintenance paths")
	}
	if *reached != "" {
		t.Errorf("handler saw %q, want none: the gate should have stopped it", *reached)
	}
}

func TestQueryClusterCannotSlipPast(t *testing.T) {
	// A maintenance path matched on the route template only; ?cluster= on
	// another route still goes through the gate.
	r, reached := routerWithGate()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/cube/proxy/clusters/x/api/v1/pods?cluster=sit-98", nil))
	if w.Code == http.StatusOK {
		t.Fatal("a query-string cluster name bypassed the gate on a proxied route")
	}
	if *reached != "" {
		t.Errorf("handler saw %q, want none", *reached)
	}
}
