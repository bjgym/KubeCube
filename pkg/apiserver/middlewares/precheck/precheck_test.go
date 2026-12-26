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
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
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
	want := http.StatusBadRequest
	if multicluster.Interface() == nil {
		want = http.StatusServiceUnavailable
	}
	if w.Code != want {
		t.Fatalf("proxy health gate returned %d, want %d", w.Code, want)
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
