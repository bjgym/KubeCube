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

package resourcemanage

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"k8s.io/client-go/rest"

	"github.com/kubecube-io/kubecube/pkg/multicluster"
)

func TestProxyDirectorHost(t *testing.T) {
	for _, host := range []string{"cluster.example:6443", "[2001:db8::1]:8443", "cluster.example"} {
		t.Run(host, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodGet, "http://console.example/proxy?follow=true", nil)
			c.Request.Header.Set("Connection", "Upgrade")
			c.Request.Header.Set("Upgrade", "websocket")
			cluster := &multicluster.InternalCluster{Config: &rest.Config{Host: "https://" + host}}
			req := c.Request.Clone(c.Request.Context())
			const path = "/api/v1/namespaces/demo/pods/browser:6080/proxy/websockify"
			directerFunc(c, cluster, path, "test", "", false, nil)(req)
			if req.Host != host || req.URL.Host != host || req.URL.Scheme != "https" {
				t.Errorf("outbound Host = %q, URL = %v, want host %q", req.Host, req.URL, host)
			}
			if req.URL.Path != path || req.URL.Query().Get("follow") != "true" || req.Header.Get("Upgrade") != "websocket" {
				t.Errorf("proxy changed upgrade request: %v, upgrade=%s", req.URL, req.Header.Get("Upgrade"))
			}
		})
	}
}
