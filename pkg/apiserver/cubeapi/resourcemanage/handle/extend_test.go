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

package resourcemanage_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"

	"github.com/gin-gonic/gin"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apis"
	extend "github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/handle"
	_ "github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/resources/register"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

var (
	tcpCmName = "tcp-services"
	udpCmName = "udp-services"
	nginxNs   = "ingress-nginx"
)
var _ = Describe("Handle", func() {

	JustBeforeEach(func() {
		scheme := runtime.NewScheme()
		apis.AddToScheme(scheme)
		corev1.AddToScheme(scheme)
		appsv1.AddToScheme(scheme)
		coordinationv1.AddToScheme(scheme)
		opts := &fake.Options{
			Scheme:               scheme,
			Objs:                 []client.Object{},
			ClientSetRuntimeObjs: []runtime.Object{},
			Lists:                []client.ObjectList{},
		}
		multicluster.InitFakeMultiClusterMgrWithOpts(opts)
		clients.InitCubeClientSetWithOpts(nil)

	})

	It("extend resourceType deployments, but not allow", func() {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		u, _ := url.Parse("https://example.org?selector=metadata.labels.test1=1&pageSize=10&pageNum=1&sortName=metadata.creatiomTimestamps&sortFunc=time&sortOrder=desc")
		request := http.Request{
			URL:    u,
			Header: http.Header{},
		}
		c.Request = &request
		var params []gin.Param
		params = append(params, gin.Param{Key: "cluster", Value: constants.LocalCluster}, gin.Param{Key: "namespace", Value: "ns1"})
		params = append(params, gin.Param{Key: "resourceType", Value: "deployments"}, gin.Param{Key: "resourceName", Value: "d1"})
		c.Params = params
		handler := extend.NewExtendHandler(nginxNs, tcpCmName, udpCmName)
		handler.ExtendHandle(c)
		Expect(w.Code).To(Equal(403))
		Expect(w.Body.String()).To(Equal("{\"code\":403,\"message\":\"Forbidden.\"}"))
	})
	It("extend resourceType unknown", func() {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		u, _ := url.Parse("https://example.org?selector=metadata.labels.test1=1&pageSize=10&pageNum=1&sortName=metadata.creatiomTimestamps&sortFunc=time&sortOrder=desc")
		request := http.Request{
			URL:    u,
			Header: http.Header{},
		}
		c.Request = &request
		var params []gin.Param
		params = append(params, gin.Param{Key: "cluster", Value: constants.LocalCluster}, gin.Param{Key: "namespace", Value: "ns1"})
		params = append(params, gin.Param{Key: "resourceType", Value: "unknown"}, gin.Param{Key: "resourceName", Value: "c1"})
		c.Params = params
		handler := extend.NewExtendHandler(nginxNs, tcpCmName, udpCmName)
		handler.ExtendHandle(c)
		Expect(w.Code).To(Equal(400))
		Expect(w.Body.String()).To(Equal("{\"code\":400,\"message\":\"resource type param error.\"}"))
	})
	It("extend resourceType right, but httpMethod not match", func() {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		u, _ := url.Parse("https://example.org?selector=metadata.labels.test1=1&pageSize=10&pageNum=1&sortName=metadata.creatiomTimestamps&sortFunc=time&sortOrder=desc")
		request := http.Request{
			URL:    u,
			Header: http.Header{},
		}
		c.Request = &request
		var params []gin.Param
		params = append(params, gin.Param{Key: "cluster", Value: constants.LocalCluster}, gin.Param{Key: "namespace", Value: "ns1"})
		params = append(params, gin.Param{Key: "resourceType", Value: "externalAccess"}, gin.Param{Key: "resourceName", Value: "c1"})
		c.Params = params
		handler := extend.NewExtendHandler(nginxNs, tcpCmName, udpCmName)
		handler.ExtendHandle(c)
		Expect(w.Code).To(Equal(400))
		Expect(w.Body.String()).To(Equal("{\"code\":400,\"message\":\"not match http method.\"}"))
	})
})
