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

package yamldeploy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/kubecube-io/kubecube/test/e2e/framework"
	"github.com/onsi/ginkgo/v2"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

var _ = ginkgo.Describe("Test Yaml Deploy", func() {
	f := framework.NewDefaultFramework("yamldeploy")
	ginkgo.Context("namespace", func() {
		ginkgo.It("yaml deploy create ns", func() {
			yamlStr := `
apiVersion: v1
kind: Namespace
metadata:
  name: yamldeploye2e`
			url := "/extend/clusters/pivot-cluster/yaml/deploy"
			req := f.HttpHelper.Post(f.HttpHelper.FormatUrl(url), yamlStr, nil)
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var ns corev1.Namespace
			err = json.Unmarshal(body, &ns)
			if err != nil || ns.Name == "" {
				var ret map[string]interface{}
				err = json.Unmarshal(body, &ret)
				framework.ExpectNoError(err)
				framework.ExpectEqual(ret["code"].(float64), float64(400))
				framework.ExpectEqual(ret["message"], "deploy by yaml fail, %!!(MISSING)!(string=namespaces \"yamldeploye2e\" already exists)v(MISSING)")
			} else {
				framework.ExpectEqual(ns.Name, "yamldeploye2e")
				framework.DeleteNamespace(&ns)
			}
		})

		ginkgo.It("yaml deploy create ns used dryRun param", func() {
			yamlStr := `
apiVersion: v1
kind: Namespace
metadata:
  name: yamldeploye2edryrun`
			url := "/extend/clusters/pivot-cluster/yaml/deploy?dryRun=true"
			req := f.HttpHelper.Post(f.HttpHelper.FormatUrl(url), yamlStr, nil)
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var ns corev1.Namespace
			err = json.Unmarshal(body, &ns)
			if err != nil || ns.Name == "" {
				var ret map[string]interface{}
				err = json.Unmarshal(body, &ret)
				framework.ExpectNoError(err)
				framework.ExpectEqual(ret["code"].(float64), float64(400))
				framework.ExpectEqual(ret["message"], "deploy by yaml fail, %!!(MISSING)!(string=namespaces \"yamldeploye2e\" already exists)v(MISSING)")
			} else {
				framework.ExpectEqual(ns.Name, "yamldeploye2edryrun")
			}
		})
	})

	ginkgo.Context("deployment", func() {
		var ns *corev1.Namespace
		var err error
		ginkgo.BeforeEach(func() {
			ns, err = framework.CreateNamespace(context.Background(), f.BaseName)
			framework.ExpectNoError(err)
		})
		ginkgo.AfterEach(func() {
			framework.DeleteNamespace(ns)
		})
		ginkgo.It("yaml deploy create deploy", func() {
			yamlStr := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: deploy-e2e-test
  namespace: %s
spec:
  replicas: 4
  revisionHistoryLimit: 10
  selector:
    matchLabels:
      app: nginx
  template:
    metadata:
      labels:
        app: nginx
    spec:
      containers:
      - name: nginx
        image: nginx:1.14
        ports:
        - containerPort: 80
`
			yamlStr = fmt.Sprintf(yamlStr, ns.Name)
			url := "/extend/clusters/pivot-cluster/yaml/deploy"
			req := f.HttpHelper.Post(f.HttpHelper.FormatUrl(url), yamlStr, nil)
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var dp appsv1.Deployment
			err = json.Unmarshal(body, &dp)
			framework.ExpectNoError(err)
			framework.ExpectEqual(dp.Name, "deploy-e2e-test")
		})
	})

})
