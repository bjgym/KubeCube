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

package openapi

import (
	"io"

	jsoniter "github.com/json-iterator/go"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/test/e2e/framework"
	"github.com/onsi/ginkgo/v2"
)

var json = jsoniter.ConfigCompatibleWithStandardLibrary

var _ = ginkgo.Describe("Test OpenAPI", func() {
	f := framework.NewDefaultFramework("openapi")
	ginkgo.Context("key", func() {
		ginkgo.It("create key", func() {
			url := "/key/create"
			req := f.HttpHelper.Get(f.HttpHelper.FormatUrl(url), nil)
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var result map[string]interface{}
			err = json.Unmarshal(body, &result)
			framework.ExpectNoError(err)
			for k, v := range result {
				switch k {
				case "accessKey", "secretKey":
					framework.ExpectEqual(len(v.(string)), 32)
				case "code":
					framework.ExpectEqual(v.(float64), float64(400))
				case "message":
					framework.ExpectEqual(v.(string), "already have 5 credentials, can't create more.")
				default:
					panic("create key error")
				}
			}
		})

		ginkgo.It("list key and get key token and delete key", func() {
			url := "/key"
			req := f.HttpHelper.Get(f.HttpHelper.FormatUrl(url), nil)
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var keyList userv1.KeyList
			json.Unmarshal(body, &keyList)
			for _, key := range keyList.Items {
				accessKey := key.Name
				secretKey := key.Spec.SecretKey
				url := "/key/token?accessKey=" + accessKey + "&secretKey=" + secretKey
				req := f.HttpHelper.Get(f.HttpHelper.FormatUrl(url), nil)
				resp, err = f.HttpHelper.Client.Do(&req)
				framework.ExpectNoError(err)
				body, err = io.ReadAll(resp.Body)
				framework.ExpectNoError(err)
				var token map[string]string
				err = json.Unmarshal(body, &token)
				framework.ExpectNoError(err)
				_, ok := token["token"]
				framework.ExpectEqual(ok, true)
			}
			if len(keyList.Items) > 0 {
				url = "/key?accessKey=" + keyList.Items[0].Name
				req = f.HttpHelper.Delete(f.HttpHelper.FormatUrl(url))
				resp, err = f.HttpHelper.Client.Do(&req)
				framework.ExpectNoError(err)
				body, err = io.ReadAll(resp.Body)
				framework.ExpectNoError(err)
				framework.ExpectEqual("{\"message\":\"success\"}", string(body))
			}
		})
	})
})
