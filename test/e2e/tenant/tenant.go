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

package tenant

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"strconv"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/test/e2e/framework"
	"github.com/onsi/ginkgo/v2"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
)

var _ = ginkgo.Describe("Test Tenant and Project", func() {
	f := framework.NewDefaultFramework("tenant")
	ginkgo.Context("tenant and project", func() {
		randnum := strconv.Itoa(rand.Intn(10000))
		var tenantName = fmt.Sprintf("e2etest-tenant-%s", randnum)
		var projectName = fmt.Sprintf("e2etest-project-%s", randnum)
		var cli client.Client
		ginkgo.BeforeEach(func() {
			cli = clients.Interface().Kubernetes(constants.LocalCluster)
		})

		ginkgo.It("create tenant", func() {

			tenantJson := "{\"apiVersion\":\"tenant.kubecube.io/v1\",\"kind\":\"Tenant\",\"metadata\":{\"name\":\"" + tenantName + "\"},\"spec\":{\"displayName\":\"my-tenant\",\"description\":\"my-tenant\"}}"
			url := "/proxy/clusters/pivot-cluster/apis/tenant.kubecube.io/v1/tenants"
			req := f.HttpHelper.Post(f.HttpHelper.FormatUrl(url), tenantJson, nil)
			_, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
		})

		ginkgo.It("create project without tenant", func() {
			projectJson := "{\"apiVersion\":\"tenant.kubecube.io/v1\",\"kind\":\"Project\",\"metadata\":{\"name\":\"project-sample\"},\"spec\":{\"description\":\"my-project\",\"displayName\":\"my-project\"}}"
			url := "/proxy/clusters/pivot-cluster/apis/tenant.kubecube.io/v1/projects"
			req := f.HttpHelper.Post(f.HttpHelper.FormatUrl(url), projectJson, nil)
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var statusErr metav1.Status
			err = json.Unmarshal(body, &statusErr)
			framework.ExpectNoError(err)
			framework.ExpectEqual(int32(403), statusErr.Code)
			framework.ExpectEqual("can not find .metadata.labels.kubecube.io/tenant label", string(statusErr.Reason))
		})

		ginkgo.It("create project within tenant", func() {
			projectJson := "{\"apiVersion\":\"tenant.kubecube.io/v1\",\"kind\":\"Project\",\"metadata\":{\"labels\":{\"kubecube.io/tenant\":\"" + tenantName + "\"},\"name\":\"" + projectName + "\"},\"spec\":{\"description\":\"my-project\",\"displayName\":\"my-project\"}}"
			url := "/proxy/clusters/pivot-cluster/apis/tenant.kubecube.io/v1/projects"
			req := f.HttpHelper.Post(f.HttpHelper.FormatUrl(url), projectJson, nil)
			_, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
		})

		ginkgo.It("has namespace in tenant.spec and project.spec", func() {
			err := wait.PollUntilContextTimeout(context.Background(), f.Timeouts.WaitInterval, f.Timeouts.WaitTimeout, false,
				func(ctx context.Context) (bool, error) {
					var tenant tenantv1.Tenant
					err := cli.Direct().Get(ctx, types.NamespacedName{Name: tenantName}, &tenant)
					if err != nil {
						return false, nil
					} else {
						framework.ExpectEqual(constants.TenantNsPrefix+tenantName, tenant.Spec.Namespace)
						return true, nil
					}
				})
			framework.ExpectNoError(err)

			err = wait.PollUntilContextTimeout(context.Background(), f.Timeouts.WaitInterval, f.Timeouts.WaitTimeout, false,
				func(ctx context.Context) (bool, error) {
					var project tenantv1.Project
					err := cli.Direct().Get(ctx, types.NamespacedName{Name: projectName}, &project)
					if err != nil {
						return false, nil
					} else {
						framework.ExpectEqual(constants.ProjectNsPrefix+projectName, project.Spec.Namespace)
						return true, nil
					}
				})
			framework.ExpectNoError(err)
		})

		ginkgo.It("delete project before delete .spec.namespace", func() {
			url := "/proxy/clusters/pivot-cluster/apis/tenant.kubecube.io/v1/projects/" + projectName
			req := f.HttpHelper.Delete(f.HttpHelper.FormatUrl(url))
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var statusErr metav1.Status
			err = json.Unmarshal(body, &statusErr)
			framework.ExpectNoError(err)
			framework.ExpectEqual(int32(403), statusErr.Code)
		})

		// The platform deletes the tree from the top now: a project's namespace is
		// what its spaces live in, and warden removes it once the project is gone.
		// The webhooks used to refuse the delete until the namespaces had been
		// removed by hand; they warn instead, because a refusal deadlocks the
		// cascade that deletes a project while its spaces still exist.
		ginkgo.It("delete project cascades to its namespace", func() {
			url := "/proxy/clusters/pivot-cluster/apis/tenant.kubecube.io/v1/projects/" + projectName
			req := f.HttpHelper.Delete(f.HttpHelper.FormatUrl(url))
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var status metav1.Status
			err = json.Unmarshal(body, &status)
			framework.ExpectNoError(err)
			framework.ExpectEqual("Success", status.Status)

			// warden deletes the project's spaces and then its namespace
			err = wait.PollUntilContextTimeout(context.Background(), f.Timeouts.WaitInterval, f.Timeouts.WaitTimeout, false, func(ctx context.Context) (bool, error) {
				var ns v1.Namespace
				err := cli.Direct().Get(ctx, types.NamespacedName{Name: constants.ProjectNsPrefix + projectName}, &ns)
				if err != nil && apierrors.IsNotFound(err) {
					return true, nil
				}
				return false, nil
			})
			framework.ExpectNoError(err)
		})

		ginkgo.It("delete tenant cascades to its projects", func() {
			url := "/proxy/clusters/pivot-cluster/apis/tenant.kubecube.io/v1/tenants/" + tenantName
			req := f.HttpHelper.Delete(f.HttpHelper.FormatUrl(url))
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var status metav1.Status
			err = json.Unmarshal(body, &status)
			framework.ExpectNoError(err)
			framework.ExpectEqual("Success", status.Status)

			// the tenant namespace is the parent of the project namespaces, so it
			// can only go once they have
			err = wait.PollUntilContextTimeout(context.Background(), f.Timeouts.WaitInterval, f.Timeouts.WaitTimeout, false, func(ctx context.Context) (bool, error) {
				var ns v1.Namespace
				err := cli.Direct().Get(ctx, types.NamespacedName{Name: constants.TenantNsPrefix + tenantName}, &ns)
				if err != nil && apierrors.IsNotFound(err) {
					return true, nil
				}
				return false, nil
			})
			framework.ExpectNoError(err)
		})

		ginkgo.It("delete tenant after delete .spec.namespace", func() {
			var ns v1.Namespace
			err := cli.Direct().Get(context.TODO(), types.NamespacedName{Name: constants.TenantNsPrefix + tenantName}, &ns)
			framework.ExpectNoError(err)
			err = framework.DeleteNamespace(&ns)
			framework.ExpectNoError(err)
			url := "/proxy/clusters/pivot-cluster/apis/tenant.kubecube.io/v1/tenants/" + tenantName
			req := f.HttpHelper.Delete(f.HttpHelper.FormatUrl(url))
			resp, err := f.HttpHelper.Client.Do(&req)
			framework.ExpectNoError(err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			framework.ExpectNoError(err)
			var status metav1.Status
			err = json.Unmarshal(body, &status)
			framework.ExpectNoError(err)
			framework.ExpectEqual("Success", status.Status)
		})
	})

})
