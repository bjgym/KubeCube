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
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/kubectl/pkg/scheme"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/resources"
	"github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/audit"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/international"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

type Handler struct {
	auditHandler audit.Handler
}

type yamlDeployResources struct {
	Objects []unstructured.Unstructured `json:"objects"`
}

func NewHandler(managers *international.Gi18nManagers) *Handler {
	return &Handler{auditHandler: audit.NewHandler(managers)}
}

func (h *Handler) Deploy(c *gin.Context) {
	dryRun := c.Query("dryRun")
	clusterName := c.Param("cluster")
	username := c.GetString(constants.UserName)

	objs := yamlDeployResources{}
	err := c.ShouldBindJSON(&objs)
	if err != nil {
		clog.Warn(err.Error())
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// A body with no objects binds successfully into an empty slice, and the
	// loop below then runs zero times and the handler answers with success. That
	// is how a console sending a bare object instead of {objects:[...]} reported
	// a successful deploy for two years while creating nothing: the request was
	// well formed, it just did not carry a resource. Refuse it here, so the
	// failure is visible at the caller instead of silent at the server.
	if len(objs.Objects) == 0 {
		clog.Warn("yaml deploy request carried no objects")
		response.FailReturn(c, errcode.InvalidBodyFormat)
		return
	}

	// A namespace-grain member may only receive objects inside its managed
	// namespace; a YAML deploy that names any other namespace — or none at
	// all — answers here with the grain, not with the member's raw Forbidden.
	if err := namespaceGrainDeployGuard(clusterName, username, objs.Objects); err != nil {
		response.FailReturn(c, errcode.CustomReturn(http.StatusForbidden, err.Error()))
		return
	}

	clusters := multicluster.Interface().FuzzyCopy()
	cluster, ok := clusters[clusterName]
	if !ok {
		response.FailReturn(c, errcode.ClusterNotFoundError(clusterName))
		return
	}
	// The full client, with its discovery and REST mapper, is what the
	// version decision needs; FuzzyCopy's Client field is the plain
	// controller-runtime handle and does not carry them.
	mgrClient := clients.Interface().Kubernetes(clusterName)
	if mgrClient == nil {
		response.FailReturn(c, errcode.ClusterNotFoundError(clusterName))
		return
	}

	var errs []error

	for _, obj := range objs.Objects {
		objCopy := obj.DeepCopy()
		err := createResource(cluster, mgrClient, username, objCopy, dryRun)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		clog.Info("Deploy %v/%v of %v success", objCopy.GetName(), objCopy.GetNamespace(), objCopy.GroupVersionKind())
		h.sendDeployedAuditEvent(c, objCopy, clusterName)
	}

	err = utilerrors.NewAggregate(errs)
	if err != nil {
		response.FailReturn(c, errcode.BadRequest(err))
		return
	}

	response.SuccessReturn(c, nil)
}

func (h *Handler) sendDeployedAuditEvent(c *gin.Context, obj *unstructured.Unstructured, clusterName string) {
	ctx := context.Background()

	event := &audit.Event{
		EventName:   "create" + obj.GetKind(),
		Description: h.auditHandler.Translate(ctx, http.MethodPost) + obj.GetKind(),
		ResourceReports: []audit.Resource{{
			ResourceType: strings.ToLower(obj.GetKind()),
			ResourceName: fmt.Sprintf("%s/%s/%s/%s", obj.GetName(), obj.GetNamespace(), clusterName, obj.GetUID()),
		}},
		RequestMethod:    http.MethodPost,
		ResponseStatus:   http.StatusOK,
		Url:              c.Request.URL.String(),
		ResponseElements: "success",
	}

	body, err := json.Marshal(obj)
	if err != nil {
		clog.Warn("json marshal failed for %v: %v", event.EventName, err)
		return
	}

	event.RequestParameters = audit.ConsistParameters(c, body)

	// no-block sending
	go h.auditHandler.SendEvent(c, event, &audit.Options{Translate: false})
}

func createResource(cluster *multicluster.FuzzyCluster, mgrClient mgrclient.Client, username string, obj ctrlclient.Object, dryRun string) error {
	unstructuredObj := obj.(*unstructured.Unstructured)

	// The conversion doorway, not a bare rest client. The old path built a
	// per-gvk client whose codec factory was spelled "WithoutConversion" —
	// the one place in the platform that stated its intent to NOT adapt — so
	// a YAML deployed to a cluster whose discovery serves a different
	// spelling of that gvk failed at the server with a 404 an operator could
	// only read as "the cluster is broken". The write goes out rewritten to
	// the version the cluster serves (binding table narrowing discovery),
	// and the object the audit event records is what was actually sent.
	if err := resources.ConvertObjectForCluster(mgrClient.Direct(), mgrClient.CacheDiscovery(), mgrClient.RESTMapper(), unstructuredObj); err != nil {
		return err
	}

	// Impersonation moves from an HTTP header the rest client carried to the
	// config the client is built from: same effect, one mechanism, and it
	// works with the controller-runtime client the doorway wraps. A
	// namespace-grain credential cannot impersonate users (the permission is
	// cluster-scoped), so that grain writes as the stored credential instead;
	// namespaceGrainDeployGuard already restricted the caller to a platform
	// administrator.
	cfg := cluster.Config
	if _, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster.Name); !isNamespaceGrain {
		cfg = resources.ImpersonatedConfig(cluster.Config, username)
	}

	options := []ctrlclient.CreateOption{}
	if dryRun == "true" {
		options = append(options, ctrlclient.DryRunAll)
	}

	cli, err := ctrlclient.New(cfg, ctrlclient.Options{Scheme: scheme.Scheme})
	if err != nil {
		return err
	}
	return cli.Create(context.Background(), unstructuredObj, options...)
}
