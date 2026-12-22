/*
Copyright 2023 KubeCube Authors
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

package configmap

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	resourcemanage "github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/handle"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/resources"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/resourcemanage/resources/enum"
	"github.com/kubecube-io/kubecube/pkg/clients"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
)

func init() {
	resourcemanage.SetExtendHandler(enum.ConfigMapType, handle)
}

type extenderPerReq struct {
	ginContext *gin.Context
	client     mgrclient.Client
	cluster    string
	namespace  string
	name       string
}

func handle(extendCtx resourcemanage.ExtendContext) (interface{}, *errcode.ErrorInfo) {
	access := resources.NewSimpleAccess(extendCtx.Cluster, extendCtx.Username, extendCtx.Namespace)
	if allow := access.AccessAllow("", "configmaps", "create"); !allow {
		return nil, errcode.ForbiddenErr
	}
	cli := clients.Interface().Kubernetes(extendCtx.Cluster)
	if cli == nil {
		return nil, errcode.ClusterNotFoundError(extendCtx.Cluster)
	}
	// The wrapped client converts on the way in and back on the way out, so
	// this handler keeps its typed spellings while the cluster answers in
	// whatever version the binding table and its own discovery serve.
	cli = resources.WrapWithVersionConvertor(cli)
	ext := extenderPerReq{
		client:     cli,
		ginContext: extendCtx.GinContext,
		cluster:    extendCtx.Cluster,
		name:       extendCtx.ResourceName,
		namespace:  extendCtx.Namespace,
	}
	return ext.processReq()
}

func (e *extenderPerReq) processReq() (_ interface{}, errInfo *errcode.ErrorInfo) {
	switch e.ginContext.Request.Method {
	case http.MethodPost:
		return e.processCreate()
	case http.MethodPut:
		return e.processUpdate()
	case http.MethodDelete:
		return e.processDelete()
	}

	return nil, errcode.NotFoundErr
}

func (e *extenderPerReq) processCreate() (_ interface{}, errInfo *errcode.ErrorInfo) {
	c := e.ginContext
	cli := e.client

	cm := &v1.ConfigMap{}
	if err := c.ShouldBindJSON(cm); err != nil {
		return nil, errcode.InvalidBodyFormat
	}

	cm.Namespace = e.namespace

	if err := cli.Direct().Create(c.Request.Context(), cm); err != nil {
		return nil, errcode.BadRequest(err)
	}

	audit.SetAuditInfo(c, audit.CreateConfigMap, generateCmName(cm.Name, cm.Namespace, e.cluster, string(cm.UID)), cm)

	return nil, nil
}

func (e *extenderPerReq) processUpdate() (_ interface{}, errInfo *errcode.ErrorInfo) {
	c := e.ginContext
	cli := e.client

	action := c.Query("action")

	toUpdateCm := &v1.ConfigMap{}
	err := c.ShouldBindJSON(toUpdateCm)
	if err != nil {
		return nil, errcode.BadRequest(err)
	}

	ctx := c.Request.Context()

	toUpdateCm.Name = e.name
	toUpdateCm.Namespace = e.namespace

	var uid types.UID

	// The fetch-fresh-write loop lives in pkg/utils with the other update
	// helpers, so this handler never imports client-go for conflict plumbing
	// — the wrapper's converting client is what performs both the read and
	// the write, which is the point of having wrapped it.
	newCm := &v1.ConfigMap{}
	err = utils.RetryConflictUpdate(ctx, cli.Direct(), types.NamespacedName{Name: toUpdateCm.Name, Namespace: toUpdateCm.Namespace}, newCm, func(obj client.Object) {
		fresh := obj.(*v1.ConfigMap)
		uid = fresh.UID

		fresh.Labels = toUpdateCm.Labels
		fresh.Annotations = toUpdateCm.Annotations
		fresh.Data = toUpdateCm.Data
		fresh.Finalizers = toUpdateCm.Finalizers
		fresh.BinaryData = toUpdateCm.BinaryData
		fresh.Immutable = toUpdateCm.Immutable
	})
	if err != nil {
		return nil, errcode.BadRequest(err)
	}

	if action == "rollout" {
		audit.SetAuditInfo(c, audit.RolloutConfigMap, generateCmName(toUpdateCm.Name, toUpdateCm.Namespace, e.cluster, string(uid)), toUpdateCm)
	} else {
		audit.SetAuditInfo(c, audit.UpdateConfigMap, generateCmName(toUpdateCm.Name, toUpdateCm.Namespace, e.cluster, string(uid)), toUpdateCm)
	}

	return nil, nil
}

func (e *extenderPerReq) processDelete() (_ interface{}, errInfo *errcode.ErrorInfo) {
	c := e.ginContext
	ctx := c.Request.Context()
	cmName := e.name
	cmNamespace := e.namespace
	cluster := e.cluster

	if len(cmName) == 0 || len(cmNamespace) == 0 {
		return nil, errcode.BadRequest(nil)
	}

	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		return nil, errcode.ClusterNotFoundError(cluster)
	}
	// Same doorway as the create path: a delete is a write against the
	// version the cluster serves, and its Get must read that version too.
	cli = resources.WrapWithVersionConvertor(cli)

	toDeleteCm := &v1.ConfigMap{}
	err := cli.Direct().Get(ctx, types.NamespacedName{Name: cmName, Namespace: cmNamespace}, toDeleteCm)
	if err != nil && errors.IsNotFound(err) {
		return nil, errcode.BadRequest(err)
	}

	if err := cli.Direct().Delete(ctx, toDeleteCm); err != nil {
		return nil, errcode.BadRequest(err)
	}

	audit.SetAuditInfo(c, audit.DeleteConfigMap, generateCmName(toDeleteCm.Name, toDeleteCm.Namespace, cluster, string(toDeleteCm.UID)), toDeleteCm)

	return nil, nil
}

// generateCmName will generate configmap name by {name}/{namespace}/{cluster}/{uid}
func generateCmName(name, namespace, cluster, uid string) string {
	return name + "/" + namespace + "/" + cluster + "/" + uid
}
