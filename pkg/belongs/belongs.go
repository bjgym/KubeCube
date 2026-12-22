/*
Copyright 2022 KubeCube Authors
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

package belongs

import (
	v1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type JudgementFunc func(user *v1.User, obj runtime.Object) (bool, error)

// not thread safe
var resourcesHandlers = map[schema.GroupVersionResource]JudgementFunc{
	{Version: "v1", Resource: constants.ResourceNamespaces}: namespaceJudgement,
	{Version: "v1", Resource: constants.ResourceNode}:       nodeJudgment,
}

func RegisterDeterminer(gvr schema.GroupVersionResource, fn JudgementFunc) {
	resourcesHandlers[gvr] = fn
}

func GetDeterminer(gvr schema.GroupVersionResource) JudgementFunc {
	return resourcesHandlers[gvr]
}

func nodeJudgment(user *v1.User, obj runtime.Object) (bool, error) {
	if v1.IsPlatformAdmin(user) {
		return true, nil
	}

	meatObj, err := meta.Accessor(obj)
	if err != nil {
		return false, err
	}

	if meatObj.GetLabels() == nil {
		return false, nil
	}

	NodeTenant, ok := meatObj.GetLabels()[constants.LabelNodeTenant]
	if ok {
		if NodeTenant == constants.ValueNodeShare {
			return true, nil
		}
		if v1.BelongsToTenant(user, NodeTenant) {
			return true, nil
		}
	}

	return false, nil
}

func namespaceJudgement(user *v1.User, obj runtime.Object) (bool, error) {
	if v1.IsPlatformAdmin(user) {
		return true, nil
	}

	meatObj, err := meta.Accessor(obj)
	if err != nil {
		return false, err
	}

	// A namespace is reachable through either fact it carries: the tenant it
	// belongs to, or the project that owns it. Both are asked, because a tenant
	// member reaches a project's namespace through their tenant and a project
	// member reaches it through their project, and neither implies the other.
	if tenant, ok := ownership.TenantOf(meatObj); ok && v1.BelongsToTenant(user, tenant) {
		return true, nil
	}

	if project, ok := ownership.ProjectOf(meatObj); ok && v1.BelongsToProject(user, project) {
		return true, nil
	}

	return false, nil
}
