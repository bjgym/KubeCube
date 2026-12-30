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

package agent

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

// directImpact builds the approval impact of a direct operation on one object.
func directImpact(cluster, operation string, tool appv1.ToolName, target permission.Target, object *unstructured.Unstructured) ModificationImpact {
	return ModificationImpact{
		Operation:  appv1.ApprovalOperation(operation),
		Tool:       tool,
		Cluster:    cluster,
		APIVersion: target.GVK.GroupVersion().String(),
		Kind:       target.GVK.Kind,
		Namespace:  target.Namespace,
		Name:       target.Name,
		UID:        target.UID,
		Exists:     true,
		Object:     object,
	}
}

// refuseDirectWrite answers a direct write whose approval predicate refused
// it. The status is the same forbidden the authorization boundary uses; the
// message names the approval layer so a caller knows asking for more read
// scope is not the answer.
func refuseDirectWrite(c *gin.Context, reason string) {
	if reason == "" {
		reason = "this write is not approved for direct execution"
	}
	fail(c, http.StatusForbidden, "%s", reason)
}

// directDecisionError turns a failure to read the approval facts into the
// request's answer. Approval facts are read from the platform, so a failure is
// a server-side refusal rather than a permission decision.
func directDecisionError(c *gin.Context, err error) {
	fail(c, http.StatusBadGateway, "evaluating the write's approval rules: %s", err.Error())
}
