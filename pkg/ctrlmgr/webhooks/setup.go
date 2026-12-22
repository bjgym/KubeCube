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

package webhooks

import (
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	agentWebhook "github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/agent"
	clusterWebhook "github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/cluster"
	hotplugWebhook "github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/hotplug"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/project"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/quota"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/tenant"
)

// todo: change set func if need

// SetupWithWebhooks set up webhooks into manager
func SetupWithWebhooks(mgr manager.Manager) {
	hookServer := mgr.GetWebhookServer()

	client := mgr.GetClient()
	decoder := admission.NewDecoder(mgr.GetScheme())
	hookServer.Register("/validate-cluster-kubecube-io-v1-cluster", admission.ValidatingWebhookFor(mgr.GetScheme(), clusterWebhook.NewClusterValidator(client)))
	hookServer.Register("/validate-hotplug-kubecube-io-v1-hotplug", admission.ValidatingWebhookFor(mgr.GetScheme(), hotplugWebhook.NewHotplugValidator(client)))
	hookServer.Register("/validate-quota-kubecube-io-v1-cube-resource-quota", &webhook.Admission{Handler: quota.NewCubeResourceQuotaValidator(client, decoder)})
	hookServer.Register("/validate-tenant-kubecube-io-v1-tenant", &webhook.Admission{Handler: tenant.NewValidator(decoder)})
	hookServer.Register("/validate-tenant-kubecube-io-v1-project", &webhook.Admission{Handler: project.NewValidator(client, decoder)})

	// The agent objects the surface writes are validated here: their rules are the
	// half a CRD schema cannot state, such as "exactly one of a group and a
	// session" and "an authorization may only name a tool that can be authorized".
	agentWebhook.Register(hookServer, client, decoder)
}
