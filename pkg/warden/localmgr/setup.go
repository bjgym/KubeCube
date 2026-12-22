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

package localmgr

import (
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	admisson "sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/kubecube-io/kubecube/pkg/utils/ctrlopts"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/alertconfig"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/crds"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/hotplug"
	namespace "github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/namespace"
	project "github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/project"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/quota"
	tenant "github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/tenant"
	user "github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/user"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/webhooks/agentwrite"
	hotplug2 "github.com/kubecube-io/kubecube/pkg/warden/localmgr/webhooks/hotplug"
	project2 "github.com/kubecube-io/kubecube/pkg/warden/localmgr/webhooks/project"
	quota2 "github.com/kubecube-io/kubecube/pkg/warden/localmgr/webhooks/quota"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/webhooks/structural"
	tenant2 "github.com/kubecube-io/kubecube/pkg/warden/localmgr/webhooks/tenant"
)

// setupControllersWithManager set up controllers into manager
func setupControllersWithManager(m *LocalManager, controllers string) error {
	var err error

	ctrls := ctrlopts.ParseControllers(controllers)

	if ctrlopts.IsControllerEnabled("hotplug", ctrls) {
		err = hotplug.SetupWithManager(m.Manager, m.IsMemberCluster, m.Cluster)
		if err != nil {
			return err
		}
	}

	//err = olm.SetupWithManager(m.Manager)
	//if err != nil {
	//	return err
	//}

	if ctrlopts.IsControllerEnabled("tenant", ctrls) {
		err = tenant.SetupWithManager(m.Manager)
		if err != nil {
			return err
		}
	}

	if ctrlopts.IsControllerEnabled("project", ctrls) {
		err = project.SetupWithManager(m.Manager)
		if err != nil {
			return err
		}
	}

	// adopts namespaces the platform should own but that were not built by it:
	// a hand-made tenant namespace, an HNC-materialised project namespace
	if ctrlopts.IsControllerEnabled("namespace", ctrls) {
		err = namespace.SetupWithManager(m.Manager)
		if err != nil {
			return err
		}
	}

	if ctrlopts.IsControllerEnabled("crd", ctrls) {
		err = crds.SetupWithManager(m.Manager, m.PivotClient.Direct())
		if err != nil {
			return err
		}
	}

	// materialises a project's alerting configuration into its spaces, which is
	// what HNC's alertmanagerconfigs propagation did. It stands down by itself
	// when the monitoring CRDs are not served.
	if ctrlopts.IsControllerEnabled("alertconfig", ctrls) {
		err = alertconfig.SetupWithManager(m.Manager)
		if err != nil {
			return err
		}
	}

	if ctrlopts.IsControllerEnabled("quota", ctrls) {
		err = quota.SetupWithManager(m.Manager, m.PivotClient.Direct())
		if err != nil {
			return err
		}
	}

	// A member's CubeResourceQuota is created by the sync manager, not by a
	// controller, so its deletion needs an owner on the member as well. It is
	// deliberately outside these toggles: the sync manager runs on every member
	// regardless of them, and disabling "quota" must not be able to strand an
	// object the pivot has already torn down.
	if m.IsMemberCluster {
		err = quota.SetupCubeResourceQuotaWithManager(m.Manager)
		if err != nil {
			return err
		}
	}

	// A member's Tenant is a copy of the pivot's as well, and it arrives carrying
	// the pivot's tenant finalizer. Its release needs an owner on the member for
	// the same reason, and is registered outside these toggles for the same
	// reason: the sync manager runs on every member regardless of them, so
	// disabling "tenant" must not be able to strand a tenant the pivot has
	// already deleted.
	if m.IsMemberCluster {
		err = tenant.SetupTenantFinalizerWithManager(m.Manager)
		if err != nil {
			return err
		}
	}

	if ctrlopts.IsControllerEnabled("user", ctrls) {
		err = user.SetupWithManager(m.Manager, nil)
		if err != nil {
			return err
		}
	}

	return nil
}

// setupWithWebhooks set up webhooks into manager
func setupWithWebhooks(m *LocalManager) {
	hookServer := m.GetWebhookServer()
	decoder := admisson.NewDecoder(m.GetScheme())
	hookServer.Register("/warden-validate-tenant-kubecube-io-v1-tenant", &webhook.Admission{Handler: tenant2.NewValidator(m.GetClient(), m.IsMemberCluster, decoder)})
	hookServer.Register("/warden-validate-tenant-kubecube-io-v1-project", &webhook.Admission{Handler: project2.NewValidator(m.GetClient(), m.IsMemberCluster, decoder)})
	hookServer.Register("/validate-core-kubernetes-v1-resource-quota", &webhook.Admission{Handler: quota2.NewValidator(m.PivotClient.Direct(), m.GetClient(), decoder)})
	hookServer.Register("/warden-validate-hotplug-kubecube-io-v1-hotplug", admisson.ValidatingWebhookFor(m.GetScheme(), hotplug2.NewHotplugValidator(m.IsMemberCluster)))
	// The member's last line for an agent session's writes: a request that does
	// not carry the agent marker group is allowed straight through.
	hookServer.Register("/warden-validate-app-kubecube-io-v1-agent-write", &webhook.Admission{Handler: agentwrite.NewValidator(m.GetClient())})
	// A tenant's or a project's own namespace is a tree node, not a space: a
	// workload placed there is admitted under no quota and accounted to nobody.
	hookServer.Register("/warden-validate-structural-workload", &webhook.Admission{Handler: structural.NewValidator(m.GetClient())})
}
