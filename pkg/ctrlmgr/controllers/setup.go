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

package controllers

import (
	"errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/agentpermission"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/agentsession"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/binding"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/changerequest"
	cluster "github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/cluster"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/modificationrequest"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/permissionrequest"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/quota"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/tenancy"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	"github.com/kubecube-io/kubecube/pkg/utils/ctrlopts"
)

var setupFns = make(ctrlopts.ControllerInitFns)

func init() {
	// setup controllers
	setupFns["cluster"] = cluster.SetupWithManager
	setupFns["cuberesourcequota"] = quota.SetupWithManager
	setupFns["clusterrolebinding"] = binding.SetupClusterRoleBindingReconcilerWithManager
	setupFns["rolebinding"] = binding.SetupRoleBindingReconcilerWithManager
	// cascades a tenant's deletion to the projects it owns
	setupFns["tenancy"] = tenancy.SetupWithManager
	// observes what each resource group holds and reports members that left it
	setupFns["resourcegroup"] = resourcegroup.SetupWithManager
	// advances an agent session to Ready, and retires a token with the session
	setupFns["agentsession"] = agentsession.SetupWithManager
	// derives the baseline authorization a group's sessions decide against
	setupFns["agentpermission"] = agentpermission.SetupWithManager
	// decides the permission requests a session submits, and creates the
	// authorization an approval produces (one line, approved by the Lead)
	setupFns["permissionrequest"] = permissionrequest.SetupWithManager
	// advances a change request once enough people have approved it, and marks
	// it applied once a person records landing it
	setupFns["changerequest"] = changerequest.SetupWithManager
	// times out an undecided modification request and marks a stale execution
	// claim Unknown; it never executes a member write
	setupFns["modificationrequest"] = modificationrequest.SetupWithManager
}

// SetupWithManager set up controllers into manager
func SetupWithManager(m manager.Manager, controllers string, opts *options.Options) error {
	for name, f := range setupFns {
		if !ctrlopts.IsControllerEnabled(name, ctrlopts.ParseControllers(controllers)) {
			continue
		}
		if err := f(m, opts); err != nil {
			var kindMatchErr *meta.NoKindMatchError
			if errors.As(err, &kindMatchErr) {
				clog.Warn("CRD %v is not installed, its controller will dry run!", kindMatchErr.GroupKind)
				continue
			}
			return err
		}
	}
	return nil
}

// Selected returns the configured controllers before manager startup.
func Selected(raw string) ([]string, error) {
	names := make([]string, 0, len(setupFns))
	for name := range setupFns {
		names = append(names, name)
	}
	return ctrlopts.Selected(raw, names)
}
