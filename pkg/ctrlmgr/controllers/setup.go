/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
