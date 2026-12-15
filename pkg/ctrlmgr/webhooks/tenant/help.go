/*
Copyright 2022 KubeCube Authors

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

package tenant

import (
	"context"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// DeleteWarnings reports what deleting a tenant takes with it.
//
// It no longer refuses the deletion. The tenancy controller cascades to the
// projects a tenant owns, so refusing would make a tenant that has projects
// impossible to delete — which is what an operator had to work around by
// deleting the tree bottom-up by hand. The warning keeps the information the
// refusal used to carry.
func DeleteWarnings(tenant *tenantv1.Tenant) (admission.Warnings, error) {
	ctx := context.Background()

	clusters := multicluster.Interface().FuzzyCopy()
	// check if exist related project
	projectList := tenantv1.ProjectList{}
	for _, cluster := range clusters {
		if _, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster.Name); isNamespaceGrain {
			// A namespace-grain member holds no tenant-managed projects and its
			// credential cannot list projects cluster-wide.
			continue
		}
		if !memberCanAnswer(cluster) {
			// A member that is not normal (failed, still being taken over,
			// deleting) or has no client cannot answer a list. Waiting on its
			// cache used to make the admission call hit its 10s deadline, so
			// every tenant deletion became a webhook timeout. The cascade can
			// only reach the clusters that answer.
			continue
		}
		if err := cluster.Client.Cache().List(ctx, &projectList, client.MatchingLabels{constants.TenantLabel: tenant.Name}); err != nil {
			// The warning is advisory and the tenancy controller cascades to
			// the projects it can reach. An unreachable member used to turn
			// every tenant deletion into a 400 ("can not list projects under
			// this tenant") even when the pivot itself held no projects.
			clog.Error("Can not list projects under this tenant on cluster %s: %v", cluster.Name, err.Error())
			continue
		}
		if len(projectList.Items) > 0 {
			return admission.Warnings{
				fmt.Sprintf("deleting tenant %s also deletes the projects under it and everything they contain", tenant.Name),
			}, nil
		}
	}
	return nil, nil
}

// memberCanAnswer reports whether a member cluster can be expected to answer a
// cache list in the admission path. Only a normal cluster with a client is
// consulted; a member that is failed, processing or deleting would block or
// error inside the webhook's 10s deadline.
func memberCanAnswer(cluster *multicluster.FuzzyCluster) bool {
	return cluster != nil && cluster.Client != nil && cluster.RawCluster != nil &&
		cluster.RawCluster.Status.State != nil && *cluster.RawCluster.Status.State == clusterv1.ClusterNormal
}
