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

package project

import (
	"context"
	"errors"
	"fmt"

	v1 "k8s.io/api/core/v1"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/domain"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

var notFoundLabelErr = errors.New("can not find .metadata.labels.kubecube.io/tenant label")

func (r *Validator) ValidateCreate(project *tenantv1.Project) error {
	tenantName := project.Labels[constants.TenantLabel]
	if tenantName == "" {
		clog.Info(notFoundLabelErr.Error())
		return notFoundLabelErr
	}

	ctx := context.Background()
	tenant := tenantv1.Tenant{}
	if err := r.Client.Get(ctx, types.NamespacedName{Name: tenantName}, &tenant); err != nil {
		clog.Info("The tenant %s is not exist", tenantName)
		return fmt.Errorf("the tenant is not exist")
	}

	if err := domain.ValidatorDomainSuffix(project.Spec.IngressDomainSuffix); err != nil {
		return err
	}

	clog.Debug("Create validate success, project info: %v", project)
	return nil
}

func (r *Validator) ValidateUpdate(_ *tenantv1.Project, currentProject *tenantv1.Project) error {

	tenantName := currentProject.Labels[constants.TenantLabel]
	if tenantName == "" {
		clog.Info(notFoundLabelErr.Error())
		return notFoundLabelErr
	}

	ctx := context.Background()
	tenant := tenantv1.Tenant{}
	if err := r.Client.Get(ctx, types.NamespacedName{Name: tenantName}, &tenant); err != nil {
		clog.Info("The tenant %s is not exist", tenantName)
		return fmt.Errorf("the tenant is not exist")
	}

	if err := domain.ValidatorDomainSuffix(currentProject.Spec.IngressDomainSuffix); err != nil {
		return err
	}

	clog.Debug("Update validate success, project info: %v", currentProject)

	return nil
}

// DeleteWarnings reports what deleting a project takes with it.
//
// As with a tenant, it no longer refuses the deletion: warden deletes a
// project's spaces once the resource is gone, so refusing would deadlock a
// tenant's cascade, which deletes projects while their spaces still exist. The
// warning keeps the information the refusal used to carry.
func (r *Validator) DeleteWarnings(project *tenantv1.Project) (admission.Warnings, error) {
	// check the namespace we take over has been already deleted
	ctx := context.Background()
	clusters := multicluster.Interface().FuzzyCopy()

	// a project's spaces are what goes with it. Its own namespace is not a
	// space, so it does not block its own project from being deleted.
	lbSelector := ownership.SpaceSelector(project.Name)

	for _, cluster := range clusters {
		if _, isNamespaceGrain := multicluster.NamespaceGrainOf(cluster.Name); isNamespaceGrain {
			// A namespace-grain member cannot list namespaces cluster-wide and
			// its unowned namespace is not part of any project.
			continue
		}
		namespaceList := v1.NamespaceList{}
		if !memberCanAnswer(cluster) {
			// As with a tenant, a member that is not normal cannot answer; its
			// cache would block the admission call until the 10s deadline and
			// make the project impossible to delete.
			continue
		}
		if err := cluster.Client.Cache().List(ctx, &namespaceList, &client.ListOptions{LabelSelector: lbSelector}); err != nil {
			// The warning is advisory; warden cleans the spaces it can reach.
			clog.Error("Can not list namespaces under this project on cluster %s: %v", cluster.Name, err.Error())
			continue
		}
		if len(namespaceList.Items) > 0 {
			return admission.Warnings{
				fmt.Sprintf("deleting project %s also deletes its namespaces and everything in them", project.Name),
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
