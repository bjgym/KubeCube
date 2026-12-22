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

package resources

import (
	"context"

	"github.com/kubecube-io/kubecube/pkg/authorizer/rbac"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

type Access struct {
	Cluster         string
	Name            string
	Operator        string
	APIGroup        string
	Namespace       string
	Resource        string
	ResourceRequest bool
}

func NewSimpleAccess(clusterName string, userName string, namespace string) *Access {

	return NewAccess(clusterName, userName, "get, list", "", namespace, "", true)
}

func NewAccess(clusterName string, userName string, operator string, apiGroup string, namespace string, resource string, isK8sRes bool) *Access {
	a := &Access{
		Cluster:         clusterName,
		Name:            userName,
		Operator:        operator,
		APIGroup:        apiGroup,
		Namespace:       namespace,
		Resource:        resource,
		ResourceRequest: isK8sRes,
	}
	return a
}

func (a *Access) AccessAllow(apiGroup string, resource string, operator string) bool {
	// A namespace-grain member's credential cannot impersonate console users,
	// so member RBAC cannot carry the user's identity. The pivot-side boundary
	// is the platform administrator set; see access.NamespaceGrainUserAllowed.
	if isNamespaceGrain, allowed := access.NamespaceGrainUserAllowed(a.Cluster, a.Name); isNamespaceGrain {
		return allowed
	}

	auth := authorizer.AttributesRecord{
		User:            &userinfo.DefaultInfo{Name: a.Name},
		Verb:            operator,
		APIGroup:        apiGroup,
		Namespace:       a.Namespace,
		Resource:        resource,
		ResourceRequest: true,
	}
	r := rbac.NewDefaultResolver(a.Cluster)
	d, _, err := r.Authorize(context.Background(), auth)
	if err != nil {
		clog.Error("%v", err.Error())
	}

	return d == authorizer.DecisionAllow
}
