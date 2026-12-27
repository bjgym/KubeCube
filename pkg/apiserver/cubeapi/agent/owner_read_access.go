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
	"context"
	"fmt"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

// reviewOwnerAction checks the exact operation on the member. Only a completed
// review can establish that the owner lacks access and may request escalation.
func reviewOwnerAction(ctx context.Context, cluster, user string, attrs authorizationv1.ResourceAttributes) (bool, error) {
	if cluster == "" || user == "" || attrs.Namespace == "" || attrs.Verb == "" || attrs.Resource == "" || attrs.Version == "" {
		return false, fmt.Errorf("the member, owner and namespaced operation must be known")
	}
	if !clients.Ready() {
		return false, fmt.Errorf("member clients are not ready")
	}
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil || cli.ClientSet() == nil {
		return false, fmt.Errorf("the cluster %q has no client set", cluster)
	}
	review := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{User: user, ResourceAttributes: &attrs},
	}
	result, err := cli.ClientSet().AuthorizationV1().SubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return false, fmt.Errorf("checking access on member %q: %w", cluster, err)
	}
	if result == nil || result.Status.EvaluationError != "" || (result.Status.Allowed && result.Status.Denied) {
		return false, fmt.Errorf("the member %q could not reliably evaluate resource access", cluster)
	}
	return result.Status.Allowed, nil
}

// ownerCanReadRequest checks all underlying Kubernetes reads. Selection, scope
// and session eligibility are checked by the caller and again on each read.
func ownerCanReadRequest(ctx context.Context, session *appv1.AgentSession, req *appv1.PermissionRequest) (bool, error) {
	cluster := sessionScopeCluster(session)
	if cluster == "" || session.Spec.Owner.User == "" || session.UID == "" || req == nil {
		return false, fmt.Errorf("a read request needs an identified session owner and member")
	}
	ref := req.Spec.SessionRef
	if ref.Name != session.Name || ref.Namespace != session.Namespace || ref.UID != string(session.UID) {
		return false, fmt.Errorf("the read request belongs to a different session")
	}
	if _, grain := multicluster.NamespaceGrainOf(cluster); grain || !clients.Ready() {
		return false, fmt.Errorf("owner access cannot be verified on member %q", cluster)
	}
	mapper, err := memberMapperOf(cluster)
	if err != nil {
		return false, err
	}
	scope, err := grantScopeOf(req)
	if err != nil {
		return false, err
	}
	checks, err := ownerReadChecks(mapper, scope, req.Spec.Tools)
	if err != nil {
		return false, err
	}
	for check := range checks {
		if ok, err := reviewOwnerAction(ctx, cluster, session.Spec.Owner.User, check); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// Only offer requests for which the owner decision can check every operation.
func ownerReviewableRead(tool appv1.ToolName) bool {
	switch tool {
	case appv1.ToolGetResource, appv1.ToolRenderMember, appv1.ToolListResources, appv1.ToolGetEvents, appv1.ToolGetLogs:
		return true
	}
	return false
}

// A selector can match future objects. Require kind-wide access for selectors
// and wildcard access for a whole namespace instead of sampling objects now.
func ownerReadChecks(mapper meta.RESTMapper, scope permission.Scope, tools []appv1.ToolName) (map[authorizationv1.ResourceAttributes]struct{}, error) {
	if mapper == nil || len(scope.Namespaces) == 0 || len(tools) == 0 {
		return nil, fmt.Errorf("a read request needs resolvable resources, namespaces and tools")
	}
	checks := make(map[authorizationv1.ResourceAttributes]struct{})
	add := func(namespace, name string, gvk schema.GroupVersionKind) error {
		resource := schema.GroupVersionResource{Group: "*", Version: "*", Resource: "*"}
		if !gvk.Empty() {
			if gvk.Kind == "Secret" {
				return fmt.Errorf("a session cannot read secrets")
			}
			mapping, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
			if err != nil {
				return fmt.Errorf("resolving the requested kind: %w", err)
			}
			if mapping == nil || mapping.Scope == nil || mapping.Scope.Name() != meta.RESTScopeNameNamespace || mapping.GroupVersionKind != gvk {
				return fmt.Errorf("the requested kind %s is not a namespaced resource", gvk)
			}
			resource = mapping.Resource
		}
		get := authorizationv1.ResourceAttributes{
			Namespace: namespace, Name: name, Verb: "get", Group: resource.Group, Version: resource.Version, Resource: resource.Resource,
		}
		for _, tool := range tools {
			switch tool {
			case appv1.ToolGetResource, appv1.ToolRenderMember:
				checks[get] = struct{}{}
			case appv1.ToolListResources:
				list := get
				list.Verb, list.Name = "list", ""
				checks[list] = struct{}{}
			case appv1.ToolGetEvents:
				checks[get] = struct{}{}
				checks[authorizationv1.ResourceAttributes{Namespace: namespace, Verb: "list", Version: "v1", Resource: "events"}] = struct{}{}
			case appv1.ToolGetLogs:
				if !gvk.Empty() && (resource.Group != "" || resource.Version != "v1" || resource.Resource != "pods") {
					return fmt.Errorf("only core v1 pods have container logs")
				}
				pod := authorizationv1.ResourceAttributes{Namespace: namespace, Name: name, Verb: "get", Version: "v1", Resource: "pods"}
				checks[pod] = struct{}{}
				pod.Subresource = "log"
				checks[pod] = struct{}{}
			default:
				return fmt.Errorf("cannot verify Kubernetes read access for tool %q", tool)
			}
		}
		return nil
	}

	for _, namespace := range scope.Namespaces {
		if namespace == "" {
			return nil, fmt.Errorf("a read request contains an empty namespace")
		}
		if len(scope.Objects) != 0 {
			continue
		}
		if len(scope.Kinds) == 0 {
			if err := add(namespace, "", schema.GroupVersionKind{}); err != nil {
				return nil, err
			}
		}
		for _, gvk := range scope.Kinds {
			if err := add(namespace, "", gvk); err != nil {
				return nil, err
			}
		}
	}
	for _, object := range scope.Objects {
		if object.Name == "" || object.Namespace == "" || !containsString(scope.Namespaces, object.Namespace) {
			return nil, fmt.Errorf("a read request must name each object in a requested namespace")
		}
		gvk, err := permission.ParseKind(object.APIVersion + "/" + object.Kind)
		if err != nil {
			return nil, err
		}
		if err := add(object.Namespace, object.Name, gvk); err != nil {
			return nil, err
		}
	}
	return checks, nil
}
