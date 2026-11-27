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

package access

import (
	"context"
	"fmt"
	"net/http"

	"k8s.io/apimachinery/pkg/runtime/schema"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/kubecube-io/kubecube/pkg/authentication/authenticators/token"
	"github.com/kubecube-io/kubecube/pkg/authorizer/rbac"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func AllowAccess(cluster string, r *http.Request, operator string, object client.Object) bool {
	client := clients.Interface().Kubernetes(constants.LocalCluster)
	gvk, err := apiutil.GVKForObject(object, client.Direct().Scheme())
	if err != nil {
		clog.Error(err.Error())
		return false
	}
	groupKind := gvk.GroupKind()
	version := gvk.Version
	if client.RESTMapper() == nil {
		return true
	}
	mapping, err := client.RESTMapper().RESTMapping(groupKind, version)
	if err != nil {
		clog.Error(err.Error())
		return false
	}
	user, err := token.GetUserFromReq(r)
	if err != nil {
		clog.Error(err.Error())
		return false
	}
	object.GetObjectKind().GroupVersionKind()

	auth := authorizer.AttributesRecord{
		User:            &userinfo.DefaultInfo{Name: user.Username},
		Verb:            operator,
		Namespace:       object.GetNamespace(),
		APIGroup:        mapping.Resource.Group,
		APIVersion:      mapping.Resource.Version,
		Resource:        mapping.Resource.Resource,
		ResourceRequest: true,
	}
	rbac := rbac.NewDefaultResolver(cluster)
	d, _, err := rbac.Authorize(context.Background(), auth)
	if err != nil {
		clog.Error("%v", err.Error())
	}

	return d == authorizer.DecisionAllow
}

func CheckClusterRole(username string, cluster string, accessMap map[string]string) bool {
	r := rbac.NewDefaultResolver(cluster)
	user := &userinfo.DefaultInfo{Name: username}
	roleList := r.User2UserRole(user)
	for _, role := range roleList {
		if _, ok := accessMap[role]; ok {
			return true
		}
	}
	return false
}

func IsSelf(r *http.Request, username string) bool {
	requestUser, err := token.GetUserFromReq(r)
	if err != nil {
		return false

	}
	return username == requestUser.Username
}

// CheckAuthorize answers whether one logged-in user may perform one operation,
// and refuses whenever it cannot be sure.
//
// It is the boundary of the human-facing agent API, and it is deliberately
// stricter than AllowAccess: a cluster the platform cannot reach, a client
// without a REST mapper, a resource the mapper does not resolve and a subject
// the attributes do not name all refuse. A boundary that answers "allowed" when
// it is missing the thing it would have checked is not a boundary, because the
// only way its failure shows is that somebody did something they could not have
// been allowed to do.
//
// The cluster is named by the caller rather than taken from the request: the
// human API's routes carry an object in one cluster, and a resolver built for
// the pivot would answer questions about a different cluster's RBAC. The
// resolver is built from that cluster's own cache for the same reason —
// NewDefaultResolver falls back to the pivot when the named cluster is missing,
// which is exactly the substitution this function exists to refuse.
func CheckAuthorize(ctx context.Context, cluster, user string, attrs authorizer.Attributes) error {
	if user == "" {
		return fmt.Errorf("no user was given, so nothing may be authorized")
	}
	if attrs == nil {
		return fmt.Errorf("no attributes were given, so nothing may be authorized")
	}
	if attrs.GetUser() == nil || attrs.GetUser().GetName() != user {
		return fmt.Errorf("the attributes do not name the user they were asked about")
	}

	internal, err := multicluster.Interface().Get(cluster)
	if err != nil {
		return fmt.Errorf("the cluster %q is not reachable, so nothing may be authorized in it: %w", cluster, err)
	}
	if internal == nil || internal.Client == nil {
		return fmt.Errorf("the cluster %q has no client, so nothing may be authorized in it", cluster)
	}

	mapper := internal.Client.RESTMapper()
	if mapper == nil {
		return fmt.Errorf("the cluster %q has no REST mapper, so the resource a decision would be about cannot be resolved", cluster)
	}

	asked := schema.GroupVersionResource{
		Group:    attrs.GetAPIGroup(),
		Version:  attrs.GetAPIVersion(),
		Resource: attrs.GetResource(),
	}
	if _, err := mapper.KindFor(asked); err != nil {
		return fmt.Errorf("the resource %s does not resolve in cluster %q, so nothing may be authorized: %w", asked.String(), cluster, err)
	}

	resolver := &rbac.DefaultResolver{Cache: internal.Client.Cache()}
	decision, reason, err := resolver.Authorize(ctx, attrs)
	if err != nil {
		return fmt.Errorf("authorizing %s in cluster %q: %w", asked.String(), cluster, err)
	}
	if decision != authorizer.DecisionAllow {
		if reason == "" {
			reason = "no rule allows it"
		}
		return fmt.Errorf("forbidden: %s", reason)
	}

	return nil
}
