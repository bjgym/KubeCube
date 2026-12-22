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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/kinds"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// memberRequest is what a declaration names. It is a declaration and not a
// manifest: the object has to exist already, because a group records membership
// and never creates what belongs to it.
type memberRequest struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
}

// declareMember labels one existing environment anchor as a member of a group.
//
// The label is written on the member cluster. On a cluster-grain member it is
// written as the logged-in user, so the member's RBAC decides; on a
// namespace-grain member it is written with the stored credential, because the
// member has no user identity to impersonate and the platform administrator
// boundary has already decided who may operate the workspace. What is added is
// the one label that records the declaration.
func (h *Handler) declareMember(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, groupName := c.Param("namespace"), c.Param("name")

	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, groupName)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.CreateVerb, addr.MemberNamespace, "resourcegroups", "members") {
		return
	}
	if agentgrain.IsGrainGroup(group) {
		fail(c, http.StatusBadRequest, "this group belongs to a namespace-grain member cluster, which cannot bind an environment anchor; environments are available only on cluster-grain members")
		return
	}

	declaration := &memberRequest{}
	if err := decodeBody(c, declaration); err != nil {
		fail(c, http.StatusBadRequest, "the declaration could not be read: %s", err.Error())
		return
	}
	if declaration.APIVersion == "" || declaration.Kind == "" || declaration.Name == "" {
		fail(c, http.StatusBadRequest, "a declaration names an apiVersion, a kind and a name")
		return
	}

	groupUID := string(group.UID)
	if groupUID == "" {
		fail(c, http.StatusConflict, "the group %s/%s has no UID yet, so nothing can be labelled with it", namespace, group.Name)
		return
	}

	access, err := memberAccessForRead(group.Spec.Cluster, user, "")
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}

	gvk, gvr, err := access.resolve(declaration.APIVersion, declaration.Kind)
	if err != nil {
		fail(c, http.StatusBadRequest, "the declared kind cannot be resolved: %s", err.Error())
		return
	}
	if err := checkNamespaced(access, gvk.GroupKind(), gvk.Version); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if !resourcegroup.IsAnchor(gvk.GroupKind()) {
		fail(c, http.StatusBadRequest,
			"only an environment anchor (%s) can be declared into a group; environment resources join through their anchor's ownerReference", resourcegroup.AnchorKind)
		return
	}

	member, err := access.dynamic.Resource(gvr).Namespace(addr.MemberNamespace).Get(c.Request.Context(), declaration.Name, metav1.GetOptions{})
	if err != nil {
		failMemberRead(c, "the declared object", err)
		return
	}
	member.SetGroupVersionKind(gvk)

	if uid := member.GetLabels()[resourcegroup.Label]; uid != "" && uid != groupUID {
		fail(c, http.StatusConflict,
			"the object %s is already a member of group %s, and an object belongs to at most one group", declaration.Name, uid)
		return
	}
	rules := resourcegroup.Group{
		UID:            groupUID,
		Namespace:      addr.MemberNamespace,
		TemplatePolicy: group.Spec.TemplatePolicy,
	}
	if reason := (resourcegroup.Declaration{Group: rules, Object: member}).Check(); reason != "" {
		fail(c, http.StatusConflict, "the environment anchor cannot join the group: %s", reason)
		return
	}

	setGroupLabel(member, groupUID, true)
	if _, err := access.dynamic.Resource(gvr).Namespace(addr.MemberNamespace).Update(c.Request.Context(), member, metav1.UpdateOptions{}); err != nil {
		fail(c, http.StatusInternalServerError, "declaring the member: %s", err.Error())
		return
	}

	succeed(c, gin.H{
		"group": group.Name,
		"member": gin.H{
			"apiVersion": gvk.GroupVersion().String(),
			"kind":       gvk.Kind,
			"namespace":  addr.MemberNamespace,
			"name":       declaration.Name,
		},
	})
}

// releaseMember removes the membership label from one object.
//
// Releasing a member is not deleting it: the object belongs to whoever applied
// it, and all the group ever contributed was a label.
func (h *Handler) releaseMember(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, groupName := c.Param("namespace"), c.Param("name")
	kind, memberName := c.Param("kind"), c.Param("member")

	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, groupName)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.DeleteVerb, addr.MemberNamespace, "resourcegroups", "members") {
		return
	}
	if agentgrain.IsGrainGroup(group) {
		fail(c, http.StatusBadRequest, "this group belongs to a namespace-grain member cluster, which cannot host an environment anchor; environments and their agent environments are available only on cluster-grain members")
		return
	}

	groupUID := string(group.UID)
	if groupUID == "" {
		fail(c, http.StatusConflict, "the group %s/%s has no UID yet", addr.MemberNamespace, group.Name)
		return
	}

	access, err := memberAccessForRead(group.Spec.Cluster, user, "")
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}

	gvk, gvr, err := access.resolve(c.Query("apiVersion"), kind)
	if err != nil {
		fail(c, http.StatusBadRequest, "the kind cannot be resolved: %s", err.Error())
		return
	}
	if err := checkNamespaced(access, gvk.GroupKind(), gvk.Version); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if !resourcegroup.IsAnchor(gvk.GroupKind()) {
		fail(c, http.StatusBadRequest,
			"only an environment anchor (%s) can be released from a group; environment resources are removed by deleting the environment, not by releasing them", resourcegroup.AnchorKind)
		return
	}

	member, err := access.dynamic.Resource(gvr).Namespace(addr.MemberNamespace).Get(c.Request.Context(), memberName, metav1.GetOptions{})
	if err != nil {
		failMemberRead(c, "the member", err)
		return
	}
	member.SetGroupVersionKind(gvk)
	if uid := member.GetLabels()[resourcegroup.Label]; uid != groupUID {
		fail(c, http.StatusConflict, "the object %s is not a member of group %s", memberName, group.Name)
		return
	}

	setGroupLabel(member, groupUID, false)
	if _, err := access.dynamic.Resource(gvr).Namespace(addr.MemberNamespace).Update(c.Request.Context(), member, metav1.UpdateOptions{}); err != nil {
		fail(c, http.StatusInternalServerError, "releasing the member: %s", err.Error())
		return
	}

	response.SuccessReturn(c, nil)
}

// setGroupLabel sets or removes the membership label, leaving every other label
// alone. A label map that is nil becomes an empty one when writing, because
// assigning into nil would panic on an object a cluster returned without labels.
func setGroupLabel(member *unstructured.Unstructured, groupUID string, declare bool) {
	labels := member.GetLabels()
	if labels == nil && declare {
		labels = make(map[string]string, 1)
	}
	if declare {
		labels[resourcegroup.Label] = groupUID
	} else {
		delete(labels, resourcegroup.Label)
	}
	member.SetLabels(labels)
}

// checkNamespaced refuses a cluster-scoped kind: a group holds namespaced
// objects, and a cluster-scoped one has no namespace to be a member of.
func checkNamespaced(access *memberAccess, groupKind schema.GroupKind, version string) error {
	if kinds.IsClusterScoped(groupKind) {
		return errString("the kind " + kinds.String(groupKind) + " is cluster-scoped, and a group holds namespaced objects only")
	}

	mapping, err := access.mapper.RESTMapping(groupKind, version)
	if err != nil {
		return errString("resolving " + kinds.String(groupKind) + ": " + err.Error())
	}
	if mapping.Scope.Name() != meta.RESTScopeNameNamespace {
		return errString("the kind " + kinds.String(groupKind) + " is cluster-scoped, and a group holds namespaced objects only")
	}
	return nil
}

// failMemberRead answers a member-cluster read that failed.
func failMemberRead(c *gin.Context, what string, err error) {
	switch {
	case apierrors.IsNotFound(err):
		fail(c, http.StatusNotFound, "%s was not found in the group's namespace", what)
	case apierrors.IsForbidden(err):
		fail(c, http.StatusForbidden, "the member credential cannot read %s, so the platform cannot vouch for it", what)
	default:
		fail(c, http.StatusInternalServerError, "reading %s: %s", what, err.Error())
	}
}
