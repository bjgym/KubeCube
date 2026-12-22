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
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type sandboxPolicyRequest struct {
	DNSAllowed     bool                             `json:"dnsAllowed"`
	AllowAllEgress bool                             `json:"allowAllEgress"`
	Egress         []appv1.SandboxNetworkEgressRule `json:"egress"`
}

// sandboxPolicyName is deterministic per group, so a second save updates the
// policy the sandbox controller already reads instead of creating a second one.
func sandboxPolicyName(group *appv1.ResourceGroup) string {
	id := string(group.UID)
	if id == "" {
		id = group.Name
	}
	name := strings.ToLower("sandbox-network-" + id)
	if len(name) > 63 {
		name = name[:63]
	}
	return name
}

func groupSandboxPolicy(c *gin.Context) (*appv1.ResourceGroup, client.Client, bool) {
	user, ok := requireCaller(c)
	if !ok {
		return nil, nil, false
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return nil, nil, false
	}
	if addr.Grain {
		fail(c, http.StatusBadRequest, "namespace-grain workspaces do not create sandboxes, so they have no sandbox network policy")
		return nil, nil, false
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.GetVerb, addr.MemberNamespace, "resourcegroups", "") {
		return nil, nil, false
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, nil, false
	}
	return group, cli.Direct(), true
}

func (h *Handler) getSandboxNetworkPolicy(c *gin.Context) {
	group, cli, ok := groupSandboxPolicy(c)
	if !ok {
		return
	}
	list := &appv1.AgentSandboxNetworkPolicyList{}
	if err := cli.List(c.Request.Context(), list, client.InNamespace(group.Namespace)); err != nil {
		fail(c, http.StatusInternalServerError, "listing sandbox network policies: %s", err.Error())
		return
	}
	var found *appv1.AgentSandboxNetworkPolicy
	for i := range list.Items {
		policy := &list.Items[i]
		if policy.Spec.GroupRef != nil && policy.Spec.GroupRef.UID == string(group.UID) {
			if found == nil || policy.Name < found.Name {
				found = policy
			}
		}
	}
	if found == nil {
		succeed(c, gin.H{"policy": nil})
		return
	}
	succeed(c, gin.H{"policy": found})
}

func (h *Handler) putSandboxNetworkPolicy(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	group, _, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.PatchVerb, group.Namespace, "resourcegroups", "") {
		return
	}
	var request sandboxPolicyRequest
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		fail(c, http.StatusBadRequest, "the sandbox network policy could not be read: %s", err.Error())
		return
	}
	if err := validateSandboxPolicyRequest(request); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	policy := &appv1.AgentSandboxNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: sandboxPolicyName(group), Namespace: group.Namespace},
	}
	_, err = controllerutil.CreateOrUpdate(c.Request.Context(), cli.Direct(), policy, func() error {
		policy.Spec = appv1.AgentSandboxNetworkPolicySpec{
			Cluster:        group.Spec.Cluster,
			GroupRef:       &appv1.GroupRef{Name: group.Name, UID: string(group.UID), Cluster: group.Spec.Cluster, Namespace: group.Namespace},
			DNSAllowed:     request.DNSAllowed,
			AllowAllEgress: request.AllowAllEgress,
			Egress:         request.Egress,
		}
		if policy.Labels == nil {
			policy.Labels = map[string]string{}
		}
		policy.Labels["app.kubernetes.io/managed-by"] = "kubecube"
		return nil
	})
	if err != nil {
		if apierrors.IsConflict(err) {
			fail(c, http.StatusConflict, "the sandbox network policy changed while it was being saved")
			return
		}
		fail(c, http.StatusInternalServerError, "saving the sandbox network policy: %s", err.Error())
		return
	}
	succeed(c, gin.H{"policy": policy})
}

func (h *Handler) deleteSandboxNetworkPolicy(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")
	group, _, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.PatchVerb, group.Namespace, "resourcegroups", "") {
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	policy := &appv1.AgentSandboxNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: sandboxPolicyName(group), Namespace: group.Namespace}}
	if err := cli.Direct().Delete(c.Request.Context(), policy); err != nil && !apierrors.IsNotFound(err) {
		fail(c, http.StatusInternalServerError, "deleting the sandbox network policy: %s", err.Error())
		return
	}
	succeed(c, gin.H{"deleted": true})
}

func validateSandboxPolicyRequest(request sandboxPolicyRequest) error {
	for i, rule := range request.Egress {
		if rule.GroupNamespace && rule.CIDR != "" {
			return fmt.Errorf("egress rule %d names both the group namespace and a CIDR", i)
		}
		if !rule.GroupNamespace && rule.CIDR == "" {
			return fmt.Errorf("egress rule %d names neither the group namespace nor a CIDR", i)
		}
		if rule.CIDR != "" {
			if _, _, err := net.ParseCIDR(rule.CIDR); err != nil {
				return fmt.Errorf("egress rule %d has an invalid CIDR: %s", i, rule.CIDR)
			}
		}
		for _, port := range rule.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("egress rule %d has port %d outside 1..65535", i, port)
			}
		}
		for _, protocol := range rule.Protocols {
			switch protocol {
			case "TCP", "UDP", "SCTP":
			default:
				return fmt.Errorf("egress rule %d has unknown protocol %q", i, protocol)
			}
		}
	}
	return nil
}
