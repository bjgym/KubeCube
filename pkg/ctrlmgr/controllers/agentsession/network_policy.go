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

package agentsession

import (
	"context"
	"fmt"
	"net"
	"sort"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	// dnsNamespace is the conventional namespace of cluster DNS. The policy
	// targets its metadata name label, which Kubernetes adds to every namespace.
	dnsNamespace = "kube-system"
	// namespaceNameLabel is the label Kubernetes puts on every namespace.
	namespaceNameLabel = "kubernetes.io/metadata.name"
)

// sandboxNetworkPolicyFor builds the policy for one sandbox. A policy that
// names the session wins over a policy for its group; the built-in closed
// policy remains the fallback when no object configures one, so an operator who
// has not opted into a policy keeps the previous default.
func (r *Reconciler) sandboxNetworkPolicyFor(ctx context.Context, session *appv1.AgentSession, namespace string) (*networkingv1.NetworkPolicy, error) {
	if r.Client == nil {
		return sandboxNetworkPolicy(namespace), nil
	}
	list := &appv1.AgentSandboxNetworkPolicyList{}
	if err := r.Client.List(ctx, list, client.InNamespace(session.Namespace)); err != nil {
		return nil, fmt.Errorf("listing sandbox network policies: %w", err)
	}
	sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Name < list.Items[j].Name })

	var sessionPolicy, groupPolicy *appv1.AgentSandboxNetworkPolicy
	for i := range list.Items {
		policy := &list.Items[i]
		if !policy.DeletionTimestamp.IsZero() {
			continue
		}
		if policy.Spec.SessionRef != nil && policy.Spec.SessionRef.UID == string(session.UID) {
			sessionPolicy = policy
			break
		}
		if policy.Spec.GroupRef != nil && policy.Spec.GroupRef.UID == groupRefOfSession(session).UID {
			groupPolicy = policy
		}
	}
	chosen := sessionPolicy
	if chosen == nil {
		chosen = groupPolicy
	}
	if chosen == nil {
		return sandboxNetworkPolicy(namespace), nil
	}
	return networkPolicyFromObject(chosen, namespace, groupRefOfSession(session).Namespace)
}

func networkPolicyFromObject(policy *appv1.AgentSandboxNetworkPolicy, namespace, groupNamespace string) (*networkingv1.NetworkPolicy, error) {
	spec := policy.Spec
	if spec.GroupRef == nil && spec.SessionRef == nil {
		return nil, fmt.Errorf("sandbox network policy %s/%s names neither a group nor a session", policy.Namespace, policy.Name)
	}
	if spec.GroupRef != nil && spec.SessionRef != nil {
		return nil, fmt.Errorf("sandbox network policy %s/%s names both a group and a session", policy.Namespace, policy.Name)
	}
	out := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: networkPolicyName, Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}
	if spec.AllowAllEgress {
		out.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
		return out, nil
	}

	if spec.DNSAllowed {
		out.Spec.Egress = append(out.Spec.Egress, dnsEgressRule())
	}
	for _, rule := range spec.Egress {
		egress, err := egressRuleOf(rule, groupNamespace)
		if err != nil {
			return nil, fmt.Errorf("sandbox network policy %s/%s: %w", policy.Namespace, policy.Name, err)
		}
		out.Spec.Egress = append(out.Spec.Egress, egress)
	}
	return out, nil
}

func dnsEgressRule() networkingv1.NetworkPolicyEgressRule {
	udp, tcp := corev1.ProtocolUDP, corev1.ProtocolTCP
	port := intstr.FromInt(53)
	return networkingv1.NetworkPolicyEgressRule{
		To: []networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{namespaceNameLabel: dnsNamespace}},
		}},
		Ports: []networkingv1.NetworkPolicyPort{
			{Protocol: &udp, Port: &port},
			{Protocol: &tcp, Port: &port},
		},
	}
}

func egressRuleOf(rule appv1.SandboxNetworkEgressRule, groupNamespace string) (networkingv1.NetworkPolicyEgressRule, error) {
	out := networkingv1.NetworkPolicyEgressRule{}
	switch {
	case rule.GroupNamespace:
		if groupNamespace == "" {
			return out, fmt.Errorf("a group-namespace rule needs the group's namespace")
		}
		out.To = append(out.To, networkingv1.NetworkPolicyPeer{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{namespaceNameLabel: groupNamespace}},
		})
	case rule.CIDR != "":
		if _, _, err := net.ParseCIDR(rule.CIDR); err != nil {
			return out, fmt.Errorf("cidr %q is not an IP block: %w", rule.CIDR, err)
		}
		out.To = append(out.To, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: rule.CIDR}})
	default:
		// An empty destination rule means the caller deliberately allowed every
		// destination. Keeping it expressible is why AllowAllEgress exists, but a
		// list item that names no scope would otherwise read as a mistake.
		return out, fmt.Errorf("an egress rule names groupNamespace or cidr")
	}
	if len(rule.Ports) == 0 {
		if len(rule.Protocols) == 0 {
			return out, nil
		}
		for _, protocol := range rule.Protocols {
			proto := protocol
			out.Ports = append(out.Ports, networkingv1.NetworkPolicyPort{Protocol: &proto})
		}
		return out, nil
	}
	protocols := rule.Protocols
	if len(protocols) == 0 {
		protocols = []corev1.Protocol{corev1.ProtocolTCP}
	}
	for _, portValue := range rule.Ports {
		if portValue < 0 || portValue > 65535 {
			return out, fmt.Errorf("port %d is outside 0..65535", portValue)
		}
		port := intstr.FromInt(int(portValue))
		for _, protocol := range protocols {
			proto := protocol
			out.Ports = append(out.Ports, networkingv1.NetworkPolicyPort{Protocol: &proto, Port: &port})
		}
	}
	return out, nil
}
