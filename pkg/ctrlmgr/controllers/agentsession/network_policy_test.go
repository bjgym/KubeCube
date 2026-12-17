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

package agentsession

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestNetworkPolicyFromObjectDefaultsClosed(t *testing.T) {
	policy := &appv1.AgentSandboxNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "closed", Namespace: "space"},
		Spec: appv1.AgentSandboxNetworkPolicySpec{
			GroupRef: &appv1.GroupRef{Name: "g", UID: "group-uid"},
		},
	}
	out, err := networkPolicyFromObject(policy, "sandbox", "space")
	if err != nil {
		t.Fatalf("networkPolicyFromObject: %v", err)
	}
	if len(out.Spec.Egress) != 0 {
		t.Errorf("closed policy egress = %+v, want no rule", out.Spec.Egress)
	}
	if out.Spec.PodSelector.MatchLabels != nil {
		t.Errorf("policy targets labels, want all pods in the sandbox")
	}
}

func TestNetworkPolicyFromObjectAllowsOnlyNamedDestinations(t *testing.T) {
	policy := &appv1.AgentSandboxNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "allow", Namespace: "space"},
		Spec: appv1.AgentSandboxNetworkPolicySpec{
			GroupRef:   &appv1.GroupRef{Name: "g", UID: "group-uid"},
			DNSAllowed: true,
			Egress: []appv1.SandboxNetworkEgressRule{
				{GroupNamespace: true, Ports: []int32{8080}},
				{CIDR: "10.0.0.0/8", Ports: []int32{443}, Protocols: []corev1.Protocol{corev1.ProtocolTCP}},
			},
		},
	}
	out, err := networkPolicyFromObject(policy, "sandbox", "space")
	if err != nil {
		t.Fatalf("networkPolicyFromObject: %v", err)
	}
	if len(out.Spec.Egress) != 3 {
		t.Fatalf("egress rules = %d, want DNS + group + CIDR", len(out.Spec.Egress))
	}
	if out.Spec.Egress[0].To[0].NamespaceSelector.MatchLabels[namespaceNameLabel] != dnsNamespace {
		t.Errorf("first egress rule = %+v, want cluster DNS", out.Spec.Egress[0])
	}
	if out.Spec.Egress[1].To[0].NamespaceSelector.MatchLabels[namespaceNameLabel] != "space" {
		t.Errorf("group egress rule = %+v, want the group namespace", out.Spec.Egress[1])
	}
	if out.Spec.Egress[2].To[0].IPBlock.CIDR != "10.0.0.0/8" {
		t.Errorf("CIDR egress rule = %+v, want 10.0.0.0/8", out.Spec.Egress[2])
	}
	if port := out.Spec.Egress[2].Ports[0].Port; port == nil || port.IntValue() != 443 {
		t.Errorf("CIDR port = %+v, want 443", out.Spec.Egress[2].Ports[0])
	}
}

func TestNetworkPolicyFromObjectRefusesAmbiguousOrInvalidRules(t *testing.T) {
	groupRef := &appv1.GroupRef{Name: "g", UID: "group-uid"}
	sessionRef := &appv1.ObjectRef{Name: "s", UID: "session-uid"}
	for name, policy := range map[string]*appv1.AgentSandboxNetworkPolicy{
		"both subjects": {
			ObjectMeta: metav1.ObjectMeta{Name: "both", Namespace: "space"},
			Spec:       appv1.AgentSandboxNetworkPolicySpec{GroupRef: groupRef, SessionRef: sessionRef},
		},
		"invalid cidr": {
			ObjectMeta: metav1.ObjectMeta{Name: "bad-cidr", Namespace: "space"},
			Spec: appv1.AgentSandboxNetworkPolicySpec{
				GroupRef: groupRef,
				Egress:   []appv1.SandboxNetworkEgressRule{{CIDR: "not-a-cidr"}},
			},
		},
		"no destination": {
			ObjectMeta: metav1.ObjectMeta{Name: "empty", Namespace: "space"},
			Spec: appv1.AgentSandboxNetworkPolicySpec{
				GroupRef: groupRef,
				Egress:   []appv1.SandboxNetworkEgressRule{{Ports: []int32{80}}},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := networkPolicyFromObject(policy, "sandbox", "space"); err == nil {
				t.Error("an invalid sandbox network policy was accepted")
			}
		})
	}
}

func TestSandboxNetworkPolicySelectsSessionThenGroup(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("app scheme: %v", err)
	}
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess", Namespace: "space", UID: "session-uid"},
		Spec: appv1.AgentSessionSpec{
			GroupRef: appv1.GroupRef{Name: "g", UID: "group-uid", Namespace: "space"},
		},
	}
	groupPolicy := &appv1.AgentSandboxNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "group-policy", Namespace: "space"},
		Spec: appv1.AgentSandboxNetworkPolicySpec{
			GroupRef:       &appv1.GroupRef{Name: "g", UID: "group-uid"},
			AllowAllEgress: true,
		},
	}
	sessionPolicy := &appv1.AgentSandboxNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "session-policy", Namespace: "space"},
		Spec: appv1.AgentSandboxNetworkPolicySpec{
			SessionRef: &appv1.ObjectRef{Name: "sess", UID: "session-uid"},
			Egress:     []appv1.SandboxNetworkEgressRule{{CIDR: "10.0.0.0/8"}},
		},
	}
	pivot := fake.NewClientBuilder().WithScheme(scheme).WithObjects(groupPolicy, sessionPolicy).Build()
	reconciler := &Reconciler{Client: pivot}
	out, err := reconciler.sandboxNetworkPolicyFor(context.Background(), session, "sandbox")
	if err != nil {
		t.Fatalf("sandboxNetworkPolicyFor: %v", err)
	}
	if len(out.Spec.Egress) != 1 || out.Spec.Egress[0].To[0].IPBlock == nil || out.Spec.Egress[0].To[0].IPBlock.CIDR != "10.0.0.0/8" {
		t.Errorf("chosen policy egress = %+v, want the session policy", out.Spec.Egress)
	}
	if out.Name != networkPolicyName || out.Namespace != "sandbox" {
		t.Errorf("policy identity = %s/%s, want %s/sandbox", out.Namespace, out.Name, networkPolicyName)
	}

	// Removing the session policy falls back to the group policy.
	pivot = fake.NewClientBuilder().WithScheme(scheme).WithObjects(groupPolicy).Build()
	reconciler = &Reconciler{Client: pivot}
	out, err = reconciler.sandboxNetworkPolicyFor(context.Background(), session, "sandbox")
	if err != nil {
		t.Fatalf("sandboxNetworkPolicyFor without session policy: %v", err)
	}
	if len(out.Spec.Egress) != 1 || len(out.Spec.Egress[0].To) != 0 {
		t.Errorf("group policy egress = %+v, want the allow-all rule", out.Spec.Egress)
	}
}
