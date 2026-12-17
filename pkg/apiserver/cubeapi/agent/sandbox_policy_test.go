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

package agent

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestSandboxPolicyNameIsStableAndBounded(t *testing.T) {
	group := &appv1.ResourceGroup{ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: "space", UID: types.UID("group-uid")}}
	if got := sandboxPolicyName(group); got != "sandbox-network-group-uid" {
		t.Errorf("sandboxPolicyName = %q", got)
	}
	long := &appv1.ResourceGroup{ObjectMeta: metav1.ObjectMeta{Name: "a-very-long-group-name-that-would-overflow-the-label-limit", Namespace: "space"}}
	if got := sandboxPolicyName(long); len(got) > 63 {
		t.Errorf("sandboxPolicyName = %q (%d bytes), want at most 63", got, len(got))
	}
}

func TestValidateSandboxPolicyRequest(t *testing.T) {
	valid := sandboxPolicyRequest{
		DNSAllowed: true,
		Egress: []appv1.SandboxNetworkEgressRule{
			{GroupNamespace: true, Ports: []int32{8080}},
			{CIDR: "10.0.0.0/8", Protocols: []corev1.Protocol{corev1.ProtocolTCP}, Ports: []int32{443}},
		},
	}
	if err := validateSandboxPolicyRequest(valid); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
	for name, request := range map[string]sandboxPolicyRequest{
		"no destination":    {Egress: []appv1.SandboxNetworkEgressRule{{Ports: []int32{80}}}},
		"both destinations": {Egress: []appv1.SandboxNetworkEgressRule{{GroupNamespace: true, CIDR: "10.0.0.0/8"}}},
		"bad cidr":          {Egress: []appv1.SandboxNetworkEgressRule{{CIDR: "not-a-cidr"}}},
		"bad port":          {Egress: []appv1.SandboxNetworkEgressRule{{CIDR: "10.0.0.0/8", Ports: []int32{70000}}}},
		"bad protocol":      {Egress: []appv1.SandboxNetworkEgressRule{{CIDR: "10.0.0.0/8", Protocols: []corev1.Protocol{"ICMP"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateSandboxPolicyRequest(request); err == nil {
				t.Error("invalid policy request accepted")
			}
		})
	}
}
