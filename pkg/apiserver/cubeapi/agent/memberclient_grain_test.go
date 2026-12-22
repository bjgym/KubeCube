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
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// A grain read runs as the stored credential itself: it must neither impersonate
// a console user nor add a session marker group (the member has no agent webhook
// to read one). The write-path constructor must keep refusing the grain.
func TestGrainMemberReadConfigDoesNotImpersonate(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clusterv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cluster scheme: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: scheme})
	clients.InitCubeClientSetWithOpts(nil)

	// A stored config that happened to carry impersonation must not leak into
	// the grain read path.
	stored := &rest.Config{
		Host:        "https://member.invalid",
		Impersonate: rest.ImpersonationConfig{UserName: "leaked", Groups: []string{"leaked-group"}},
	}
	grain := &multicluster.InternalCluster{
		Name:   "sit-98",
		Client: mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme}),
		Config: stored,
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: "sit-98", UID: types.UID("uid-sit-98")},
			Spec: clusterv1.ClusterSpec{
				IsMemberCluster:  true,
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: "gym",
			},
		},
	}
	if err := multicluster.Interface().Add("sit-98", grain); err != nil {
		t.Fatalf("adding grain cluster: %v", err)
	}

	config, err := GrainMemberConfig("sit-98")
	if err != nil {
		t.Fatalf("GrainMemberConfig: %v", err)
	}
	if config.Impersonate.UserName != "" || len(config.Impersonate.Groups) != 0 {
		t.Errorf("grain config impersonates %+v, want no impersonation", config.Impersonate)
	}
	if config.Impersonate.UID != "" || config.Impersonate.Extra != nil {
		t.Errorf("grain config carries extra impersonation: %+v", config.Impersonate)
	}

	// The write/sandbox constructor keeps refusing the grain.
	if _, err := MemberConfig("sit-98", "admin", "sess-1"); err == nil {
		t.Fatal("MemberConfig accepted a namespace-grain member")
	} else if strings.Contains(err.Error(), "kubeconfig") {
		t.Errorf("the refusal mentions credential material: %v", err)
	}

	// The read selector resolves the grain to the stored credential.
	readConfig, err := MemberReadConfig("sit-98", "admin", "sess-1")
	if err != nil {
		t.Fatalf("MemberReadConfig: %v", err)
	}
	if readConfig.Impersonate.UserName != "" || len(readConfig.Impersonate.Groups) != 0 {
		t.Errorf("MemberReadConfig impersonation = %+v, want none", readConfig.Impersonate)
	}

	// A cluster-grain member keeps the existing impersonated owner and session
	// marker behavior.
	normal := &multicluster.InternalCluster{
		Name:   "member-a",
		Client: mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme}),
		Config: &rest.Config{Host: "https://member-a.invalid"},
	}
	if err := multicluster.Interface().Add("member-a", normal); err != nil {
		t.Fatalf("adding normal cluster: %v", err)
	}
	normalConfig, err := MemberReadConfig("member-a", "alice", "sess-1")
	if err != nil {
		t.Fatalf("normal MemberReadConfig: %v", err)
	}
	if normalConfig.Impersonate.UserName != "alice" {
		t.Errorf("normal read impersonates %q, want alice", normalConfig.Impersonate.UserName)
	}
	if len(normalConfig.Impersonate.Groups) != 1 || normalConfig.Impersonate.Groups[0] != constants.AgentGroupPrefix+"sess-1" {
		t.Errorf("normal read markers = %v, want the session marker group", normalConfig.Impersonate.Groups)
	}
	if _, err := GrainMemberConfig("member-a"); err == nil {
		t.Error("GrainMemberConfig accepted a cluster-grain member")
	}
}
