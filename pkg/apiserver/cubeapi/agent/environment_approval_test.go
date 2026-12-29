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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/modification"
)

func TestBusinessImpactApplicationEnvironmentCreate(t *testing.T) {
	namespace := modTestNamespaceObject(testNamespace, "tenant-a", "demo", appv1.EnvironmentDev)
	namespace.UID = "ns-uid"
	startPlatform(t, nil, []client.Object{namespace})
	session := &appv1.AgentSession{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a-ns", Name: "s", UID: "s-uid"}}
	claims := mcp.EnvironmentGrantClaims{
		Tool: "app_env_create", Capability: mcp.AgentEnvGatewayCapability, GatewayScope: "user",
		Cluster: testCluster, Namespaces: []string{testNamespace}, Tenant: "tenant-a", Project: "demo", PlacementVerified: true,
	}
	impact, version, err := businessImpact(context.Background(), session, claims, []byte(`{"name":"app-env","tenant":"tenant-a","project":"demo"}`))
	if err != nil {
		t.Fatalf("businessImpact: %v", err)
	}
	if impact.Kind != "ApplicationEnvironment" || impact.APIVersion != businessAPI || impact.Namespace != testNamespace ||
		impact.Name != "app-env" || impact.UID != modification.CreationNamespacePrefix+"ns-uid" ||
		impact.Exists || impact.Operation != appv1.ApprovalOperationCreate ||
		version != modification.CreationResourceVersion {
		t.Fatalf("unexpected app env create impact: %+v version=%s", impact, version)
	}
}

func TestBusinessImpactApplicationEnvironmentUpdates(t *testing.T) {
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", "test-secret")
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"content":[{"type":"text","text":"{\"env_id\":\"env-1\"}"}]}}`))
	}))
	defer service.Close()
	t.Setenv("AGENTENV_MCP_INTERNAL_URL", service.URL)
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a-ns", Name: "s", UID: "s-uid"},
		Spec:       appv1.AgentSessionSpec{Owner: appv1.SessionOwner{User: "alice"}},
		Status:     appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expires, TokenJTI: "jti"},
	}
	for _, tool := range []string{"app_env_rebuild", "app_env_delete", "app_env_runtime_start", "app_env_runtime_stop"} {
		t.Run(tool, func(t *testing.T) {
			claims := mcp.EnvironmentGrantClaims{
				Tool: tool, Capability: mcp.AgentEnvGatewayCapability, GatewayScope: "user",
				Cluster: testCluster, Namespaces: []string{testNamespace}, Tenant: "tenant-a", Project: "demo",
			}
			impact, version, err := businessImpact(context.Background(), session, claims, []byte(`{"env_id":"env-1"}`))
			if err != nil {
				t.Fatalf("businessImpact: %v", err)
			}
			wantOperation := appv1.ApprovalOperationUpdate
			if tool == "app_env_delete" {
				wantOperation = appv1.ApprovalOperationDelete
			}
			if impact.Kind != "ApplicationEnvironment" || impact.APIVersion != businessAPI ||
				impact.Name != "env-1" || impact.UID != "ApplicationEnvironment/env-1" ||
				impact.Operation != wantOperation || !impact.Exists || version == "" {
				t.Fatalf("unexpected app env impact: %+v version=%s", impact, version)
			}
		})
	}
}
