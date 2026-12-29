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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientFake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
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

type indexedPlatformClient struct {
	mgrclient.Client
	direct client.Client
}

func (c *indexedPlatformClient) Direct() client.Client { return c.direct }

func startIndexedPlatform(t *testing.T, pivotObjects, memberObjects []client.Object) {
	t.Helper()
	scheme := testScheme(t)
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{
		Scheme: scheme,
		Objs:   pivotObjects,
		Lists:  []client.ObjectList{},
	})
	clients.InitCubeClientSetWithOpts(nil)
	direct := clientFake.NewClientBuilder().WithScheme(scheme).WithObjects(memberObjects...).
		WithIndex(&appv1.AgentEnvironment{}, "metadata.name", func(obj client.Object) []string {
			return []string{obj.GetName()}
		}).Build()
	member := &multicluster.InternalCluster{
		Client: &indexedPlatformClient{
			Client: mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme, Objs: memberObjects}),
			direct: direct,
		},
		Config: &rest.Config{Host: "127.0.0.1"},
	}
	if err := multicluster.Interface().Add(testCluster, member); err != nil {
		t.Fatalf("adding the member cluster: %v", err)
	}
}

func TestBusinessImpactFixedApplicationEnvironmentWrites(t *testing.T) {
	const secret = "test-secret"
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", secret)
	received := make(chan map[string]json.RawMessage, 1)
	grants := make(chan mcp.EnvironmentGrantClaims, 1)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Params.Name != "app_env_get" {
			http.Error(w, "unexpected call", http.StatusBadRequest)
			return
		}
		grant, err := mcp.VerifyEnvironmentGrant(secret, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), time.Now())
		if err != nil {
			http.Error(w, "invalid grant", http.StatusUnauthorized)
			return
		}
		grants <- grant
		args := map[string]json.RawMessage{}
		if json.Unmarshal(body.Params.Arguments, &args) != nil {
			http.Error(w, "invalid arguments", http.StatusBadRequest)
			return
		}
		received <- args
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"content":[{"type":"text","text":"{\"env_id\":\"env-1\"}"}]}}`))
	}))
	defer service.Close()
	t.Setenv("AGENTENV_MCP_INTERNAL_URL", service.URL)

	anchor := &appv1.AgentEnvironment{
		ObjectMeta: metav1.ObjectMeta{Name: "env-1", Namespace: testNamespace, UID: "anchor-uid", ResourceVersion: "5"},
		Spec:       appv1.AgentEnvironmentSpec{EnvironmentID: "env-1"},
	}
	startIndexedPlatform(t, nil, []client.Object{anchor})
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a-ns", Name: "s", UID: "s-uid"},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "alice"},
			Selection: &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{{
				APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment",
				Namespace: testNamespace, Name: "env-1", UID: "anchor-uid",
			}}},
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expires, TokenJTI: "jti"},
	}
	claims := mcp.EnvironmentGrantClaims{
		Tool: "app_env_rebuild", Capability: mcp.AgentEnvGatewayCapability, GatewayScope: "env",
		EnvironmentID: "env-1", Cluster: testCluster, Namespaces: []string{testNamespace},
		Tenant: "tenant-a", Project: "demo",
	}
	impact, version, err := businessImpact(context.Background(), session, claims, []byte(`{"service_name":"web"}`))
	if err != nil {
		t.Fatalf("businessImpact: %v", err)
	}
	if impact.Kind != "ApplicationEnvironment" || impact.APIVersion != businessAPI ||
		impact.Namespace != session.Namespace || impact.Name != "env-1" || impact.UID != "ApplicationEnvironment/env-1" ||
		impact.Operation != appv1.ApprovalOperationUpdate || !impact.Exists || version == "" {
		t.Fatalf("unexpected fixed application environment impact: %+v version=%s", impact, version)
	}
	args, ok := <-received
	if !ok {
		t.Fatal("app_env_get was not called")
	}
	if _, present := args["env_id"]; present {
		t.Fatalf("fixed app_env_get passed env_id: %s", string(args["env_id"]))
	}
	grant, ok := <-grants
	if !ok || grant.GatewayScope != "env" || grant.EnvironmentID != "env-1" || grant.Tool != "app_env_get" {
		t.Fatalf("unexpected fixed app_env_get grant: %+v", grant)
	}

	for _, change := range []func(*appv1.TargetObject){
		func(o *appv1.TargetObject) { o.UID = "other-uid" },
		func(o *appv1.TargetObject) { o.Namespace = "other-ns" },
		func(o *appv1.TargetObject) { o.Name = "env-2" },
	} {
		wrong := session.DeepCopy()
		change(&wrong.Spec.Selection.Resources[0])
		if _, _, err := businessImpact(context.Background(), wrong, claims, []byte(`{"service_name":"web"}`)); err == nil {
			t.Fatal("fixed application environment accepted a mismatched selected anchor")
		}
	}
}

func TestSessionSelectionFixedEnvironmentAndOwnerBusinessTarget(t *testing.T) {
	k8sSelection := &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeExplicit,
		Resources: []appv1.TargetObject{{
			APIVersion: "apps/v1", Kind: "Deployment", Namespace: testNamespace, Name: "web", UID: "deployment-uid",
		}},
	}
	session := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Selection:    k8sSelection,
		Tools:        []appv1.ToolName{"app_env_rebuild", "shell_exec"},
		Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindTenant, Ref: appv1.ScopeRef{Name: "tenant-a", Cluster: testCluster}},
		Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
	}}
	owner := ModificationImpact{
		Tool: "app_env_rebuild", APIVersion: businessAPI, Kind: "ApplicationEnvironment",
		Namespace: "tenant-a-ns", Name: "env-1", UID: "ApplicationEnvironment/env-1",
	}
	if reason := sessionSelectionRefusal(session, owner); reason != "" {
		t.Fatalf("owner business target was refused by a Kubernetes-only selection: %s", reason)
	}
	other := owner
	other.Tool = "shell_exec"
	if reason := sessionSelectionRefusal(session, other); reason == "" {
		t.Fatal("a non-business tool bypassed the explicit selection")
	}
	other = owner
	other.APIVersion = "apps/v1"
	if reason := sessionSelectionRefusal(session, other); reason == "" {
		t.Fatal("a non-business API bypassed the explicit selection")
	}

	anchorSelection := &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeExplicit,
		Resources: []appv1.TargetObject{{
			APIVersion: appv1.GroupVersion.String(), Kind: "AgentEnvironment",
			Namespace: testNamespace, Name: "env-1", UID: "anchor-uid",
		}},
	}
	session.Spec.Selection = anchorSelection
	fixed := ModificationImpact{
		Tool: "app_env_rebuild", APIVersion: businessAPI, Kind: "ApplicationEnvironment",
		Namespace: session.Namespace, Name: "env-1", UID: "ApplicationEnvironment/env-1",
	}
	if reason := sessionSelectionRefusal(session, fixed); reason != "" {
		t.Fatalf("the selected anchor did not match the fixed environment target: %s", reason)
	}
	for _, change := range []func(*ModificationImpact){
		func(i *ModificationImpact) { i.UID = "other-uid" },
		func(i *ModificationImpact) { i.Namespace = "other-ns" },
		func(i *ModificationImpact) { i.Name = "env-2" },
	} {
		wrong := fixed
		change(&wrong)
		if reason := sessionSelectionRefusal(session, wrong); reason == "" {
			t.Fatalf("fixed environment target %s/%s/%s matched the wrong anchor", wrong.UID, wrong.Namespace, wrong.Name)
		}
	}
}
