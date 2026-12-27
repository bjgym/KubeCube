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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

// Exercise the actual scope loader and the member read path together. The
// pivot has a different namespace inventory from the selected cluster.
func TestScopedSessionReadDiscovery(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject} {
		t.Run(string(kind), func(t *testing.T) {
			ns := func(name string, labels map[string]string) *corev1.Namespace {
				return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
			}
			name := "mesh"
			if kind == appv1.SessionScopeKindProject {
				name = "shop"
			}
			meta := metav1.ObjectMeta{Name: name, UID: "scope-uid"}
			var owner client.Object = &tenantv1.Tenant{ObjectMeta: meta}
			if kind == appv1.SessionScopeKindProject {
				owner = &tenantv1.Project{ObjectMeta: meta}
			}
			startPlatform(t, []client.Object{owner, ns("pivot-only", ownership.SpaceLabels("mesh", "shop"))}, []client.Object{
				ns("mesh-runtime", ownership.SpaceLabels("mesh", "shop")),
				ns("sandbox", ownership.SandboxLabels("mesh", "shop")),
				ns("other-space", ownership.SpaceLabels("other", "other")),
				ns("empty-space", ownership.SpaceLabels("mesh", "shop")),
			})
			withMemberMapper(t, memberMapper())
			pod := unstructuredObject("v1", "Pod", "mesh-runtime", "web", map[string]string{"app": "web"})
			pod.SetAnnotations(map[string]string{"sensitive": "private-value"})
			pod.Object["spec"] = map[string]interface{}{"private": "private-value"}
			withMemberReads(t, newFakeDynamic(pod))
			session := readySession()
			session.Spec.GroupRef = appv1.GroupRef{}
			session.Spec.Scope = &appv1.SessionScope{Kind: kind, Ref: appv1.ScopeRef{Name: name, UID: "scope-uid", Cluster: testCluster}}
			session.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
			session.Spec.Tools = []appv1.ToolName{appv1.ToolListPermissions, appv1.ToolListResources, appv1.ToolGetResource}
			resolve := func() permission.Set {
				t.Helper()
				res, err := (permission.Loader{}).Resolve(context.Background(), session)
				if err != nil {
					t.Fatal(err)
				}
				return res.(permission.Set)
			}
			set := resolve()
			router := newSurfaceRouter(session, set)
			checkMCPDiscovery(t, router, set)
			w := perform(router, http.MethodGet, agentapi.Permissions(), "", nil)
			var p struct {
				Session struct {
					Scope      struct{ Kind, Name, Cluster string }
					Baseline   permission.ScopeBaseline
					Namespaces []string
					Selection  struct{ Mode string }
					Guidance   string
				}
				Active, Absorbed []appv1.AgentPermission
			}
			decodeInto(t, w, &p)
			view := p.Session
			if w.Code != http.StatusOK || view.Scope.Kind != string(kind) || view.Scope.Name != name || view.Scope.Cluster != testCluster ||
				len(p.Active)+len(p.Absorbed) != 0 || len(view.Baseline.Operations) != 2 || len(view.Baseline.Kinds) != 3 ||
				strings.Join(view.Namespaces, ",") != "empty-space,mesh-runtime" || view.Selection.Mode != "All" || view.Guidance == "" ||
				strings.Contains(w.Body.String(), "scope-uid") {
				t.Fatalf("session discovery: %s", w.Body.String())
			}
			const podPath = "/resources/mesh-runtime/Pod/web?apiVersion=v1"
			list := func(ns, k string) string {
				return agentapi.Resources() + "?namespace=" + ns + "&apiVersion=v1&kind=" + k
			}
			check := func(path string, code int, want string) {
				t.Helper()
				got := perform(router, http.MethodGet, path, "", nil)
				if got.Code != code || !strings.Contains(got.Body.String(), want) || strings.Contains(got.Body.String(), "private-value") {
					t.Fatalf("%s: want %d containing %q, got %d %s", path, code, want, got.Code, got.Body.String())
				}
			}
			check(list("mesh-runtime", "Pod"), 200, `"name":"web"`)
			check(agentapi.Prefix+podPath, 200, `"metadataOnly":true`)
			check(list("empty-space", "Pod"), 200, `"total":0`)
			check(list("other-space", "Pod"), 403, "outside")
			check(list("sandbox", "Pod"), 403, "outside")
			check(list("default", "Pod"), 403, "outside")
			check(list("empty-space", "Event"), 403, "request_permission")
			check(list("mesh-runtime", "Secret"), 403, "Secret")
			check(agentapi.Prefix+"/resources/other-space/Pod/missing?apiVersion=v1", 403, "outside")
			set.Grants = []permission.Grant{{Name: "deny", Effect: appv1.PermissionEffectDeny, Tools: []appv1.ToolName{appv1.ToolListResources},
				Scope: permission.Scope{Namespaces: []string{"mesh-runtime"}, MatchLabels: map[string]string{"app": "web"}}}}
			router = newSurfaceRouter(session, set)
			check(list("mesh-runtime", "Pod"), 403, "no items are visible")
			session.Spec.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{
				{Namespace: "mesh-runtime", APIVersion: "v1", Kind: "Pod", Name: "another"},
			}}
			set = resolve()
			if strings.Join(set.ScopeNamespaces(), ",") != "mesh-runtime" {
				t.Fatalf("selection exposed extra namespaces: %v", set.ScopeNamespaces())
			}
			router = newSurfaceRouter(session, set)
			check(list("empty-space", "Pod"), 403, "selected resources")
			check(list("mesh-runtime", "Pod"), 403, "no items are visible")
			session.Spec.Selection = nil
			router = newSurfaceRouter(session, resolve())
			withMemberReads(t, forbiddenMember{})
			check(list("mesh-runtime", "Pod"), 403, "Kubernetes permissions")
			session.Spec.Scope.Ref.UID = "replaced"
			if _, err := (permission.Loader{}).Resolve(context.Background(), session); err == nil {
				t.Fatal("a replaced tenant/project still resolved")
			}
		})
	}
}

type forbiddenMember struct{ dynamic.Interface }

func (forbiddenMember) Resource(schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return forbiddenPodList{}
}

type forbiddenPodList struct {
	dynamic.NamespaceableResourceInterface
}

func (f forbiddenPodList) Namespace(string) dynamic.ResourceInterface { return f }

func (forbiddenPodList) List(context.Context, metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	return nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("read forbidden"))
}

// Run the same JSON-RPC calls as an external client against the real tool
// routes and HTTP handlers, with only the identity and Kubernetes clients faked.
func checkMCPDiscovery(t *testing.T, router http.Handler, set permission.Set) {
	t.Helper()
	platform := httptest.NewServer(router)
	defer platform.Close()
	srv := mcp.Server{
		Session: mcp.Session{
			UID: "test-session", Scoped: true, Scope: set.Scope, Mode: mcp.ModeReadOnly,
			ExpiresAt: time.Now().Add(time.Hour), Capabilities: set.Capabilities,
			Tools: []string{"describe_group", "list_group_resources", "list_permissions", "list_resources"},
		},
		Handler: mcp.Platform{BaseURL: platform.URL, Client: platform.Client(), Routes: mcp.RoutesFor()},
	}
	ctx := mcp.WithToken(context.Background(), "fixture")
	for _, test := range []struct {
		name, args, want string
		failed           bool
	}{
		{"describe_session", `{}`, "mesh-runtime", false},
		{"list_permissions", `{}`, "baseline", false},
		{"list_resources", `{"namespace":"mesh-runtime","kind":"Pod","apiVersion":"v1"}`, `"name":"web"`, false},
		{"list_resources", `{"namespace":"empty-space","kind":"Pod","apiVersion":"v1"}`, `"total":0`, false},
		{"list_resources", `{"namespace":"kube-system","kind":"Pod","apiVersion":"v1"}`, "outside", true},
		{"list_resources", `{"namespace":"mesh-runtime","kind":"Event","apiVersion":"v1"}`, "request_permission", true},
	} {
		request := `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"` + test.name + `","arguments":` + test.args + `}}`
		raw := srv.Handle(ctx, []byte(request))
		var reply struct {
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if err := json.Unmarshal(raw, &reply); err != nil || len(reply.Result.Content) == 0 || reply.Result.IsError != test.failed ||
			!strings.Contains(reply.Result.Content[0].Text, test.want) || strings.Contains(string(raw), "private-value") {
			t.Fatalf("MCP %s: %s", test.name, raw)
		}
	}
}
