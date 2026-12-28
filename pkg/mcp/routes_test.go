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

package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// Every tool the catalogue advertises has an endpoint, and no endpoint is for a
// tool nobody can call: a tool added without one fails here rather than in a
// deployment.
func TestEveryToolHasARoute(t *testing.T) {
	routes := RoutesFor()

	for _, tool := range Catalogue() {
		if _, ok := routes[tool.Name]; !ok {
			t.Errorf("tool %q has no route", tool.Name)
		}
	}

	named := make(map[string]bool)
	for _, tool := range Catalogue() {
		named[tool.Name] = true
	}
	for _, table := range gatewayCatalogues {
		for name := range table {
			named[name] = true
			if _, ok := routes[name]; !ok {
				t.Errorf("gateway tool %q has no route", name)
			}
		}
	}
	for name := range routes {
		if !named[name] {
			t.Errorf("route %q is for a tool the catalogue does not advertise", name)
		}
	}
}

// TestRoutesBuildPaths drives every route with real arguments. It is the test
// that keeps the surface's calls and the platform's registered routes one
// contract: a renamed query parameter or a missing namespace segment fails here
// instead of arriving at the platform as a 404 that reads like a scope denial.
func TestRoutesBuildPaths(t *testing.T) {
	routes := RoutesFor()
	session := readySession()

	tests := []struct {
		tool      appv1.ToolName
		arguments string
		method    string
		path      string
		refused   bool
	}{
		{
			tool: appv1.ToolListGroupResources, method: http.MethodGet,
			path: agentapi.Prefix + "/group",
		},
		{
			tool: appv1.ToolListPermissions, method: http.MethodGet,
			path: agentapi.Prefix + "/permissions",
		},
		{
			tool: appv1.ToolDescribeGroup, method: http.MethodGet,
			path: agentapi.Prefix + "/group/description",
		},
		{
			tool: appv1.ToolRequestPermission, arguments: `{"namespaces":["demo"],"reason":"read one more object","idempotencyKey":"perm-1"}`,
			method: http.MethodPost, path: agentapi.Prefix + "/permission-requests",
		},
		{
			tool: appv1.ToolGetRequest, arguments: `{"id":"pr-3d91c4a0"}`,
			method: http.MethodGet, path: agentapi.Prefix + "/requests/pr-3d91c4a0",
		},
		{
			tool: appv1.ToolListRequests, method: http.MethodGet,
			path: agentapi.Prefix + "/requests",
		},
		{
			tool: appv1.ToolListRequests, arguments: `{"phase":"Pending","kind":"PermissionRequest"}`,
			method: http.MethodGet, path: agentapi.Prefix + "/requests?kind=PermissionRequest&phase=Pending",
		},
		{
			tool: appv1.ToolAwaitRequest, arguments: `{"id":"pr-3d91c4a0","timeoutSeconds":5}`,
			method: http.MethodPost, path: agentapi.Prefix + "/requests/pr-3d91c4a0/await",
		},
		{
			tool: appv1.ToolCancelRequest, arguments: `{"id":"pr-3d91c4a0"}`,
			method: http.MethodPost, path: agentapi.Prefix + "/requests/pr-3d91c4a0/cancel",
		},
		{
			tool:      appv1.ToolGetResource,
			arguments: `{"namespace":"kubecube-project-demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"web"}`,
			method:    http.MethodGet,
			path:      agentapi.Prefix + "/resources/kubecube-project-demo-space1/Deployment/web?apiVersion=apps%2Fv1",
		},
		{
			tool:      appv1.ToolListResources,
			arguments: `{"namespace":"kubecube-project-demo-space1","apiVersion":"apps/v1","kind":"Deployment"}`,
			method:    http.MethodGet,
			path:      agentapi.Prefix + "/resources?apiVersion=apps%2Fv1&kind=Deployment&namespace=kubecube-project-demo-space1",
		},
		{
			tool:   appv1.ToolAgentEnvironment,
			method: http.MethodGet,
			path:   agentapi.Prefix + "/environment",
		},
		{
			tool:      appv1.ToolGetEvents,
			arguments: `{"namespace":"kubecube-project-demo-space1","apiVersion":"v1","kind":"Pod","name":"web-6d4f-x2k"}`,
			method:    http.MethodGet,
			path:      agentapi.Prefix + "/resources/kubecube-project-demo-space1/Pod/web-6d4f-x2k/events?apiVersion=v1",
		},
		{
			tool:      appv1.ToolGetLogs,
			arguments: `{"namespace":"kubecube-project-demo-space1","apiVersion":"v1","pod":"web-6d4f-x2k","container":"app","tailLines":100}`,
			method:    http.MethodGet,
			path:      agentapi.Prefix + "/resources/kubecube-project-demo-space1/pods/web-6d4f-x2k/logs?apiVersion=v1&container=app&tailLines=100",
		},
		{
			tool:      appv1.ToolGetLogs,
			arguments: `{"namespace":"kubecube-project-demo-space1","apiVersion":"v1","pod":"web-6d4f-x2k"}`,
			method:    http.MethodGet,
			path:      agentapi.Prefix + "/resources/kubecube-project-demo-space1/pods/web-6d4f-x2k/logs?apiVersion=v1",
		},
		{
			tool: appv1.ToolRenderMember, arguments: `{"member":"web","values":{"replicas":2}}`,
			method: http.MethodPost, path: agentapi.Prefix + "/group/render",
		},
		{
			tool: appv1.ToolValidateChange, arguments: `{"manifests":[]}`,
			method: http.MethodPost, path: agentapi.Prefix + "/sandbox/validate",
		},
		{
			tool: appv1.ToolListChartVersions, arguments: `{"chart":"shop"}`,
			method: http.MethodGet, path: agentapi.Prefix + "/charts/shop/versions",
		},
		{
			tool:      appv1.ToolResourceApply,
			arguments: `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"web","manifest":{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"}}}`,
			method:    http.MethodPost,
			path:      agentapi.Prefix + "/resources/demo-space1/Deployment/web?apiVersion=apps%2Fv1",
		},
		{
			tool:      appv1.ToolResourceDelete,
			arguments: `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"web"}`,
			method:    http.MethodDelete,
			path:      agentapi.Prefix + "/resources/demo-space1/Deployment/web?apiVersion=apps%2Fv1",
		},
		{
			tool:      appv1.ToolPodExec,
			arguments: `{"namespace":"demo-space1","apiVersion":"v1","pod":"web-0","command":["true"]}`,
			method:    http.MethodPost,
			path:      agentapi.Prefix + "/resources/demo-space1/Pod/web-0/exec?apiVersion=v1",
		},
		{
			tool: appv1.ToolSandboxApply, arguments: `{"manifests":[]}`,
			method: http.MethodPost, path: agentapi.Prefix + "/sandbox/changesets",
		},
		{
			tool: appv1.ToolSandboxRollback, arguments: `{"changeSet":"cs-0001"}`,
			method: http.MethodPost, path: agentapi.Prefix + "/sandbox/changesets/cs-0001/rollback",
		},
		{
			tool: appv1.ToolRunSmokeTest, arguments: `{"image":"busybox","command":["true"],"idempotencyKey":"smoke-1"}`,
			method: http.MethodPost, path: agentapi.Prefix + "/sandbox/smoke-tests",
		},
		{
			tool: appv1.ToolDestroySandbox, method: http.MethodDelete,
			path: agentapi.Prefix + "/sandbox",
		},
		{
			tool: appv1.ToolProposeChange, arguments: `{"summary":"raise the replicas","changeSet":"cs-0001","idempotencyKey":"cr-1"}`,
			method: http.MethodPost, path: agentapi.Prefix + "/change-requests",
		},
		{
			tool:      appv1.ToolRequestScaleWorkload,
			arguments: `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"web","reason":"release needs more capacity","idempotencyKey":"mr-1","replicas":3}`,
			method:    http.MethodPost,
			path:      agentapi.Prefix + "/modification-requests/scale",
		},
		{
			tool:      appv1.ToolRequestSetContainerImage,
			arguments: `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"web","reason":"roll out the fixed image","idempotencyKey":"mr-2","container":"app","image":"registry.example.com/shop-web:1.2.0"}`,
			method:    http.MethodPost,
			path:      agentapi.Prefix + "/modification-requests/set-container-image",
		},
		{
			tool:      appv1.ToolRequestRestartWorkload,
			arguments: `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"StatefulSet","name":"db","reason":"pick up the rotated config","idempotencyKey":"mr-3","requestedTimeout":"10m"}`,
			method:    http.MethodPost,
			path:      agentapi.Prefix + "/modification-requests/restart",
		},
		{
			tool:      appv1.ToolRequestDeleteWorkload,
			arguments: `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"legacy","reason":"the workload is retired","idempotencyKey":"mr-4"}`,
			method:    http.MethodPost,
			path:      agentapi.Prefix + "/modification-requests/delete",
		},
		{
			tool:      appv1.ToolRequestCreateDeployment,
			arguments: `{"namespace":"demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":"probe","reason":"test creation","idempotencyKey":"mr-5","replicas":0,"container":"app","image":"registry.example.com/app:1.0"}`,
			method:    http.MethodPost,
			path:      agentapi.Prefix + "/modification-requests/create-deployment",
		},
		{
			tool:      appv1.ToolGetResource,
			arguments: `{"namespace":"kubecube-project-demo-space1","apiVersion":"v1","kind":"ConfigMap","name":"a/b"}`,
			method:    http.MethodGet,
			path:      agentapi.Prefix + "/resources/kubecube-project-demo-space1/ConfigMap/a%2Fb?apiVersion=v1",
		},
		{
			// A kind alone does not identify a type, so the version is required.
			tool:      appv1.ToolGetResource,
			arguments: `{"namespace":"kubecube-project-demo-space1","kind":"Deployment","name":"web"}`,
			refused:   true,
		},
		{
			tool:      appv1.ToolGetResource,
			arguments: `{"namespace":"kubecube-project-demo-space1","apiVersion":"apps/v1","kind":"Deployment","name":""}`,
			refused:   true,
		},
		{
			tool: appv1.ToolGetResource, refused: true,
		},
		{
			tool: appv1.ToolGetLogs, arguments: `{"apiVersion":"v1","pod":"web"}`,
			refused: true,
		},
		{
			tool: appv1.ToolGetRequest, arguments: `{}`,
			refused: true,
		},
		{
			tool: appv1.ToolSandboxRollback, arguments: `{}`,
			refused: true,
		},
		{
			tool: appv1.ToolSandboxRollback, arguments: `{"changeSet":""}`,
			refused: true,
		},
		{
			tool: appv1.ToolListResources, arguments: `{"namespace":"demo-space1","kind":"Deployment"}`,
			refused: true,
		},
		{
			tool: appv1.ToolPodExec, arguments: `{"namespace":"demo-space1","apiVersion":"v1","command":["true"]}`,
			refused: true,
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.tool)+" "+tt.arguments, func(t *testing.T) {
			route, ok := routes[string(tt.tool)]
			if !ok {
				t.Fatalf("no route for %q", tt.tool)
			}

			path, err := route.Path(session, json.RawMessage(tt.arguments))
			if tt.refused {
				if err == nil {
					t.Fatalf("path = %q, want a refusal", path)
				}
				if _, ok := err.(*ArgumentError); !ok {
					t.Fatalf("error = %T, want an ArgumentError so the transport answers 400", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("Path: %v", err)
			}
			if path != tt.path {
				t.Errorf("path = %q, want %q", path, tt.path)
			}
			if route.Method != tt.method {
				t.Errorf("method = %q, want %q", route.Method, tt.method)
			}
		})
	}
}

// A route may not name a cluster or a group: the session's token says which
// group a call is about, and a call that could name one could be pointed at
// somebody else's. The namespace of an object is the caller's because the
// platform checks it against the group's membership; the API version is the
// caller's because a kind alone does not identify a type.
func TestRoutesStayInsideTheSessionScopedPrefix(t *testing.T) {
	arguments := json.RawMessage(
		`{"namespace":"kubecube-project-demo-space1","apiVersion":"v1","kind":"Pod","name":"web",` +
			`"chart":"shop","changeSet":"cs-1","pod":"web","id":"pr-1","member":"web","manifests":["a"]}`)

	for name, route := range RoutesFor() {
		path, err := route.Path(readySession(), arguments)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if !strings.HasPrefix(path, agentapi.Prefix+"/") {
			t.Errorf("%s: path %q leaves the prefix %q", name, path, agentapi.Prefix)
		}
		for _, forbidden := range []string{"cluster=", "/groups/", "/namespaces/"} {
			if strings.Contains(path, forbidden) {
				t.Errorf("%s: path %q carries %q, which the token is supposed to say", name, path, forbidden)
			}
		}
	}
}

// A tool that only reads must not be reachable by a method that writes. The
// bounded wait is the one exception: it is a read of a receipt, but it is asked
// as a POST because it holds the connection while it waits.
func TestReadToolsOnlyRead(t *testing.T) {
	for _, tool := range Catalogue() {
		if tool.Tier != TierRead {
			continue
		}
		if tool.Name == string(appv1.ToolAwaitRequest) {
			continue
		}
		// Environment tools are RPC calls forwarded to agentenv and are all
		// POSTs, including the read capabilities; the environment handler
		// enforces their read/write capability before forwarding.
		if appv1.IsDeliveryTool(appv1.ToolName(tool.Name)) {
			// The Observer RPC keeps its opaque cursor and evidence IDs out of request URLs.
			if route := RoutesFor()[tool.Name]; route.Method != http.MethodPost {
				t.Errorf("delivery RPC %s uses %s", tool.Name, route.Method)
			}
			continue
		}
		if scope.IsEnvironmentTool(tool.Name) {
			continue
		}
		if route := RoutesFor()[tool.Name]; route.Method != http.MethodGet {
			t.Errorf("read tool %q is served by %s", tool.Name, route.Method)
		}
	}
}
