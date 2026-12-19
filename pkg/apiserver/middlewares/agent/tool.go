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
	"net/http"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// ToolOf names the tool a request used, from the route it arrived on.
//
// The agent surface is a set of routes rather than a set of tools, and an audit
// record that said "POST /api/v1/cube/agent/resources/ns/deployments/web" would
// leave a reader to infer which tool that was. The inference belongs here, where
// the route table is, so the record can say the tool's name.
// prefix is the agent surface the middleware is mounted on.
var prefix = agentapi.Prefix

func ToolOf(method, path string) appv1.ToolName {
	if !strings.HasPrefix(path, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(path, prefix)

	switch {
	case rest == "/group":
		return appv1.ToolListGroupResources
	case rest == "/group/description":
		return appv1.ToolDescribeGroup
	case rest == "/environment":
		return appv1.ToolAgentEnvironment
	case rest == "/permissions":
		return appv1.ToolListPermissions
	case strings.HasSuffix(rest, "/await"):
		return appv1.ToolAwaitRequest
	case strings.HasSuffix(rest, "/cancel"):
		return appv1.ToolCancelRequest
	case strings.HasPrefix(rest, "/requests/") && method == "GET":
		return appv1.ToolGetRequest
	case rest == "/requests":
		return appv1.ToolListRequests
	case rest == "/permission-requests":
		return appv1.ToolRequestPermission
	case rest == "/resources":
		if method == http.MethodGet {
			return appv1.ToolListResources
		}
		return ""
	case strings.HasPrefix(rest, "/resources/"):
		// A resource path is one object addressed by four different calls: the
		// method and the trailing segment say which tool the surface served.
		// Leaving every resource call as get_resource would attribute a delete
		// or an exec to a read. Segments are counted rather than matched by
		// suffix, so an object named "events", "logs" or "exec" keeps the tool
		// its route serves.
		segments := strings.Split(strings.TrimPrefix(rest, "/resources/"), "/")
		switch len(segments) {
		case 3:
			switch method {
			case http.MethodGet:
				return appv1.ToolGetResource
			case http.MethodPost:
				return appv1.ToolResourceApply
			case http.MethodDelete:
				return appv1.ToolResourceDelete
			}
		case 4:
			switch {
			case method == http.MethodGet && segments[3] == "events":
				return appv1.ToolGetEvents
			case method == http.MethodGet && segments[3] == "logs":
				return appv1.ToolGetLogs
			case method == http.MethodPost && segments[3] == "exec":
				return appv1.ToolPodExec
			}
		}
		return ""
	case strings.HasPrefix(rest, "/charts/"):
		return appv1.ToolListChartVersions
	case rest == "/group/render":
		return appv1.ToolRenderMember
	case strings.HasPrefix(rest, "/sandbox/changesets"):
		if strings.HasSuffix(rest, "/rollback") {
			return appv1.ToolSandboxRollback
		}
		return appv1.ToolSandboxApply
	case strings.HasPrefix(rest, "/sandbox/validate"):
		return appv1.ToolValidateChange
	case strings.HasPrefix(rest, "/sandbox/smoke-tests"):
		return appv1.ToolRunSmokeTest
	case rest == "/sandbox":
		return appv1.ToolDestroySandbox
	case strings.HasPrefix(rest, "/change-requests"):
		return appv1.ToolProposeChange
	case strings.HasPrefix(rest, "/modification-requests/"):
		switch strings.TrimPrefix(rest, "/modification-requests/") {
		case agentapi.ModificationActionScale:
			return appv1.ToolRequestScaleWorkload
		case agentapi.ModificationActionSetContainerImage:
			return appv1.ToolRequestSetContainerImage
		case agentapi.ModificationActionRestart:
			return appv1.ToolRequestRestartWorkload
		case agentapi.ModificationActionDelete:
			return appv1.ToolRequestDeleteWorkload
		default:
			return ""
		}
	default:
		return ""
	}
}
