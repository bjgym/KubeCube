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
	case strings.HasPrefix(rest, "/environment/tools/") && method == http.MethodPost:
		name := strings.TrimPrefix(rest, "/environment/tools/")
		if name == "" || strings.Contains(name, "/") || len(name) > 64 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz_0123456789") != "" {
			return ""
		}
		return appv1.ToolName(name)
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
		case agentapi.ModificationActionCreateDeployment:
			return appv1.ToolRequestCreateDeployment
		default:
			return ""
		}
	default:
		return ""
	}
}
