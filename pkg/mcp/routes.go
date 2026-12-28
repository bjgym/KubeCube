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
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// RoutesFor is the tool-to-endpoint table: where each tool's call goes on the
// platform.
//
// It is written once, beside the catalogue whose names it keys on, so a tool
// added without an endpoint fails a test rather than a deployment. Every path
// comes from pkg/agentapi, which is the contract the platform's handlers are
// written against: neither half spells a path of its own.
//
// The object routes carry their namespace in the path and their API version in
// the query, because a kind alone does not identify a type and a name alone
// does not say where to look. pkg/agentapi builds both halves, so the platform
// and this surface cannot disagree about them.
//
// A deployment must not enable these before the platform serves them. Until it
// does, a call would come back as a missing object rather than as an endpoint
// nobody wrote, and the first of those reads like a scope decision.
func RoutesFor() map[string]Route {
	routes := map[string]Route{
		string(appv1.ToolListGroupResources): {
			Method: http.MethodGet,
			Path:   constantPath(agentapi.Group),
		},
		string(appv1.ToolListPermissions): {
			Method: http.MethodGet,
			Path:   constantPath(agentapi.Permissions),
		},
		string(appv1.ToolDescribeGroup): {
			Method: http.MethodGet,
			Path:   constantPath(agentapi.GroupDescription),
		},
		string(appv1.ToolRequestPermission): {
			Method: http.MethodPost,
			Path:   constantPath(agentapi.PermissionRequests),
		},
		string(appv1.ToolGetRequest):    requestRoute(http.MethodGet, agentapi.Request),
		string(appv1.ToolAwaitRequest):  requestRoute(http.MethodPost, agentapi.RequestAwait),
		string(appv1.ToolCancelRequest): requestRoute(http.MethodPost, agentapi.RequestCancel),
		string(appv1.ToolListRequests): {
			Method: http.MethodGet,
			Path: func(_ Session, arguments json.RawMessage) (string, error) {
				named := struct {
					Phase string `json:"phase"`
					Kind  string `json:"kind"`
				}{}
				if len(arguments) > 0 {
					if err := decodeArguments(arguments, &named); err != nil {
						return "", err
					}
				}

				query := url.Values{}
				if named.Phase != "" {
					query.Set("phase", named.Phase)
				}
				if named.Kind != "" {
					query.Set("kind", named.Kind)
				}
				return withQuery(agentapi.Requests(), query), nil
			},
		},
		string(appv1.ToolGetResource): objectRoute(http.MethodGet, agentapi.Object),
		string(appv1.ToolListResources): {
			Method: http.MethodGet,
			Path:   listResourcesPath,
		},
		string(appv1.ToolGetEvents): objectRoute(http.MethodGet, agentapi.ObjectEvents),
		string(appv1.ToolGetLogs): {
			Method: http.MethodGet,
			Path:   logsPath,
		},
		// Rendering names the member in the call's arguments rather than in its
		// path: it is a question about an object, not a read of one.
		string(appv1.ToolRenderMember): {
			Method: http.MethodPost,
			Path:   constantPath(agentapi.RenderMember),
		},
		string(appv1.ToolValidateChange): {
			Method: http.MethodPost,
			Path:   constantPath(agentapi.ValidateChange),
		},
		string(appv1.ToolListChartVersions): {
			Method: http.MethodGet,
			Path: func(_ Session, arguments json.RawMessage) (string, error) {
				named := struct {
					Chart string `json:"chart"`
				}{}
				if err := decodeArguments(arguments, &named); err != nil {
					return "", err
				}
				path, err := agentapi.ChartVersions(named.Chart)
				if err != nil {
					return "", argumentError(err)
				}
				return path, nil
			},
		},
		string(appv1.ToolResourceApply):  objectRoute(http.MethodPost, agentapi.ObjectApply),
		string(appv1.ToolResourceDelete): objectRoute(http.MethodDelete, agentapi.ObjectDelete),
		string(appv1.ToolPodExec): {
			Method: http.MethodPost,
			Path:   podExecPath,
		},
		string(appv1.ToolSandboxApply): {
			Method: http.MethodPost,
			Path:   constantPath(agentapi.ChangeSets),
		},
		string(appv1.ToolSandboxRollback): {
			Method: http.MethodPost,
			Path: func(_ Session, arguments json.RawMessage) (string, error) {
				named := struct {
					ChangeSet string `json:"changeSet"`
				}{}
				if err := decodeArguments(arguments, &named); err != nil {
					return "", err
				}
				path, err := agentapi.ChangeSetRollback(named.ChangeSet)
				if err != nil {
					return "", argumentError(err)
				}
				return path, nil
			},
		},
		string(appv1.ToolRunSmokeTest): {
			Method: http.MethodPost,
			Path:   constantPath(agentapi.SmokeTests),
		},
		string(appv1.ToolDestroySandbox): {
			Method: http.MethodDelete,
			Path:   constantPath(agentapi.Sandbox),
		},
		string(appv1.ToolProposeChange): {
			Method: http.MethodPost,
			Path:   constantPath(agentapi.ChangeRequests),
		},
		string(appv1.ToolRequestScaleWorkload): {
			Method: http.MethodPost,
			Path:   modificationRequestRoute(agentapi.ModificationActionScale),
		},
		string(appv1.ToolRequestSetContainerImage): {
			Method: http.MethodPost,
			Path:   modificationRequestRoute(agentapi.ModificationActionSetContainerImage),
		},
		string(appv1.ToolRequestRestartWorkload): {
			Method: http.MethodPost,
			Path:   modificationRequestRoute(agentapi.ModificationActionRestart),
		},
		string(appv1.ToolRequestDeleteWorkload): {
			Method: http.MethodPost,
			Path:   modificationRequestRoute(agentapi.ModificationActionDelete),
		},
		string(appv1.ToolRequestCreateDeployment): {
			Method: http.MethodPost,
			Path:   modificationRequestRoute(agentapi.ModificationActionCreateDeployment),
		},
		string(appv1.ToolAgentEnvironment): {
			Method: http.MethodGet,
			Path:   constantPath(agentapi.AgentEnvironment),
		},
	}
	for name, route := range HelmRoutes() {
		routes[name] = route
	}
	for name, route := range EnvironmentRoutes() {
		routes[name] = route
	}
	for _, tool := range DeliveryTools() {
		path := agentapi.Delivery() + "/" + tool.Name
		routes[tool.Name] = Route{Method: http.MethodPost, Path: constantPath(func() string { return path })}
	}
	return routes
}

func listResourcesPath(_ Session, arguments json.RawMessage) (string, error) {
	named := struct {
		Namespace     string `json:"namespace"`
		APIVersion    string `json:"apiVersion"`
		Kind          string `json:"kind"`
		LabelSelector string `json:"labelSelector"`
	}{}
	if err := decodeArguments(arguments, &named); err != nil {
		return "", err
	}
	if named.Namespace == "" || named.APIVersion == "" || named.Kind == "" {
		return "", argumentError(fmt.Errorf("list_resources needs namespace, apiVersion and kind"))
	}
	query := url.Values{}
	query.Set("namespace", named.Namespace)
	query.Set("apiVersion", named.APIVersion)
	query.Set("kind", named.Kind)
	if named.LabelSelector != "" {
		query.Set("labelSelector", named.LabelSelector)
	}
	return withQuery(agentapi.Resources(), query), nil
}

func podExecPath(_ Session, arguments json.RawMessage) (string, error) {
	named := struct {
		Namespace  string `json:"namespace"`
		APIVersion string `json:"apiVersion"`
		Pod        string `json:"pod"`
	}{}
	if err := decodeArguments(arguments, &named); err != nil {
		return "", err
	}
	path, err := agentapi.ObjectExec(named.Namespace, "Pod", named.Pod)
	if err != nil {
		return "", argumentError(err)
	}
	path, err = agentapi.WithAPIVersion(path, named.APIVersion)
	if err != nil {
		return "", argumentError(err)
	}
	return path, nil
}

// constantPath is a route whose path does not depend on the call.
func constantPath(build func() string) func(Session, json.RawMessage) (string, error) {
	return func(Session, json.RawMessage) (string, error) { return build(), nil }
}

// modificationRequestRoute is a submission route for one fixed action. The
// action is chosen by the tool's row in this table rather than by the caller:
// each modification request tool names exactly one atomic operation, so a call
// cannot ask for a different one by adding an argument.
func modificationRequestRoute(action string) func(Session, json.RawMessage) (string, error) {
	return func(_ Session, _ json.RawMessage) (string, error) {
		return agentapi.ModificationRequestAction(action)
	}
}

// objectArguments is what an object route reads out of a call.
type objectArguments struct {
	Namespace  string `json:"namespace"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
}

// objectRoute is a route that names one object inside a namespace.
//
// The namespace is the caller's because the platform decides whether the object
// is a member of the session's group; the surface only carries it. The API
// version is a query parameter because a kind alone does not identify a type.
func objectRoute(method string, build func(namespace, kind, name string) (string, error)) Route {
	return Route{
		Method: method,
		Path: func(_ Session, arguments json.RawMessage) (string, error) {
			ref := objectArguments{}
			if err := decodeArguments(arguments, &ref); err != nil {
				return "", err
			}

			path, err := build(ref.Namespace, ref.Kind, ref.Name)
			if err != nil {
				return "", argumentError(err)
			}
			versioned, err := agentapi.WithAPIVersion(path, ref.APIVersion)
			if err != nil {
				return "", argumentError(err)
			}
			return versioned, nil
		},
	}
}

// logsPath is the one object read whose kind is not a caller's choice: a log is
// a pod's. The API version is still the caller's, because the contract package
// refuses to default a type.
func logsPath(_ Session, arguments json.RawMessage) (string, error) {
	named := struct {
		Namespace  string `json:"namespace"`
		APIVersion string `json:"apiVersion"`
		Pod        string `json:"pod"`
		Container  string `json:"container"`
		TailLines  int64  `json:"tailLines"`
	}{}
	if err := decodeArguments(arguments, &named); err != nil {
		return "", err
	}

	path, err := agentapi.PodLogs(named.Namespace, named.Pod)
	if err != nil {
		return "", argumentError(err)
	}
	path, err = agentapi.WithAPIVersion(path, named.APIVersion)
	if err != nil {
		return "", argumentError(err)
	}

	query := url.Values{}
	if named.Container != "" {
		query.Set("container", named.Container)
	}
	if named.TailLines > 0 {
		query.Set("tailLines", strconv.FormatInt(named.TailLines, 10))
	}
	if len(query) > 0 {
		path += "&" + query.Encode()
	}

	return path, nil
}

// requestRoute is a route that names one receipt by the id the caller holds.
func requestRoute(method string, build func(id string) (string, error)) Route {
	return Route{
		Method: method,
		Path: func(_ Session, arguments json.RawMessage) (string, error) {
			named := struct {
				ID string `json:"id"`
			}{}
			if err := decodeArguments(arguments, &named); err != nil {
				return "", err
			}
			path, err := build(named.ID)
			if err != nil {
				return "", argumentError(err)
			}
			return path, nil
		},
	}
}

// withQuery appends an encoded query to a path, and leaves the path alone when
// there is nothing to ask.
func withQuery(path string, query url.Values) string {
	if len(query) == 0 {
		return path
	}
	return path + "?" + query.Encode()
}

// argumentError marks a path the caller's arguments could not build, which is
// §4.4's isError code 400 rather than the 403 a refusal carries.
func argumentError(err error) error {
	if err == nil {
		return nil
	}
	return &ArgumentError{Reason: err.Error()}
}

// ArgumentError is a call whose arguments cannot be turned into one: a missing
// or unreadable argument, or an empty segment. It is a distinct type because
// §4.4 answers it with isError code 400 rather than with the 403 a refusal
// carries.
type ArgumentError struct {
	Reason string
}

func (e *ArgumentError) Error() string { return e.Reason }

// decodeArguments reads a call's arguments into the shape one route expects. An
// absent argument is an error rather than an empty value, because a path built
// from an empty value addresses something other than what the caller meant.
func decodeArguments(arguments json.RawMessage, into interface{}) error {
	if len(arguments) == 0 {
		return &ArgumentError{Reason: "the call carries no arguments"}
	}
	if err := json.Unmarshal(arguments, into); err != nil {
		return &ArgumentError{Reason: fmt.Sprintf("the call's arguments could not be read: %s", err)}
	}
	return nil
}
