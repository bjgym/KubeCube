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

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
)

// HelmTools is the Helm part of the catalogue.
//
// It is a separate function so the API type owner can add the names to
// appv1.ToolName and append this list to Catalogue without this package and
// the platform handler drifting about what a Helm tool is called. Every write
// is ClassSubmit: a Helm install, upgrade, rollback or uninstall only creates
// a change request and never writes a member from the MCP surface.
func HelmTools() []Tool {
	return []Tool{
		{
			Name:        agenthelm.ToolListReleases,
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "List the Helm releases explicitly bound to this session's resource group. A release no group binds is not listed.",
			InputSchema: schema(nil, nil),
		},
		{
			Name:        agenthelm.ToolGetRelease,
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Read one bound Helm release's status and revision. Values and managed manifests need the dedicated redacted tools.",
			InputSchema: helmNameSchema(nil),
		},
		{
			Name:        agenthelm.ToolReleaseHistory,
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Read the revision history of one bound Helm release.",
			InputSchema: helmNameSchema(nil),
		},
		{
			Name:        agenthelm.ToolReleaseValues,
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Read the bound release's values with credential-bearing fields redacted. A Secret's content is never answered.",
			InputSchema: helmNameSchema(nil),
		},
		{
			Name:        agenthelm.ToolRenderRelease,
			Class:       ClassResource,
			Tier:        TierPropose,
			Description: "Render a bound release with proposed values, without applying anything. The answer is redacted and carries the full resource plan.",
			InputSchema: helmNameSchema(map[string]interface{}{
				"values": objectPropWithAnyFields("Values to render the release's chart with."),
			}),
		},
		{
			Name:        agenthelm.ToolReleaseDiff,
			Class:       ClassResource,
			Tier:        TierPropose,
			Description: "Compute the full resource diff a bound release change would make, without applying it.",
			InputSchema: helmNameSchema(map[string]interface{}{
				"values":   objectPropWithAnyFields("Values for the target revision."),
				"revision": integerProp("Target revision for a rollback; omit for an upgrade preview."),
			}),
		},
		{
			Name:        agenthelm.ToolInstall,
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Request a Helm install. This platform has no controlled chart source and currently refuses new installs. Use the existing deployment channel. A tool grant alone cannot enable installation.",
			InputSchema: helmChangeSchema(map[string]interface{}{
				"values": objectPropWithAnyFields("Values to install with."),
			}),
		},
		{
			Name:        agenthelm.ToolUpgrade,
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Submit a Helm upgrade as a change request. Nothing is upgraded until a person accepts the change and the executor re-reviews it.",
			InputSchema: helmChangeSchema(map[string]interface{}{
				"values": objectPropWithAnyFields("Values for the target revision."),
			}),
		},
		{
			Name:        agenthelm.ToolRollback,
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Submit a Helm rollback as a change request. Nothing is rolled back until a person accepts the change and the executor re-reviews it.",
			InputSchema: helmChangeSchema(map[string]interface{}{
				"revision": integerProp("Revision to roll back to."),
			}),
		},
		{
			Name:        agenthelm.ToolUninstall,
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Submit a Helm uninstall as a change request. Nothing is uninstalled until a person accepts the change and the executor re-reviews it.",
			InputSchema: helmChangeSchema(nil),
		},
	}
}

func helmNameSchema(extra map[string]interface{}) map[string]interface{} {
	properties := map[string]interface{}{
		"name": stringProp("Name of the bound Helm release."),
	}
	for name, property := range extra {
		properties[name] = property
	}
	return schema(properties, []string{"name"})
}

func helmChangeSchema(extra map[string]interface{}) map[string]interface{} {
	properties := map[string]interface{}{
		"name":           stringProp("Name of the bound Helm release."),
		"reason":         stringProp("Why the change is requested. A reviewer reads it as the agent's claim."),
		"idempotencyKey": stringProp("The caller's key for this submission, so a retry is answered with the same request."),
	}
	for name, property := range extra {
		properties[name] = property
	}
	return schema(properties, []string{"name", "reason", "idempotencyKey"})
}

// HelmRoutes maps every Helm tool to the platform route that serves it. Like
// the base table it is written beside the names, and every path comes from
// pkg/agenthelm so the surface and the handler cannot spell one differently.
func HelmRoutes() map[string]Route {
	return map[string]Route{
		agenthelm.ToolListReleases: {
			Method: http.MethodGet,
			Path:   constantPath(agenthelm.ReleasesPath),
		},
		agenthelm.ToolGetRelease:     helmReleaseRoute(http.MethodGet, agenthelm.ReleasePath),
		agenthelm.ToolReleaseHistory: helmReleaseRoute(http.MethodGet, agenthelm.ReleaseHistoryPath),
		agenthelm.ToolReleaseValues:  helmReleaseRoute(http.MethodGet, agenthelm.ReleaseValuesPath),
		agenthelm.ToolRenderRelease:  helmReleaseRoute(http.MethodPost, agenthelm.ReleaseRenderPath),
		agenthelm.ToolReleaseDiff:    helmReleaseRoute(http.MethodPost, agenthelm.ReleaseDiffPath),
		agenthelm.ToolInstall:        helmChangeRoute(agenthelm.OperationInstall),
		agenthelm.ToolUpgrade:        helmChangeRoute(agenthelm.OperationUpgrade),
		agenthelm.ToolRollback:       helmChangeRoute(agenthelm.OperationRollback),
		agenthelm.ToolUninstall:      helmChangeRoute(agenthelm.OperationUninstall),
	}
}

func helmReleaseRoute(method string, build func(name string) (string, error)) Route {
	return Route{
		Method: method,
		Path: func(_ Session, arguments json.RawMessage) (string, error) {
			named := struct {
				Name string `json:"name"`
			}{}
			if err := decodeArguments(arguments, &named); err != nil {
				return "", err
			}
			path, err := build(named.Name)
			if err != nil {
				return "", argumentError(err)
			}
			return path, nil
		},
	}
}

func helmChangeRoute(operation agenthelm.Operation) Route {
	return Route{
		Method: http.MethodPost,
		Path: func(_ Session, arguments json.RawMessage) (string, error) {
			named := struct {
				Name string `json:"name"`
			}{}
			if err := decodeArguments(arguments, &named); err != nil {
				return "", err
			}
			path, err := agenthelm.ReleaseChangePath(named.Name, operation)
			if err != nil {
				return "", argumentError(err)
			}
			return path, nil
		},
	}
}
