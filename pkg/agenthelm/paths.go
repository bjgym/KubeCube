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

package agenthelm

import (
	"fmt"
	"net/url"
)

// Helm tool names. They are string constants until the API type owner adds
// them to appv1.ToolName's enum; both the MCP surface and the platform handler
// compare these exact strings, so the two halves cannot drift apart.
const (
	ToolListReleases   = "helm_list_releases"
	ToolGetRelease     = "helm_get_release"
	ToolReleaseHistory = "helm_release_history"
	ToolReleaseValues  = "helm_release_values"
	ToolRenderRelease  = "helm_render_release"
	ToolReleaseDiff    = "helm_release_diff"
	ToolInstall        = "helm_install"
	ToolUpgrade        = "helm_upgrade"
	ToolRollback       = "helm_rollback"
	ToolUninstall      = "helm_uninstall"
)

// HelmToolNames is the catalogue in the order the API enum should carry it.
func HelmToolNames() []string {
	return []string{
		ToolListReleases, ToolGetRelease, ToolReleaseHistory, ToolReleaseValues,
		ToolRenderRelease, ToolReleaseDiff, ToolInstall, ToolUpgrade,
		ToolRollback, ToolUninstall,
	}
}

// HelmPathPrefix is the full platform path of the Helm agent surface.
const HelmPathPrefix = "/api/v1/cube/agent/helm"

// HelmRelativePrefix is the same surface relative to the agent router group.
const HelmRelativePrefix = "/helm"

// ReleasesPath is the bound-release collection.
func ReleasesPath() string { return HelmPathPrefix + "/releases" }

// ReleasesRelativePath is the collection path relative to the agent group.
func ReleasesRelativePath() string { return HelmRelativePrefix + "/releases" }

// ReleasePath returns the path for one release.
func ReleasePath(name string) (string, error) {
	segment, err := helmSegment("release name", name)
	if err != nil {
		return "", err
	}
	return ReleasesPath() + "/" + segment, nil
}

// ReleaseRelativePath is ReleasePath relative to the agent group.
func ReleaseRelativePath(name string) (string, error) {
	segment, err := helmSegment("release name", name)
	if err != nil {
		return "", err
	}
	return ReleasesRelativePath() + "/" + segment, nil
}

// ReleaseHistoryPath returns the history path for one release.
func ReleaseHistoryPath(name string) (string, error) {
	path, err := ReleasePath(name)
	if err != nil {
		return "", err
	}
	return path + "/history", nil
}

// ReleaseValuesPath returns the redacted-values path for one release.
func ReleaseValuesPath(name string) (string, error) {
	path, err := ReleasePath(name)
	if err != nil {
		return "", err
	}
	return path + "/values", nil
}

// ReleaseManifestsPath returns the redacted-manifests path for one release.
func ReleaseManifestsPath(name string) (string, error) {
	path, err := ReleasePath(name)
	if err != nil {
		return "", err
	}
	return path + "/manifests", nil
}

// ReleaseRenderPath returns the render-preview path for one release.
func ReleaseRenderPath(name string) (string, error) {
	path, err := ReleasePath(name)
	if err != nil {
		return "", err
	}
	return path + "/render", nil
}

// ReleaseDiffPath returns the diff path for one release.
func ReleaseDiffPath(name string) (string, error) {
	path, err := ReleasePath(name)
	if err != nil {
		return "", err
	}
	return path + "/diff", nil
}

// ReleaseChangePath returns the change-submission path for one write operation.
func ReleaseChangePath(name string, operation Operation) (string, error) {
	if !operation.Valid() {
		return "", fmt.Errorf("the Helm operation %q is not supported", operation)
	}
	path, err := ReleasePath(name)
	if err != nil {
		return "", err
	}
	return path + "/changes/" + string(operation), nil
}

func helmSegment(what, value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("no %s was given", what)
	}
	return url.PathEscape(value), nil
}
