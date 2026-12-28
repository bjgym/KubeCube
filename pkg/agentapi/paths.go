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

// Package agentapi is the contract between the agent surface and the platform.
//
// It holds the routes the surface calls and the shape of what it sends and
// reads back, so the two halves are written against one description rather than
// two. It is deliberately small and dependency-light: the surface holds no
// cluster credential, and the platform's handlers are the only other reader.
//
// Two rules run through every route here.
//
// Nothing under Prefix names a cluster, a namespace or a group: the session's
// token says which group the call is about, and a route that took one of those
// from its caller would be a route that could be pointed at somebody else's
// group.
//
// Objects are named by kind rather than by resource. The vocabulary of a
// group's membership is kinds — a member label, an admission request and a
// manifest all name a kind — and a request that named a plural resource would
// have to be translated back before it could be compared with a member, which
// is a step that can disagree.
package agentapi

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// Prefix is where the agent surface's calls live. Everything under it is
// answered as the session whose token carried the call.
const Prefix = constants.ApiPathRoot + "/agent"

// Group is the group the calling session is scoped to.
func Group() string { return Prefix + "/group" }

// GroupDescription is the group's composition: what it holds, how it is doing
// and what it costs.
func GroupDescription() string { return Group() + "/description" }

// SessionInfo is the authenticated session's own record. It is the
// introspection gate the optional agent environment calls to check that a
// session is still current and may use its environment.
func SessionInfo() string { return Prefix + "/session" }

// AgentEnvironment is the group's isolated agent runtime. The session is the
// whole gate: the platform builds the target from the session rather than from
// a caller-supplied frame or environment id.
func AgentEnvironment() string { return Prefix + "/environment" }

// Delivery is the isolated Observer catalogue and read bridge.
func Delivery() string { return Prefix + "/delivery" }

// RenderMember is where a live member is turned into an applicable manifest.
func RenderMember() string { return Group() + "/render" }

// Resource is one object inside the group's namespace.
//
// Deprecated: it addresses an object without the namespace it lives in, which a
// scope expression cannot express. Object is its replacement and the surface
// uses it; this stays only until the last caller is gone.
func Resource(kind, name string) (string, error) {
	segment, err := objectSegment(kind, name)
	if err != nil {
		return "", err
	}
	return Prefix + "/resources/" + segment, nil
}

// ResourceEvents is the events recorded about one object.
//
// Deprecated: see Resource.
func ResourceEvents(kind, name string) (string, error) {
	path, err := Resource(kind, name)
	if err != nil {
		return "", err
	}
	return path + "/events", nil
}

// ResourceLogs is the log of one object.
//
// Deprecated: see Resource.
func ResourceLogs(kind, name string) (string, error) {
	path, err := Resource(kind, name)
	if err != nil {
		return "", err
	}
	return path + "/logs", nil
}

// Object addresses one namespaced object.
//
// The namespace is part of the path because an authorization is expressed in
// namespaces: a route that took the object's name alone would have to guess
// which namespace was meant, and guessing is how one reaches another project.
func Object(namespace, kind, name string) (string, error) {
	segment, err := objectSegment(namespace, kind, name)
	if err != nil {
		return "", err
	}
	return Prefix + "/resources/" + segment, nil
}

// Resources lists the objects of one fully qualified kind in one namespace.
// The namespace, API version and kind are query parameters because a list has
// no object name in its path.
func Resources() string { return Prefix + "/resources" }

// ObjectApply is the route that applies one object. It shares the object path
// with a read; the method distinguishes them.
func ObjectApply(namespace, kind, name string) (string, error) {
	return Object(namespace, kind, name)
}

// ObjectDelete is the route that deletes one object.
func ObjectDelete(namespace, kind, name string) (string, error) {
	return Object(namespace, kind, name)
}

// ObjectExec is where a command runs in one pod.
func ObjectExec(namespace, kind, name string) (string, error) {
	path, err := Object(namespace, kind, name)
	if err != nil {
		return "", err
	}
	return path + "/exec", nil
}

// ObjectEvents is the events recorded about one namespaced object.
func ObjectEvents(namespace, kind, name string) (string, error) {
	path, err := Object(namespace, kind, name)
	if err != nil {
		return "", err
	}
	return path + "/events", nil
}

// PodLogs is the log of one pod. A pod's logs are addressed by the pod alone
// because the tail is about one container in one pod, and the pod already says
// which workload it belongs to.
func PodLogs(namespace, pod string) (string, error) {
	severed, err := escape("namespace", namespace)
	if err != nil {
		return "", err
	}
	segment, err := escape("pod name", pod)
	if err != nil {
		return "", err
	}
	return Prefix + "/resources/" + severed + "/pods/" + segment + "/logs", nil
}

// WithAPIVersion adds the version a type needs to a resource path.
//
// A kind alone does not identify a type: two API groups can carry the same kind,
// so the object routes require the version and the caller states it. An empty
// version is refused rather than defaulted, because a default would be the
// platform choosing a type on the caller's behalf.
func WithAPIVersion(path, apiVersion string) (string, error) {
	version, err := escape("api version", apiVersion)
	if err != nil {
		return "", err
	}
	return path + "?apiVersion=" + version, nil
}

// ValidateChange is where a change is checked without being applied: the
// server-side dry run, the policy check and the quota estimate.
func ValidateChange() string { return Prefix + "/sandbox/validate" }

// Sandbox is the calling session's sandbox.
func Sandbox() string { return Prefix + "/sandbox" }

// ChangeSets is where a sandbox's applies are recorded.
func ChangeSets() string { return Sandbox() + "/changesets" }

// ChangeSetRollback returns a sandbox to one recorded change set.
func ChangeSetRollback(name string) (string, error) {
	segment, err := escape("change set name", name)
	if err != nil {
		return "", err
	}
	return ChangeSets() + "/" + segment + "/rollback", nil
}

// SmokeTests runs a check inside the sandbox.
func SmokeTests() string { return Sandbox() + "/smoke-tests" }

// ChartVersions lists the versions of one chart the platform offers.
func ChartVersions(chart string) (string, error) {
	segment, err := escape("chart name", chart)
	if err != nil {
		return "", err
	}
	return Prefix + "/charts/" + segment + "/versions", nil
}

// ChangeRequests is where a validated change is proposed for a person to land.
func ChangeRequests() string { return Prefix + "/change-requests" }

// Modification request actions: the single operation a modification request
// asks a human to approve and execute. Each is one path segment and one typed
// operation; the surface cannot ask for an operation outside this list.
const (
	ModificationActionScale             = "scale"
	ModificationActionSetContainerImage = "set-container-image"
	ModificationActionRestart           = "restart"
	ModificationActionDelete            = "delete"
	ModificationActionCreateDeployment  = "create-deployment"
)

// ModificationRequests is where a session asks for one atomic modification to
// a workload. A person approves it, and the platform executes it once with
// that person's authority; the request itself grants nothing.
func ModificationRequests() string { return Prefix + "/modification-requests" }

// ModificationRequestAction is where one modification request is submitted for
// a human decision. The action is a path segment, so it is escaped like every
// other segment and refused when empty: a path without it would address the
// collection rather than one operation.
func ModificationRequestAction(action string) (string, error) {
	segment, err := escape("modification request action", action)
	if err != nil {
		return "", err
	}
	return ModificationRequests() + "/" + segment, nil
}

// Permissions lists the authorizations in force for the calling session,
// including the ones a wider authorization covers.
func Permissions() string { return Prefix + "/permissions" }

// PermissionRequests is where a session asks for scope it does not hold.
func PermissionRequests() string { return Prefix + "/permission-requests" }

// Requests lists the requests the calling session has left behind.
func Requests() string { return Prefix + "/requests" }

// Request is one receipt, addressed by the id the request was created under.
//
// The id is an object name, so it is escaped the way every other segment here
// is: a caller that supplied a name containing a separator would otherwise
// address a different endpoint.
func Request(id string) (string, error) {
	segment, err := escape("request id", id)
	if err != nil {
		return "", err
	}
	return Requests() + "/" + segment, nil
}

// RequestAwait is where a caller waits, bounded, for one request to reach a
// state it can act on.
func RequestAwait(id string) (string, error) {
	path, err := Request(id)
	if err != nil {
		return "", err
	}
	return path + "/await", nil
}

// RequestCancel is where a caller withdraws a request that has not been decided.
func RequestCancel(id string) (string, error) {
	path, err := Request(id)
	if err != nil {
		return "", err
	}
	return path + "/cancel", nil
}

// ObjectRef names one object inside the group's namespace.
type ObjectRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// RenderAnswer is what rendering a member answers with.
type RenderAnswer struct {
	// Manifests are applicable, with the platform's own labels and the fields
	// the server owns already dropped.
	Manifests []string `json:"manifests"`

	// Notes say what the rendering changed and why, because a sandbox is an
	// approximation of the member in exactly those places.
	Notes []string `json:"notes"`
}

// ValidateAnswer is the evidence the platform gathered for one change.
//
// It is the same evidence a reviewer reads when a change is proposed: the point
// of validating here is that what a person approves is what was checked. The
// fields are spelled out rather than embedding the rule's own type, so that a
// change to how the rules are written cannot quietly change what this API says.
type ValidateAnswer struct {
	DryRun         resourcegroup.Result `json:"dryRun"`
	Policy         resourcegroup.Result `json:"policy"`
	SmokeTest      resourcegroup.Result `json:"smokeTest"`
	QuotaEstimated bool                 `json:"quotaEstimated"`
	Notes          []string             `json:"notes"`
}

// Evidence is what these fields mean to the rules that read them.
func (a ValidateAnswer) Evidence() resourcegroup.Evidence {
	return resourcegroup.Evidence{
		DryRun:         a.DryRun,
		Policy:         a.Policy,
		SmokeTest:      a.SmokeTest,
		QuotaEstimated: a.QuotaEstimated,
	}
}

// ChangeSetAnswer identifies one recorded apply.
type ChangeSetAnswer struct {
	// Name is the change set inside the sandbox.
	Name string `json:"name"`

	// Digest is the hash of what it holds, so a proposal can name exactly the
	// content that was validated.
	Digest string `json:"digest"`
}

// objectSegment builds the path segments of one object: a kind and a name, or a
// namespace, a kind and a name.
func objectSegment(parts ...string) (string, error) {
	escaped := make([]string, 0, len(parts))
	for _, part := range parts {
		value, err := escape("path segment", part)
		if err != nil {
			return "", err
		}
		escaped = append(escaped, value)
	}
	return strings.Join(escaped, "/"), nil
}

// escape refuses an empty segment rather than building a path without it: a
// path that silently loses a segment addresses a collection where the caller
// meant an object.
func escape(what, value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("no %s was given, and a path built without it would address something else", what)
	}
	return url.PathEscape(value), nil
}
