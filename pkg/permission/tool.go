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

// Package permission decides what an agent session may do.
//
// The decision is one of four rules, and which rule applies is a property of
// the tool rather than of the object:
//
//   - a session-control tool acts on the session and its own requests, so it
//     needs no object-level authorization at all. Asking for more scope is the
//     clearest case: a tool that needed an authorization to ask for one could
//     never be called for the first time.
//   - a resource tool reads a group member, and is allowed only where an
//     authorization reaches that object.
//   - a sandbox-write tool writes inside the session's own sandbox, and is
//     decided by the session's mode and the sandbox's identity.
//   - submission hands something to a person: it writes nothing, and the change
//     set it names is checked target by target.
//
// The classes live here, beside the catalogue they describe, so the code that
// authorizes and the code that advertises cannot disagree about which rule a
// tool falls under.
package permission

import (
	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// Class is the authorization rule a tool falls under.
type Class string

const (
	// ClassSession tools act on the session and its own requests. The session
	// is the whole authority: a tool in this class is callable whenever the
	// session is valid and the tool is in its allowlist.
	ClassSession Class = "session"

	// ClassResource tools read a group member and are authorized against the
	// object they name.
	ClassResource Class = "resource"

	// ClassSandboxWrite tools write inside the session's sandbox. Their
	// authority is the session's mode and the sandbox's identity, never an
	// authorization object.
	ClassSandboxWrite Class = "sandbox-write"

	// ClassSubmit tools hand work to a person. They write nothing themselves,
	// so the authority they need is the session's allowlist and, for the change
	// they name, the resource rule applied to every target. The modification
	// request tools in this class additionally need a sandbox session; see
	// SandboxOnlyRequestTools.
	ClassSubmit Class = "submit"

	// ClassOperation tools perform a direct resource operation (apply, delete,
	// exec) under an operation authorization with the direct execution mode.
	// They are not decided by the session mode alone, and they are absent from a
	// readonly session's default tool list.
	ClassOperation Class = "operation"
)

// classOf maps every tool in the catalogue to the rule that decides it.
//
// It is a table rather than a switch so that a tool added to the enum without a
// class fails the test beside this file instead of silently defaulting to
// something permissive.
var classOf = map[appv1.ToolName]Class{
	// Session control.
	appv1.ToolListGroupResources: ClassSession,
	appv1.ToolListPermissions:    ClassSession,
	appv1.ToolDescribeGroup:      ClassSession,
	appv1.ToolRequestPermission:  ClassSession,
	appv1.ToolGetRequest:         ClassSession,
	appv1.ToolListRequests:       ClassSession,
	appv1.ToolAwaitRequest:       ClassSession,
	appv1.ToolCancelRequest:      ClassSession,

	// Helm reads and proposals. They are authorized against a bound release
	// and the helm capability, not against a group member.
	appv1.ToolName(agenthelm.ToolListReleases):   ClassResource,
	appv1.ToolName(agenthelm.ToolGetRelease):     ClassResource,
	appv1.ToolName(agenthelm.ToolReleaseHistory): ClassResource,
	appv1.ToolName(agenthelm.ToolReleaseValues):  ClassResource,
	appv1.ToolName(agenthelm.ToolRenderRelease):  ClassResource,
	appv1.ToolName(agenthelm.ToolReleaseDiff):    ClassResource,

	// Helm writes are change requests: they are submissions, never direct
	// operations, and a person accepts the change before anything runs.
	appv1.ToolName(agenthelm.ToolInstall):   ClassSubmit,
	appv1.ToolName(agenthelm.ToolUpgrade):   ClassSubmit,
	appv1.ToolName(agenthelm.ToolRollback):  ClassSubmit,
	appv1.ToolName(agenthelm.ToolUninstall): ClassSubmit,

	// Group reads.
	appv1.ToolGetResource:       ClassResource,
	appv1.ToolListResources:     ClassResource,
	appv1.ToolGetEvents:         ClassResource,
	appv1.ToolGetLogs:           ClassResource,
	appv1.ToolRenderMember:      ClassResource,
	appv1.ToolValidateChange:    ClassResource,
	appv1.ToolListChartVersions: ClassResource,

	// Direct operations, authorized by an operation grant and the direct mode.
	appv1.ToolResourceApply:  ClassOperation,
	appv1.ToolResourceDelete: ClassOperation,
	appv1.ToolPodExec:        ClassOperation,

	// Sandbox writes.
	appv1.ToolSandboxApply:    ClassSandboxWrite,
	appv1.ToolSandboxRollback: ClassSandboxWrite,
	appv1.ToolRunSmokeTest:    ClassSandboxWrite,
	appv1.ToolDestroySandbox:  ClassSandboxWrite,

	// Submission.
	appv1.ToolProposeChange:            ClassSubmit,
	appv1.ToolRequestScaleWorkload:     ClassSubmit,
	appv1.ToolRequestSetContainerImage: ClassSubmit,
	appv1.ToolRequestRestartWorkload:   ClassSubmit,
	appv1.ToolRequestDeleteWorkload:    ClassSubmit,
	appv1.ToolRequestCreateDeployment:  ClassSubmit,

	// The group's isolated agent environment. A session capability: the
	// environment's composite record is not a group member (its anchor joins a
	// group only when a person binds it), and its tools run in a separate
	// runtime rather than against production resources.
	appv1.ToolAgentEnvironment: ClassSession,
}

// ClassOf answers which rule decides one tool. A name the table does not carry
// is reported as the empty class, which every caller refuses: a tool nothing
// classifies is a tool nothing can authorize, and defaulting it to a class
// would be choosing its rule by accident.
func ClassOf(name appv1.ToolName) Class {
	if appv1.IsDeliveryTool(name) {
		return ClassResource
	}
	if scope.IsEnvironmentTool(string(name)) {
		return ClassSession
	}
	return classOf[name]
}

// AuthorizableTools are the tools an authorization may name. The list is the
// resource class: an authorization narrows what a session may read, and the
// other three classes are decided by facts an authorization cannot state —
// the session, its mode, and the sandbox's identity.
func AuthorizableTools() []appv1.ToolName {
	return []appv1.ToolName{
		appv1.ToolEnvVerifySummary, appv1.ToolReleaseList, appv1.ToolReleaseGet, appv1.ToolReleaseDiff, appv1.ToolReleaseChecks, appv1.ToolReleaseTimeline, appv1.ToolReleaseEvidenceGet,

		appv1.ToolGetResource,
		appv1.ToolListResources,
		appv1.ToolGetEvents,
		appv1.ToolGetLogs,
		appv1.ToolRenderMember,
		appv1.ToolValidateChange,
		appv1.ToolListChartVersions,
		appv1.ToolName(agenthelm.ToolListReleases),
		appv1.ToolName(agenthelm.ToolGetRelease),
		appv1.ToolName(agenthelm.ToolReleaseHistory),
		appv1.ToolName(agenthelm.ToolReleaseValues),
		appv1.ToolName(agenthelm.ToolRenderRelease),
		appv1.ToolName(agenthelm.ToolReleaseDiff),
	}
}

// IsAuthorizable reports whether a tool may appear in an authorization.
func IsAuthorizable(name appv1.ToolName) bool {
	return ClassOf(name) == ClassResource
}

// sandboxOnlyRequestTools is the modification request subset of ClassSubmit.
//
// The tools create one atomic ModificationRequest for a human to approve and
// execute; they write nothing themselves and are never the subject of an
// authorization. Unlike propose_change they are offered only to sandbox
// sessions, and a handler refuses a readonly session that calls one.
var sandboxOnlyRequestTools = []appv1.ToolName{
	appv1.ToolRequestScaleWorkload,
	appv1.ToolRequestSetContainerImage,
	appv1.ToolRequestRestartWorkload,
	appv1.ToolRequestDeleteWorkload,
}

// SandboxOnlyRequestTools are the modification request tools: ClassSubmit tools
// that only a sandbox session may call. Default tool lists use this set so a
// readonly session is not offered a tool its mode cannot submit.
//
// The returned slice is a copy, so a caller mutating it cannot change the
// package's own list.
func SandboxOnlyRequestTools() []appv1.ToolName {
	out := make([]appv1.ToolName, len(sandboxOnlyRequestTools))
	copy(out, sandboxOnlyRequestTools)
	return out
}

// IsSandboxOnlyRequestTool reports whether a tool is one of the modification
// request tools that only a sandbox session may call.
func IsSandboxOnlyRequestTool(name appv1.ToolName) bool {
	for _, tool := range sandboxOnlyRequestTools {
		if name == tool {
			return true
		}
	}
	return false
}

// SessionTools are the tools callable with no object-level authorization. They
// are listed rather than derived so that a reader can see the set a session may
// always use, whatever it was granted.
func SessionTools() []appv1.ToolName {
	out := make([]appv1.ToolName, 0, len(classOf))
	for _, name := range appv1.ToolNames() {
		if ClassOf(name) == ClassSession {
			out = append(out, name)
		}
	}
	return out
}
