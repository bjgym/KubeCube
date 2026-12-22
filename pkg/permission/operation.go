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

package permission

import appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"

// OperationForTool maps one advertised tool to the action it performs. Tools
// that act on the session or write inside the sandbox have no operation: their
// authority is the session and the sandbox identity.
func OperationForTool(tool appv1.ToolName) (appv1.PermissionOperation, bool) {
	switch tool {
	case appv1.ToolGetResource:
		return appv1.OperationGet, true
	case appv1.ToolListResources:
		return appv1.OperationList, true
	case appv1.ToolGetEvents:
		return appv1.OperationEvents, true
	case appv1.ToolGetLogs:
		return appv1.OperationLogs, true
	case appv1.ToolRenderMember:
		return appv1.OperationRender, true
	case appv1.ToolValidateChange:
		return appv1.OperationValidate, true
	case appv1.ToolListChartVersions:
		return appv1.OperationChartVersions, true
	case appv1.ToolResourceApply:
		return appv1.OperationApply, true
	case appv1.ToolResourceDelete:
		return appv1.OperationDelete, true
	case appv1.ToolPodExec:
		return appv1.OperationExec, true
	default:
		return "", false
	}
}

// OperationForToolName is the inverse lookup used by the API and the UI.
func OperationForToolName(tool appv1.ToolName) string {
	operation, ok := OperationForTool(tool)
	if !ok {
		return ""
	}
	return string(operation)
}

// IsOperation reports whether a value names one operation the platform
// understands.
func IsOperation(operation appv1.PermissionOperation) bool {
	switch operation {
	case appv1.OperationGet, appv1.OperationList, appv1.OperationEvents,
		appv1.OperationLogs, appv1.OperationExec, appv1.OperationApply,
		appv1.OperationDelete, appv1.OperationRender, appv1.OperationValidate,
		appv1.OperationChartVersions:
		return true
	default:
		return false
	}
}

// IsReadOperation reports whether an operation only reads. Baseline grants
// carry only these, and their execution mode is irrelevant.
func IsReadOperation(operation appv1.PermissionOperation) bool {
	switch operation {
	case appv1.OperationGet, appv1.OperationList, appv1.OperationEvents,
		appv1.OperationLogs, appv1.OperationRender, appv1.OperationValidate,
		appv1.OperationChartVersions:
		return true
	default:
		return false
	}
}

// IsMutatingOperation reports whether an operation can change a member or
// execute code in it. Such an authorization needs an explicit direct execution
// mode; the sandbox and change-request paths keep their existing tools.
func IsMutatingOperation(operation appv1.PermissionOperation) bool {
	return operation == appv1.OperationApply || operation == appv1.OperationDelete || operation == appv1.OperationExec
}

// OperationOnlyOnPod reports the operations whose target is necessarily a Pod.
// Other operations work on any namespaced kind the discovery serves.
func OperationOnlyOnPod(operation appv1.PermissionOperation) bool {
	return operation == appv1.OperationLogs || operation == appv1.OperationExec
}

// ToolsForOperation names the legacy tools a grant written before operations
// existed would have used for an action. It lets an old Tools-only grant keep
// its exact meaning while new grants speak operations.
func ToolsForOperation(operation appv1.PermissionOperation) []appv1.ToolName {
	switch operation {
	case appv1.OperationGet:
		return []appv1.ToolName{appv1.ToolGetResource}
	case appv1.OperationList:
		return []appv1.ToolName{appv1.ToolListResources}
	case appv1.OperationEvents:
		return []appv1.ToolName{appv1.ToolGetEvents}
	case appv1.OperationLogs:
		return []appv1.ToolName{appv1.ToolGetLogs}
	case appv1.OperationExec:
		return []appv1.ToolName{appv1.ToolPodExec}
	case appv1.OperationApply:
		return []appv1.ToolName{appv1.ToolResourceApply}
	case appv1.OperationDelete:
		return []appv1.ToolName{appv1.ToolResourceDelete}
	case appv1.OperationRender:
		return []appv1.ToolName{appv1.ToolRenderMember}
	case appv1.OperationValidate:
		return []appv1.ToolName{appv1.ToolValidateChange}
	case appv1.OperationChartVersions:
		return []appv1.ToolName{appv1.ToolListChartVersions}
	default:
		return nil
	}
}
