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

import "github.com/gin-gonic/gin"

// AddApprovalApisTo registers the three approval objects and their policies.
// It is the one registration function the handler keeps: permission requests,
// modification requests and change requests are separate ledgers, but they
// share a namespace-grain refusal and a route table so no entry can be added
// on one surface and forgotten on another.
//
// The caller passes the API root group (the one mounted at constants.ApiPathRoot).
func AddApprovalApisTo(r *gin.RouterGroup, h *Handler) {
	// Permission requests are what a session submits and a person decides. The
	// decision is a ledger entry: the controller advances the phase.
	requests := r.Group("", grainUnsupported("permission requests and approvals"))
	requests.GET("/permissionrequests", h.listPermissionRequests)
	requests.GET("/permissionrequests/:namespace/:name", h.getPermissionRequest)
	requests.GET("/permissionrequests/:namespace/:name/resolved", h.resolvePermissionRequest)
	requests.POST("/permissionrequests/:namespace/:name/approve", h.approvePermissionRequest)
	requests.POST("/permissionrequests/:namespace/:name/reject", h.rejectPermissionRequest)

	// Modification requests: a separate ledger and execution path from the
	// authorization pipeline. The final human approval performs the single
	// member write as the executor; there is no execute/land endpoint.
	modifications := r.Group("", grainUnsupported("modification requests and approvals"))
	modifications.GET("/modificationrequests", h.listModificationRequests)
	modifications.GET("/modificationrequests/:namespace/:name", h.getModificationRequest)
	modifications.GET("/modificationrequests/:namespace/:name/technical", h.getModificationRequestTechnical)
	modifications.POST("/modificationrequests/:namespace/:name/consent", h.consentModificationRequest)
	modifications.POST("/modificationrequests/:namespace/:name/approve", h.approveModificationRequest)
	modifications.POST("/modificationrequests/:namespace/:name/reject", h.rejectModificationRequest)
	modifications.POST("/modificationrequests/:namespace/:name/cancel", h.cancelModificationRequest)
	modifications.GET("/modificationapprovalpolicies", h.listModificationPolicies)
	modifications.POST("/modificationapprovalpolicies", h.createModificationPolicy)
	modifications.PUT("/modificationapprovalpolicies/:name", h.updateModificationPolicy)
	modifications.DELETE("/modificationapprovalpolicies/:name", h.deleteModificationPolicy)

	// Change requests land through the channel that already owns those objects;
	// the surface is registered beside the other two ledgers.
	AddChangeRequestHumanApisTo(r.Group("", grainUnsupported("change requests")), h)

	// The platform change-approval singleton is the only threshold a platform
	// administrator edits directly. It governs change requests only.
	policies := r.Group("", grainUnsupported("change approval policies"))
	policies.GET("/changeapprovalpolicies", h.listChangeApprovalPolicies)
	policies.GET("/changeapprovalpolicies/:name", h.getChangeApprovalPolicy)
	policies.PUT("/changeapprovalpolicies/:name", h.putChangeApprovalPolicy)
	policies.DELETE("/changeapprovalpolicies/:name", h.deleteChangeApprovalPolicy)
	// Singular aliases for the singleton keep the console's policy page simple
	// while the collection-shaped path stays available for list-style clients.
	policies.GET("/changeapprovalpolicy", h.getChangeApprovalPolicy)
	policies.PUT("/changeapprovalpolicy", h.putChangeApprovalPolicy)
	policies.DELETE("/changeapprovalpolicy", h.deleteChangeApprovalPolicy)
}
