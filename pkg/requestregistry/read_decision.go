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

package requestregistry

import (
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	ownerCondition = "OwnerConsent"
	ownerApproved  = "OwnerApproved"
	ownerEscalated = "OwnerRequestedReview"
)

// RecordReadConsent fixes the route before a grant can be issued. A legacy
// reviewer vote cannot be carried into a newly authorized decision.
func RecordReadConsent(request *appv1.PermissionRequest, owner string, escalate bool, now metav1.Time) {
	status := &request.Status
	status.Requester = owner
	status.RequiredApprovers = 1
	status.Approvals = nil
	reason := ownerApproved
	if escalate {
		reason = ownerEscalated
		status.Message = "The owner requested review by a target administrator."
	} else {
		status.Approvals = []appv1.ApprovalRecord{{User: owner, At: now}}
		status.Message = "The owner approved this session's temporary read access."
	}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type: ownerCondition, Status: metav1.ConditionTrue, Reason: reason,
		Message: status.Message, ObservedGeneration: request.Generation, LastTransitionTime: now,
	})
}

func ownerDecision(request *appv1.PermissionRequest) string {
	c := meta.FindStatusCondition(request.Status.Conditions, ownerCondition)
	if c == nil || c.Status != metav1.ConditionTrue || c.ObservedGeneration != request.Generation || request.Status.Requester == "" {
		return ""
	}
	return c.Reason
}

func ReadEscalated(request *appv1.PermissionRequest) bool {
	return ownerDecision(request) == ownerEscalated
}

// ReadApproved requires the consent and the single vote to agree with the
// current session. Escalation itself never grants access.
func ReadApproved(request *appv1.PermissionRequest, owner string) bool {
	if owner == "" || request.Status.Requester != owner || len(request.Status.Approvals) != 1 {
		return false
	}
	who := request.Status.Approvals[0].User
	switch ownerDecision(request) {
	case ownerApproved:
		return who == owner
	case ownerEscalated:
		return who != "" && who != owner
	}
	return false
}
