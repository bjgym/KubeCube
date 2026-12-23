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

package modification

import (
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestDecideApprovalPriority(t *testing.T) {
	target := ApprovalTarget{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "web", Name: "frontend", UID: "uid-frontend"}
	payment := ApprovalTarget{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "web", Name: "payment", UID: "uid-payment"}
	operation := appv1.ApprovalOperationScale

	t.Run("kind auto with a resource manual exception", func(t *testing.T) {
		constraints := ApprovalConstraints{Session: &appv1.SessionApproval{
			KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
			ResourceRules: []appv1.ResourceApprovalRule{{
				UID: "uid-payment", Kind: "Deployment", Namespace: "web", Name: "payment", Action: appv1.ApprovalActionManual,
			}},
		}}
		if got := DecideApproval(constraints, target, operation); got.Action != appv1.ApprovalActionAuto {
			t.Errorf("frontend = %s, want Auto", got.Action)
		}
		if got := DecideApproval(constraints, payment, operation); got.Action != appv1.ApprovalActionManual {
			t.Errorf("payment = %s, want Manual", got.Action)
		}
	})

	t.Run("a resource deny is never overridden", func(t *testing.T) {
		constraints := ApprovalConstraints{Session: &appv1.SessionApproval{
			KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
			ResourceRules: []appv1.ResourceApprovalRule{{
				UID: "uid-payment", Kind: "Deployment", Action: appv1.ApprovalActionDeny,
			}},
		}}
		if got := DecideApproval(constraints, payment, operation); got.Action != appv1.ApprovalActionDeny {
			t.Errorf("payment = %s, want Deny", got.Action)
		}
	})

	t.Run("a group deny ceiling wins over session auto", func(t *testing.T) {
		constraints := ApprovalConstraints{
			GroupLimits: []appv1.OperationLimit{{Operation: appv1.ApprovalOperationDelete, Action: appv1.ApprovalActionDeny}},
			Session: &appv1.SessionApproval{
				KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
			},
		}
		if got := DecideApproval(constraints, target, appv1.ApprovalOperationDelete); got.Action != appv1.ApprovalActionDeny {
			t.Errorf("delete = %s, want Deny", got.Action)
		}
		if got := DecideApproval(constraints, target, operation); got.Action != appv1.ApprovalActionAuto {
			t.Errorf("scale = %s, want Auto", got.Action)
		}
	})

	t.Run("a group change ceiling cannot be lowered by session auto", func(t *testing.T) {
		constraints := ApprovalConstraints{
			GroupLimits: []appv1.OperationLimit{{Operation: appv1.ApprovalOperationScale, Action: appv1.ApprovalActionChangeRequest}},
			Session: &appv1.SessionApproval{
				KindRules: []appv1.KindApprovalRule{{Kind: "Deployment", Action: appv1.ApprovalActionAuto}},
			},
		}
		if got := DecideApproval(constraints, target, operation); got.Action != appv1.ApprovalActionChangeRequest {
			t.Errorf("scale = %s, want ChangeRequest", got.Action)
		}
	})

	t.Run("operation-specific rule is more specific than the bare kind rule", func(t *testing.T) {
		constraints := ApprovalConstraints{Session: &appv1.SessionApproval{
			KindRules: []appv1.KindApprovalRule{
				{Kind: "Deployment", Action: appv1.ApprovalActionAuto},
				{Kind: "Deployment", Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationSetImage}, Action: appv1.ApprovalActionManual},
			},
		}}
		if got := DecideApproval(constraints, target, appv1.ApprovalOperationSetImage); got.Action != appv1.ApprovalActionManual {
			t.Errorf("set_image = %s, want Manual", got.Action)
		}
		if got := DecideApproval(constraints, target, operation); got.Action != appv1.ApprovalActionAuto {
			t.Errorf("scale = %s, want Auto", got.Action)
		}
	})

	t.Run("default is manual when nothing matches", func(t *testing.T) {
		if got := DecideApproval(ApprovalConstraints{}, target, operation); got.Action != appv1.ApprovalActionManual {
			t.Errorf("default = %s, want Manual", got.Action)
		}
	})
}
