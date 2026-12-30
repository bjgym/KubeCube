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

func TestNormalizeOperationSplitsCreationFromModification(t *testing.T) {
	cases := []struct {
		written string
		want    appv1.ApprovalOperation
	}{
		{"request_create_deployment", appv1.ApprovalOperationCreate},
		{"patch", appv1.ApprovalOperationUpdate},
		{"update", appv1.ApprovalOperationUpdate},
		{"request_scale_workload", appv1.ApprovalOperationScale},
		{"resource_apply", appv1.ApprovalOperationApply},
		{"apply", appv1.ApprovalOperationApply},
	}
	for _, tc := range cases {
		if got := NormalizeOperation(tc.written); got != string(tc.want) {
			t.Errorf("NormalizeOperation(%q) = %q, want %q", tc.written, got, tc.want)
		}
	}
	if got := ResolveApplyOperation(appv1.ApprovalOperationApply, false); got != appv1.ApprovalOperationCreate {
		t.Errorf("a generic apply on a missing target = %q, want create", got)
	}
	if got := ResolveApplyOperation(appv1.ApprovalOperationApply, true); got != appv1.ApprovalOperationUpdate {
		t.Errorf("a generic apply on an existing target = %q, want update", got)
	}
	if got := ResolveApplyOperation(appv1.ApprovalOperationDelete, true); got != appv1.ApprovalOperationDelete {
		t.Errorf("a non-apply operation was rewritten to %q", got)
	}
}

func TestCreateAndUpdateRulesDoNotCrossMatch(t *testing.T) {
	cases := []struct {
		name    string
		rule    appv1.ApprovalOperation
		actual  appv1.ApprovalOperation
		matches bool
	}{
		{"create rule, create write", appv1.ApprovalOperationCreate, appv1.ApprovalOperationCreate, true},
		{"create rule, update write", appv1.ApprovalOperationCreate, appv1.ApprovalOperationUpdate, false},
		{"update rule, create write", appv1.ApprovalOperationUpdate, appv1.ApprovalOperationCreate, false},
		{"update rule, update write", appv1.ApprovalOperationUpdate, appv1.ApprovalOperationUpdate, true},
		// The legacy generic rule still covers both directions of the split, so
		// an existing policy is not narrowed by it.
		{"apply rule, create write", appv1.ApprovalOperationApply, appv1.ApprovalOperationCreate, true},
		{"apply rule, update write", appv1.ApprovalOperationApply, appv1.ApprovalOperationUpdate, true},
		// An unresolved apply is not auto-approved by a single narrow rule.
		{"create rule, unresolved apply", appv1.ApprovalOperationCreate, appv1.ApprovalOperationApply, false},
		{"update rule, unresolved apply", appv1.ApprovalOperationUpdate, appv1.ApprovalOperationApply, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := operationMatchesOperation(tc.rule, tc.actual); got != tc.matches {
				t.Fatalf("rule %q against %q = %v, want %v", tc.rule, tc.actual, got, tc.matches)
			}
		})
	}
}

func TestCreationAndModificationRulesDecideIndependently(t *testing.T) {
	// A rule for one object's creation must not approve another object's
	// modification, and the reverse; a Service is a resource the request tools
	// cannot target at all, so its rules can only come from a direct apply.
	service := ApprovalTarget{APIVersion: "v1", Kind: "Service", Namespace: "web", Name: "api", UID: "uid-api"}
	constraints := ApprovalConstraints{Session: &appv1.SessionApproval{
		ResourceRules: []appv1.ResourceApprovalRule{
			{UID: "uid-api", Kind: "Service", Action: appv1.ApprovalActionAuto, Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationCreate}},
		},
	}}
	if got := DecideApproval(constraints, service, appv1.ApprovalOperationCreate); got.Action != appv1.ApprovalActionAuto {
		t.Errorf("Service create = %s, want Auto", got.Action)
	}
	if got := DecideApproval(constraints, service, appv1.ApprovalOperationUpdate); got.Action != appv1.ApprovalActionManual {
		t.Errorf("Service update = %s, want Manual from the default", got.Action)
	}

	// A custom resource follows the same rule shape, keyed by its group/kind.
	customResource := ApprovalTarget{APIVersion: "example.io/v1", Kind: "Widget", Namespace: "web", Name: "w1", UID: "uid-w1"}
	updatesOnly := ApprovalConstraints{Session: &appv1.SessionApproval{
		KindRules: []appv1.KindApprovalRule{
			{Kind: "example.io/v1/Widget", Action: appv1.ApprovalActionAuto, Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationUpdate}},
		},
	}}
	if got := DecideApproval(updatesOnly, customResource, appv1.ApprovalOperationUpdate); got.Action != appv1.ApprovalActionAuto {
		t.Errorf("custom resource update = %s, want Auto", got.Action)
	}
	if got := DecideApproval(updatesOnly, customResource, appv1.ApprovalOperationCreate); got.Action != appv1.ApprovalActionManual {
		t.Errorf("custom resource create = %s, want Manual from the default", got.Action)
	}
}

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

	t.Run("a deny cannot become an approval request", func(t *testing.T) {
		for _, force := range []appv1.ApprovalAction{appv1.ApprovalActionManual, appv1.ApprovalActionChangeRequest} {
			c := ApprovalConstraints{
				GroupLimits: []appv1.OperationLimit{{Operation: operation, Action: force}},
				Session: &appv1.SessionApproval{
					DefaultAction: appv1.ApprovalActionDeny,
					ResourceRules: []appv1.ResourceApprovalRule{{UID: payment.UID, Kind: payment.Kind, Action: appv1.ApprovalActionDeny}},
				},
			}
			for _, resource := range []ApprovalTarget{payment, target} {
				if got := DecideApproval(c, resource, operation); got.Action != appv1.ApprovalActionDeny || (resource.UID == payment.UID && got.Rule == nil) {
					t.Errorf("%s under %s: expected deny with original source, got %+v", resource.Name, force, got)
				}
			}
			c.Session.KindRules = []appv1.KindApprovalRule{{Kind: target.Kind, Action: appv1.ApprovalActionAuto}}
			if got := DecideApproval(c, target, operation); got.Action != appv1.ApprovalActionManual {
				t.Errorf("auto exception under %s: got %+v", force, got)
			}
			c.GroupLimits = nil
			c.ForceManual = true
			if got := DecideApproval(c, payment, operation); got.Action != appv1.ApprovalActionDeny {
				t.Errorf("forced manual overrode resource deny: %+v", got)
			}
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
		if got := DecideApproval(constraints, target, operation); got.Action != appv1.ApprovalActionManual {
			t.Errorf("scale = %s, want Manual", got.Action)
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
