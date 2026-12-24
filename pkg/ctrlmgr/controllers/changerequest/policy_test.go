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

package changerequest

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// The platform ChangeApprovalPolicy sets the quorum for a change request, and
// the request freezes that basis in an ApprovalSnapshot. Editing the policy
// later must not move the bar for the request already under review.
func TestChangeApprovalPolicySetsAndFreezesQuorum(t *testing.T) {
	policy := &appv1.ChangeApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName, UID: "policy-uid"},
		Spec: appv1.ChangeApprovalPolicySpec{RequiredApprovers: map[appv1.Environment]int{
			appv1.EnvironmentProd: 3,
		}},
	}
	change := newChange()
	r, fakeClient := newReconciler(t, newGroup(appv1.EnvironmentProd), policy, changeSession(), change)

	mustReconcile(t, r, testChange)
	got := readChange(t, fakeClient)
	if got.Status.RequiredApprovers != 3 {
		t.Fatalf("requiredApprovers = %d, want the policy's 3", got.Status.RequiredApprovers)
	}
	if got.Status.ApprovalSnapshot == nil || got.Status.ApprovalSnapshot.RequiredApprovers != 3 ||
		got.Status.ApprovalSnapshot.PolicyRef == nil || got.Status.ApprovalSnapshot.PolicyRef.Name != appv1.ChangeApprovalPolicyName {
		t.Fatalf("approvalSnapshot = %+v, want the frozen three-approver policy basis", got.Status.ApprovalSnapshot)
	}

	approve(t, fakeClient, readChange(t, fakeClient), "reviewer-a")
	approve(t, fakeClient, readChange(t, fakeClient), "reviewer-b")
	mustReconcile(t, r, testChange)
	if got := readChange(t, fakeClient); got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Fatalf("phase = %q with two of three approvals, want Pending", got.Status.Phase)
	}

	stored := &appv1.ChangeApprovalPolicy{}
	if err := fakeClient.Get(context.Background(), types.NamespacedName{
		Namespace: env.CubeNamespace(), Name: appv1.ChangeApprovalPolicyName,
	}, stored); err != nil {
		t.Fatalf("cannot read the policy: %v", err)
	}
	stored.Spec.RequiredApprovers[appv1.EnvironmentProd] = 1
	if err := fakeClient.Update(context.Background(), stored); err != nil {
		t.Fatalf("cannot tighten the policy: %v", err)
	}

	mustReconcile(t, r, testChange)
	got = readChange(t, fakeClient)
	if got.Status.ApprovalSnapshot == nil || got.Status.ApprovalSnapshot.RequiredApprovers != 3 {
		t.Fatalf("the snapshot moved after the policy changed: %+v", got.Status.ApprovalSnapshot)
	}
	if got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Fatalf("phase = %q, want the frozen quorum to still need three", got.Status.Phase)
	}

	approve(t, fakeClient, got, "reviewer-c")
	mustReconcile(t, r, testChange)
	if got := readChange(t, fakeClient); got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q with three distinct approvals, want Accepted", got.Status.Phase)
	}
}

// A tenant or project session can propose a change without a group. The
// controller reads the validated environment from the request, and the
// evidence checks are re-validated at acceptance so a later tamper is refused.
func TestNoGroupChangeUsesSpecEnvironmentAndRechecksEvidence(t *testing.T) {
	change := newChange()
	change.Spec.GroupRef = appv1.GroupRef{}
	change.Spec.Source = appv1.ChangeSourceManual
	change.Spec.Environment = appv1.EnvironmentDev
	change.Spec.ChangeSet = appv1.ChangeSet{}
	change.Spec.Targets = []appv1.ChangeTarget{{
		Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "web",
	}}
	change.Spec.Evidence = appv1.Evidence{
		Source: appv1.ChangeSourceManual,
		Digest: "sha256:content",
		Checks: []appv1.EvidenceCheck{{Name: "review", Result: appv1.EvidencePassed}},
	}
	change.Status.RequiredApprovers = 0

	r, fakeClient := newReconciler(t, changeSession(), change)
	mustReconcile(t, r, testChange)
	if got := readChange(t, fakeClient); got.Status.Phase != appv1.ChangeRequestPhaseAccepted {
		t.Fatalf("phase = %q, want Accepted for a validated no-group development change: %v", got.Status.Phase, got.Status.Conditions)
	}

	tampered := newChange()
	tampered.Name = "cr-tampered"
	tampered.Spec.GroupRef = appv1.GroupRef{}
	tampered.Spec.Source = appv1.ChangeSourceManual
	tampered.Spec.Environment = appv1.EnvironmentDev
	tampered.Spec.ChangeSet = appv1.ChangeSet{}
	tampered.Spec.Targets = []appv1.ChangeTarget{{
		Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "web",
	}}
	tampered.Spec.Evidence = appv1.Evidence{
		Source: appv1.ChangeSourceManual,
		Digest: "sha256:content",
		Checks: []appv1.EvidenceCheck{{Name: "review", Result: appv1.EvidenceFailed}},
	}
	tampered.Status.RequiredApprovers = 0

	r2, fakeClient2 := newReconciler(t, changeSession(), tampered)
	mustReconcile(t, r2, "cr-tampered")
	if got := readChangeByName(t, fakeClient2, "cr-tampered"); got.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Fatalf("phase = %q, want Pending when an evidence check fails", got.Status.Phase)
	}
}

func readChangeByName(t *testing.T, c client.Client, name string) *appv1.ChangeRequest {
	t.Helper()
	change := &appv1.ChangeRequest{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: name}, change); err != nil {
		t.Fatalf("cannot read the change request %s: %v", name, err)
	}
	return change
}
