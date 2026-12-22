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

package agentpermission

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	otherNamespace = "demo-space2"
	otherSession   = "sess-other"
	otherSessionID = "uid-other"
)

// manualGrant is one hand-written authorization, which is what a console user and
// an approved request both produce.
func manualGrant(name, sessionUID, namespace string, tools []appv1.ToolName, labels map[string]string) *appv1.AgentPermission {
	return &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    testCluster,
			SessionRef: &appv1.ObjectRef{Namespace: namespace, Name: testSession, UID: sessionUID},
			Namespaces: []string{namespace},
			Target: appv1.PermissionTarget{
				Kinds:       []string{"apps/v1/Deployment"},
				MatchLabels: labels,
			},
			Tools:  tools,
			Effect: appv1.PermissionEffectAllow,
			Source: appv1.PermissionSourceManual,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
}

func readGrant(t *testing.T, c client.Client, namespace, name string) *appv1.AgentPermission {
	t.Helper()
	grant := &appv1.AgentPermission{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: name}, grant); err != nil {
		t.Fatalf("reading %s/%s: %v", namespace, name, err)
	}
	return grant
}

// A wider authorization covers a narrower one, and the mark says which one to
// remove to make the narrower one matter again.
func TestWiderGrantAbsorbsTheNarrowerOne(t *testing.T) {
	narrow := manualGrant("perm-narrow", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource}, map[string]string{"app": "shop-web"})
	wide := manualGrant("perm-wide", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs, appv1.ToolRenderMember}, nil)

	r, fakeClient := newReconciler(t, narrow, wide)
	mustReconcile(t, r, "perm-wide")

	narrowStored := readGrant(t, fakeClient, testNamespace, "perm-narrow")
	if narrowStored.Status.AbsorbedBy != "perm-wide" {
		t.Errorf("the narrow grant's absorbedBy = %q, want perm-wide", narrowStored.Status.AbsorbedBy)
	}
	wideStored := readGrant(t, fakeClient, testNamespace, "perm-wide")
	if wideStored.Status.AbsorbedCount != 1 {
		t.Errorf("the wide grant's absorbedCount = %d, want 1", wideStored.Status.AbsorbedCount)
	}
	if wideStored.Status.AbsorbedBy != "" {
		t.Errorf("the wide grant was absorbed by %q", wideStored.Status.AbsorbedBy)
	}
}

// Removing the wider authorization puts the narrower one back in the active list:
// the marks are recomputed from the set rather than accumulated.
func TestDeletingTheWiderGrantClearsTheMark(t *testing.T) {
	narrow := manualGrant("perm-narrow", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource}, nil)
	wide := manualGrant("perm-wide", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs}, nil)

	r, fakeClient := newReconciler(t, narrow, wide)
	mustReconcile(t, r, "perm-wide")
	if readGrant(t, fakeClient, testNamespace, "perm-narrow").Status.AbsorbedBy != "perm-wide" {
		t.Fatal("the narrow grant was not marked as covered before the parent was removed")
	}

	if err := fakeClient.Delete(context.Background(), wide); err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("deleting the wide grant: %v", err)
	}
	mustReconcile(t, r, "perm-wide")

	narrowStored := readGrant(t, fakeClient, testNamespace, "perm-narrow")
	if narrowStored.Status.AbsorbedBy != "" {
		t.Errorf("the narrow grant is still marked as covered by %q after its parent went away", narrowStored.Status.AbsorbedBy)
	}
	if narrowStored.Status.AbsorbedCount != 0 {
		t.Errorf("the narrow grant covers %d authorizations after its parent went away", narrowStored.Status.AbsorbedCount)
	}
}

// Only an Allow absorbs. A Deny is a refusal somebody wrote deliberately, and
// hiding it behind a wider Allow would hide the one rule that took something away.
func TestDenyIsNotAbsorbed(t *testing.T) {
	deny := manualGrant("perm-deny", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource}, nil)
	deny.Spec.Effect = appv1.PermissionEffectDeny
	wide := manualGrant("perm-wide", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs}, nil)

	r, fakeClient := newReconciler(t, deny, wide)
	mustReconcile(t, r, "perm-wide")

	if stored := readGrant(t, fakeClient, testNamespace, "perm-deny"); stored.Status.AbsorbedBy != "" {
		t.Errorf("a deny was absorbed by %q", stored.Status.AbsorbedBy)
	}
	if stored := readGrant(t, fakeClient, testNamespace, "perm-wide"); stored.Status.AbsorbedCount != 0 {
		t.Errorf("an allow absorbed %d denials, and a denial is not a narrower grant", stored.Status.AbsorbedCount)
	}
}

// Absorption is a view of one session's authorizations; another session's wider
// authorization does not fold this session's list.
func TestAbsorptionDoesNotCrossSessions(t *testing.T) {
	narrow := manualGrant("perm-narrow", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource}, nil)
	foreign := manualGrant("perm-foreign", otherSessionID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs}, nil)
	foreign.Spec.SessionRef.Name = otherSession

	r, fakeClient := newReconciler(t, narrow, foreign)
	mustReconcile(t, r, "perm-foreign")

	if stored := readGrant(t, fakeClient, testNamespace, "perm-narrow"); stored.Status.AbsorbedBy != "" {
		t.Errorf("another session's authorization absorbed this one: %q", stored.Status.AbsorbedBy)
	}
}

// The baseline is a group's, and it takes no part in the session-level absorption
// relation: it never absorbs a session's grant and is never absorbed.
func TestBaselineIsNotPartOfAbsorption(t *testing.T) {
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{
			Name: BaselineName(testGroupName), Namespace: testNamespace,
			Labels: map[string]string{BaselineLabel: "true"},
		},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  testCluster,
			GroupRef: &appv1.GroupRef{Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
	narrow := manualGrant("perm-narrow", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource}, nil)

	r, fakeClient := newReconciler(t, baseline, narrow)
	mustReconcile(t, r, "perm-narrow")

	if stored := readGrant(t, fakeClient, testNamespace, "perm-narrow"); stored.Status.AbsorbedBy != "" {
		t.Errorf("the baseline absorbed a session grant: %q", stored.Status.AbsorbedBy)
	}
	if stored := readGrant(t, fakeClient, testNamespace, BaselineName(testGroupName)); stored.Status.AbsorbedCount != 0 {
		t.Errorf("the baseline reports covering %d grants, and it is not part of the relation", stored.Status.AbsorbedCount)
	}
}

// An expired authorization is not in force, so it neither absorbs nor is absorbed.
func TestExpiredGrantsAreNotPartOfAbsorption(t *testing.T) {
	narrow := manualGrant("perm-narrow", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource}, nil)
	expired := manualGrant("perm-expired", testGroupUID, testNamespace,
		[]appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs}, nil)
	expired.Status.Phase = appv1.PermissionPhaseExpired

	r, fakeClient := newReconciler(t, narrow, expired)
	mustReconcile(t, r, "perm-expired")

	if stored := readGrant(t, fakeClient, testNamespace, "perm-narrow"); stored.Status.AbsorbedBy != "" {
		t.Errorf("an expired authorization absorbed a live one: %q", stored.Status.AbsorbedBy)
	}
}
