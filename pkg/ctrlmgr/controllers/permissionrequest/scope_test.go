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

package permissionrequest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	scopeTenantName  = "tenant-a"
	scopeTenantUID   = "tenant-uid-a"
	scopeProjectName = "shop"
	scopeProjectUID  = "project-uid-shop"
	scopeSession     = "sess-tenant"
	scopeSessionUID  = "uid-tenant"
	scopeRequestName = "pr-tenant"
	scopeNamespace   = "space-a"
	scopeForeign     = "space-b"
)

// scopeSessionObject is a tenant or project session: it carries an explicit
// scope and no groupRef at all, which is the shape the three-level model creates.
func scopedSessionObject(kind appv1.SessionScopeKind, name, uid string, expiresIn time.Duration) *appv1.AgentSession {
	expiresAt := metav1.NewTime(time.Now().Add(expiresIn))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      scopeSession,
			Namespace: testNamespace,
			UID:       types.UID(scopeSessionUID),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: testRequester},
			Scope: &appv1.SessionScope{
				Kind: kind,
				Ref:  appv1.ScopeRef{Name: name, UID: uid},
			},
			Mode: appv1.SessionModeReadOnly,
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expiresAt},
	}
}

// scopedRequestObject is a request from the tenant session for one namespace.
func scopedRequestObject(namespaces ...string) *appv1.PermissionRequest {
	return &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name: scopeRequestName, Namespace: testNamespace, CreationTimestamp: metav1.Now(),
		},
		Spec: appv1.PermissionRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: scopeSession, UID: scopeSessionUID},
			Namespaces: namespaces,
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs},
			Reason:     "read the deployment",
			TTL:        &metav1.Duration{Duration: time.Hour},
		},
	}
}

// scopedReconciler is a reconciler whose scope facts are a fixture: the
// environment and namespace set a tenant or project scope resolves to, with no
// cluster needed.
func scopedReconciler(t *testing.T, facts ScopeFacts, objects ...client.Object) (*Reconciler, client.Client) {
	t.Helper()

	r, fakeClient := testReconciler(t, objects...)
	r.ScopeFacts = func(context.Context, *appv1.AgentSession) (ScopeFacts, error) {
		return facts, nil
	}
	return r, fakeClient
}

func reconcileScopedRequest(t *testing.T, r *Reconciler) *appv1.PermissionRequest {
	t.Helper()

	result, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: scopeRequestName},
	})
	if err != nil {
		t.Fatalf("reconcile %s: %v", scopeRequestName, err)
	}

	stored := &appv1.PermissionRequest{}
	if err := r.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: scopeRequestName,
	}, stored); err != nil {
		t.Fatalf("reading %s back: %v", scopeRequestName, err)
	}
	if result.RequeueAfter > 0 && stored.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Errorf("requeue after %v with phase %q, want a held Pending record", result.RequeueAfter, stored.Status.Phase)
	}
	return stored
}

// A tenant session carries no groupRef, and that is not a reason to hold its
// request forever: the bar comes from the tenant's environment, so a dev tenant
// needs nobody and its grant is created on the first pass.
func TestTenantRequestWithoutAGroupIsApprovedUnderItsOwnEnvironment(t *testing.T) {
	session := scopedSessionObject(appv1.SessionScopeKindTenant, scopeTenantName, scopeTenantUID, time.Hour)
	r, fakeClient := scopedReconciler(t,
		ScopeFacts{Namespaces: []string{scopeNamespace}, Environment: appv1.EnvironmentDev},
		session, scopedRequestObject(scopeNamespace))

	stored := reconcileScopedRequest(t, r)

	if stored.Status.Phase != appv1.PermissionRequestPhaseApproved {
		t.Fatalf("phase = %q, want Approved for a dev tenant with no group: %s", stored.Status.Phase, stored.Status.Message)
	}
	if stored.Status.RequiredApprovers != 0 {
		t.Errorf("requiredApprovers = %d, want dev's zero", stored.Status.RequiredApprovers)
	}
	if stored.Status.GrantRef == nil || stored.Status.GrantRef.Name != GrantName(scopeRequestName) {
		t.Fatalf("grantRef = %+v, want the authorization the approval produced", stored.Status.GrantRef)
	}

	grant := readGrant(t, fakeClient, scopeRequestName)
	if grant.Spec.GroupRef != nil {
		t.Errorf("the grant carries a groupRef %+v, and the session it was granted to has no group", grant.Spec.GroupRef)
	}
	if grant.Spec.SessionRef == nil || grant.Spec.SessionRef.UID != scopeSessionUID {
		t.Errorf("sessionRef = %+v, want the tenant session's UID", grant.Spec.SessionRef)
	}
	// An authorization has to name where its objects live. A tenant session has
	// no group cluster, so the platform's own cluster is named rather than an
	// empty string the admission rule would refuse.
	if grant.Spec.Cluster == "" {
		t.Fatal("the grant names no cluster, and an authorization without one is refused at admission")
	}
	if grant.Spec.Cluster != constants.LocalCluster {
		t.Errorf("grant cluster = %q, want the platform's own cluster %q", grant.Spec.Cluster, constants.LocalCluster)
	}
}

// A staging tenant asks for one person other than the requester, and the
// requester's own approval is not that person.
func TestTenantRequestAtStagingNeedsOneOtherApprover(t *testing.T) {
	session := scopedSessionObject(appv1.SessionScopeKindTenant, scopeTenantName, scopeTenantUID, time.Hour)
	request := scopedRequestObject(scopeNamespace)
	request.Status.Approvals = []appv1.ApprovalRecord{{User: testRequester, At: metav1.Now()}}
	r, fakeClient := scopedReconciler(t,
		ScopeFacts{Namespaces: []string{scopeNamespace}, Environment: appv1.EnvironmentStaging},
		session, request)

	pending := reconcileScopedRequest(t, r)
	if pending.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Fatalf("phase = %q, want Pending: the requester's own approval counted", pending.Status.Phase)
	}
	if pending.Status.RequiredApprovers != 1 {
		t.Errorf("requiredApprovers = %d, want staging's one", pending.Status.RequiredApprovers)
	}
	addApproval(t, fakeClient, pending, "reviewer-a")

	approved := reconcileScopedRequest(t, r)
	if approved.Status.Phase != appv1.PermissionRequestPhaseApproved {
		t.Fatalf("phase = %q, want Approved after one reviewer", approved.Status.Phase)
	}
}

// A tenant session may not reach another tenant's namespace through a temporary
// read grant. The request is ended rather than left waiting, because no later
// observation can bring a foreign namespace inside the boundary.
func TestTenantRequestCannotCrossIntoAnotherTenantsNamespace(t *testing.T) {
	session := scopedSessionObject(appv1.SessionScopeKindTenant, scopeTenantName, scopeTenantUID, time.Hour)
	r, fakeClient := scopedReconciler(t,
		ScopeFacts{Namespaces: []string{scopeNamespace}, Environment: appv1.EnvironmentDev},
		session, scopedRequestObject(scopeNamespace, scopeForeign))

	stored := reconcileScopedRequest(t, r)

	if stored.Status.Phase != appv1.PermissionRequestPhaseRejected {
		t.Fatalf("phase = %q, want Rejected for a namespace outside the tenant: %s", stored.Status.Phase, stored.Status.Message)
	}
	if !strings.Contains(stored.Status.Message, scopeForeign) {
		t.Errorf("message = %q, want it to name the namespace that is outside the scope", stored.Status.Message)
	}
	if err := fakeClient.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: GrantName(scopeRequestName),
	}, &appv1.AgentPermission{}); err == nil {
		t.Fatal("an authorization was created for a request that left its tenant")
	}
}

// A project session is bounded by its project, not by a group it does not carry.
func TestProjectRequestCannotCrossIntoAnotherProjectNamespace(t *testing.T) {
	session := scopedSessionObject(appv1.SessionScopeKindProject, scopeProjectName, scopeProjectUID, time.Hour)
	r, _ := scopedReconciler(t,
		ScopeFacts{Namespaces: []string{scopeNamespace}, Environment: appv1.EnvironmentStaging},
		session, scopedRequestObject(scopeForeign))

	stored := reconcileScopedRequest(t, r)

	if stored.Status.Phase != appv1.PermissionRequestPhaseRejected {
		t.Fatalf("phase = %q, want Rejected for a namespace outside the project: %s", stored.Status.Phase, stored.Status.Message)
	}
	if !strings.Contains(stored.Status.Message, scopeProjectName) {
		t.Errorf("message = %q, want it to name the project that bounds it", stored.Status.Message)
	}
}

// A scope whose namespace set has not been observed is not a scope that reaches
// everything: the request waits with an explicit reason and no bar is claimed.
func TestTenantRequestOverAnUnobservedScopeIsHeld(t *testing.T) {
	session := scopedSessionObject(appv1.SessionScopeKindTenant, scopeTenantName, scopeTenantUID, time.Hour)
	r, fakeClient := scopedReconciler(t,
		ScopeFacts{Namespaces: nil, Environment: appv1.EnvironmentDev},
		session, scopedRequestObject(scopeNamespace))

	result, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: scopeRequestName},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Errorf("a request over an unobserved scope was left with no requeue: %+v", result)
	}

	stored := &appv1.PermissionRequest{}
	if err := r.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: scopeRequestName,
	}, stored); err != nil {
		t.Fatalf("reading the request back: %v", err)
	}
	if stored.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Errorf("phase = %q, want Pending while the scope is unobserved", stored.Status.Phase)
	}
	if stored.Status.RequiredApprovers != 0 {
		t.Errorf("requiredApprovers = %d, want nothing claimed while the scope is unobserved", stored.Status.RequiredApprovers)
	}
	if err := fakeClient.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: GrantName(scopeRequestName),
	}, &appv1.AgentPermission{}); err == nil {
		t.Error("an authorization was created for a request whose boundary is unknown")
	}
}

// A scope that cannot be read at all leaves the record waiting rather than
// approving it: a read failure is never converted into a wider grant.
func TestUnreadableScopeHoldsTheRequest(t *testing.T) {
	session := scopedSessionObject(appv1.SessionScopeKindProject, scopeProjectName, scopeProjectUID, time.Hour)

	r, fakeClient := testReconciler(t, session, scopedRequestObject(scopeNamespace))
	r.ScopeFacts = func(context.Context, *appv1.AgentSession) (ScopeFacts, error) {
		return ScopeFacts{}, fmt.Errorf("the project's namespaces could not be listed")
	}

	result, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: scopeRequestName},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Errorf("a request whose scope could not be read was left with no requeue: %+v", result)
	}

	stored := &appv1.PermissionRequest{}
	if err := r.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: scopeRequestName,
	}, stored); err != nil {
		t.Fatalf("reading the request back: %v", err)
	}
	if stored.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Errorf("phase = %q, want Pending: a read failure is not a decision", stored.Status.Phase)
	}
	if stored.Status.GrantRef != nil {
		t.Errorf("grantRef = %+v, want none for a request over an unreadable scope", stored.Status.GrantRef)
	}
	if err := fakeClient.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: GrantName(scopeRequestName),
	}, &appv1.AgentPermission{}); err == nil {
		t.Error("an authorization was created for a request whose scope could not be read")
	}
}

// A group baseline names a group UID; a tenant session has none. Two empty UIDs
// must not read as the same group, or every group baseline would apply to every
// tenant session.
func TestGroupBaselineDoesNotCoverTenantSession(t *testing.T) {
	session := scopedSessionObject(appv1.SessionScopeKindTenant, scopeTenantName, scopeTenantUID, time.Hour)
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline-of-no-group", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  testCluster,
			GroupRef: &appv1.GroupRef{Name: "", UID: "", Cluster: testCluster, Namespace: testNamespace},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
	r, _ := scopedReconciler(t,
		ScopeFacts{Namespaces: []string{scopeNamespace}, Environment: appv1.EnvironmentProd},
		session, baseline, scopedRequestObject(scopeNamespace))

	reconcileScopedRequest(t, r)

	if inForceFor(baseline, session) {
		t.Fatal("a group baseline with no group UID was read as in force for a tenant session")
	}
}

// A request under a group scope still behaves as before: the group's observed
// environment is the bar, and an unobserved group holds the record.
func TestGroupScopeStillReadsTheGroupsEnvironment(t *testing.T) {
	request := testRequestObject("pr-1")
	r, _ := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(time.Hour), request)

	// A scope-aware reconciler must not change the legacy group path: the
	// fixture would answer dev, and the group's own environment has to win.
	r.ScopeFacts = func(context.Context, *appv1.AgentSession) (ScopeFacts, error) {
		return ScopeFacts{Namespaces: []string{testNamespace}, Environment: appv1.EnvironmentDev}, nil
	}

	stored := reconcileRequest(t, r, "pr-1")
	if stored.Status.Requester != testRequester {
		t.Errorf("requester = %q, want %q", stored.Status.Requester, testRequester)
	}
	if stored.Status.RequiredApprovers != 2 {
		t.Errorf("requiredApprovers = %d, want the group's production two", stored.Status.RequiredApprovers)
	}
}
