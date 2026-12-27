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
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	testNamespace = "demo-space1"
	testCluster   = "member-a"
	testGroup     = "shop-web"
	testGroupUID  = "group-uid-1"
	testSession   = "sess-1"
	testSessionID = "uid-1"
	testRequester = "alice"
)

func testReconciler(t *testing.T, objects ...client.Object) (*Reconciler, client.Client) {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("building the scheme: %v", err)
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objects...).
		WithStatusSubresource(&appv1.PermissionRequest{}, &appv1.AgentPermission{}, &appv1.AgentSession{}, &appv1.ResourceGroup{}).
		Build()

	return &Reconciler{Client: fakeClient}, fakeClient
}

func testGroupObject(environment appv1.Environment) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name: testGroup, Namespace: testNamespace, UID: types.UID(testGroupUID),
		},
		Spec: appv1.ResourceGroupSpec{Cluster: testCluster},
		Status: appv1.ResourceGroupStatus{
			GroupUID: testGroupUID, Environment: environment,
		},
	}
}

func testSessionObject(expiresIn time.Duration) *appv1.AgentSession {
	expiresAt := metav1.NewTime(time.Now().Add(expiresIn))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name: testSession, Namespace: testNamespace, UID: types.UID(testSessionID),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: testRequester},
			GroupRef: appv1.GroupRef{
				Name: testGroup, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace,
			},
			Mode: appv1.SessionModeReadOnly,
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expiresAt},
	}
}

func testRequestObject(name string) *appv1.PermissionRequest {
	return &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNamespace, CreationTimestamp: metav1.Now(),
		},
		Spec: appv1.PermissionRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: testSession, UID: testSessionID},
			Namespaces: []string{testNamespace},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs},
			Reason:     "read the deployment",
			TTL:        &metav1.Duration{Duration: time.Hour},
		},
	}
}

func reconcileRequest(t *testing.T, r *Reconciler, name string) *appv1.PermissionRequest {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: name},
	}); err != nil {
		t.Fatalf("reconcile %s: %v", name, err)
	}
	stored := &appv1.PermissionRequest{}
	if err := r.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: name}, stored); err != nil {
		t.Fatalf("reading %s back: %v", name, err)
	}
	return stored
}

func readGrant(t *testing.T, c client.Client, requestName string) *appv1.AgentPermission {
	t.Helper()
	grant := &appv1.AgentPermission{}
	if err := c.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: GrantName(requestName),
	}, grant); err != nil {
		t.Fatalf("reading the grant of %s: %v", requestName, err)
	}
	return grant
}

// A request under review carries who asked and how many people the environment
// asks for, so a reviewer reads the bar on the object rather than guessing it.
func TestPendingRequestCarriesItsIdentityAndBar(t *testing.T) {
	r, _ := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(time.Hour), testRequestObject("pr-1"))

	stored := reconcileRequest(t, r, "pr-1")

	if stored.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Errorf("phase = %q, want Pending", stored.Status.Phase)
	}
	if stored.Status.Requester != testRequester {
		t.Errorf("requester = %q, want %q", stored.Status.Requester, testRequester)
	}
	if stored.Status.RequiredApprovers != 2 {
		t.Errorf("requiredApprovers = %d, want production's two", stored.Status.RequiredApprovers)
	}
}

// Production asks for two people, and the requester's own approval is not one of
// them: the second reviewer is what makes the authorization exist.
func TestProductionNeedsTwoDistinctApprovers(t *testing.T) {
	request := testRequestObject("pr-2")
	request.Status.Requester = testRequester
	request.Status.Approvals = []appv1.ApprovalRecord{
		{User: testRequester, At: metav1.Now()},
		{User: "reviewer-a", At: metav1.Now()},
	}
	r, fakeClient := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(time.Hour), request)

	stillPending := reconcileRequest(t, r, "pr-2")
	if stillPending.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Fatalf("phase = %q, want Pending: the requester's own approval counted", stillPending.Status.Phase)
	}
	if err := fakeClient.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: GrantName("pr-2"),
	}, &appv1.AgentPermission{}); err == nil {
		t.Fatal("an authorization was created before the bar was met")
	}

	// A second person other than the requester is what tips it.
	addApproval(t, fakeClient, stillPending, "reviewer-b")

	approved := reconcileRequest(t, r, "pr-2")
	if approved.Status.Phase != appv1.PermissionRequestPhaseApproved {
		t.Fatalf("phase = %q, want Approved after two distinct approvers", approved.Status.Phase)
	}
	if approved.Status.GrantRef == nil || approved.Status.GrantRef.Name != GrantName("pr-2") {
		t.Fatalf("grantRef = %+v, want the authorization the approval produced", approved.Status.GrantRef)
	}
	// The UID is written by the API server, which a fake client does not pretend
	// to be; what this pass owes the record is the name and namespace.
	if approved.Status.GrantRef.Namespace != testNamespace {
		t.Errorf("grantRef namespace = %q, want %q", approved.Status.GrantRef.Namespace, testNamespace)
	}
}

// addApproval records one more approval on the latest version of a request, the
// way the human API does.
func addApproval(t *testing.T, c client.Client, request *appv1.PermissionRequest, user string) {
	t.Helper()
	latest := &appv1.PermissionRequest{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(request), latest); err != nil {
		t.Fatalf("reading the request to approve: %v", err)
	}
	latest.Status.Approvals = append(latest.Status.Approvals, appv1.ApprovalRecord{User: user, At: metav1.Now()})
	if err := c.Status().Update(context.Background(), latest); err != nil {
		t.Fatalf("recording the approval: %v", err)
	}
}

// Staging needs one approver, and that person may not be the requester.
func TestStagingNeedsOneApproverOtherThanTheRequester(t *testing.T) {
	request := testRequestObject("pr-3")
	request.Status.Requester = testRequester
	request.Status.Approvals = []appv1.ApprovalRecord{{User: testRequester, At: metav1.Now()}}
	r, fakeClient := testReconciler(t, testGroupObject(appv1.EnvironmentStaging), testSessionObject(time.Hour), request)

	pending := reconcileRequest(t, r, "pr-3")
	if pending.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Errorf("phase = %q, want Pending", pending.Status.Phase)
	}

	addApproval(t, fakeClient, pending, "reviewer-a")

	if stored := reconcileRequest(t, r, "pr-3"); stored.Status.Phase != appv1.PermissionRequestPhaseApproved {
		t.Errorf("phase = %q, want Approved after one reviewer", stored.Status.Phase)
	}
}

// The authorization an approval produces names the session, carries a subset of
// the read tools, and lives no longer than either the request or the session.
func TestApprovalCreatesARequestAuthorization(t *testing.T) {
	request := testRequestObject("pr-4")
	request.Spec.Tools = []appv1.ToolName{appv1.ToolGetResource, appv1.ToolSandboxApply}
	request.Status.Requester = testRequester
	request.Status.Approvals = []appv1.ApprovalRecord{
		{User: "reviewer-a", At: metav1.Now()},
		{User: "reviewer-b", At: metav1.Now()},
	}
	r, fakeClient := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(10*time.Minute), request)

	reconcileRequest(t, r, "pr-4")

	grant := readGrant(t, fakeClient, "pr-4")
	if grant.Spec.Source != appv1.PermissionSourceRequest {
		t.Errorf("source = %q, want Request", grant.Spec.Source)
	}
	if grant.Spec.SessionRef == nil || grant.Spec.SessionRef.UID != testSessionID {
		t.Errorf("sessionRef = %+v, want the asking session's UID", grant.Spec.SessionRef)
	}
	for _, tool := range grant.Spec.Tools {
		if !isReadTool(tool) {
			t.Errorf("the grant carries the tool %q, and an authorization may only narrow reads", tool)
		}
	}
	if grant.Spec.TTL == nil {
		t.Fatal("the grant carries no TTL")
	}
	if grant.Spec.TTL.Duration > 10*time.Minute {
		t.Errorf("the grant lives %v, longer than the session it belongs to", grant.Spec.TTL.Duration)
	}
}

// A request the platform already covers needs no decision: it is approved against
// the authorization in force rather than producing a second one.
func TestCoveredRequestIsApprovedWithoutANewGrant(t *testing.T) {
	existing := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "manual-wide", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    testCluster,
			SessionRef: &appv1.ObjectRef{Namespace: testNamespace, Name: testSession, UID: testSessionID},
			Namespaces: []string{testNamespace},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource, appv1.ToolGetLogs, appv1.ToolRenderMember},
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
	r, fakeClient := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(time.Hour), testRequestObject("pr-5"), existing)

	stored := reconcileRequest(t, r, "pr-5")

	if stored.Status.Phase != appv1.PermissionRequestPhaseApproved {
		t.Fatalf("phase = %q, want Approved: an authorization already reaches this scope", stored.Status.Phase)
	}
	if !strings.Contains(stored.Status.Message, "已被既有授权覆盖") {
		t.Errorf("message = %q, want the covered message", stored.Status.Message)
	}
	if stored.Status.GrantRef == nil || stored.Status.GrantRef.Name != "manual-wide" {
		t.Errorf("grantRef = %+v, want the authorization already in force", stored.Status.GrantRef)
	}

	if err := fakeClient.Get(context.Background(), client.ObjectKey{
		Namespace: testNamespace, Name: GrantName("pr-5"),
	}, &appv1.AgentPermission{}); err == nil {
		t.Error("a second authorization was created for a request that was already covered")
	}
}

func TestPermissionRequestRequeuesUntilDeadline(t *testing.T) {
	created := time.Now().Truncate(time.Second)
	request := scopedRequestObject(scopeNamespace)
	request.CreationTimestamp = metav1.NewTime(created)
	request.Spec.TTL = &metav1.Duration{Duration: 10 * time.Minute}
	session := scopedSessionObject(appv1.SessionScopeKindTenant, scopeTenantName, scopeTenantUID, time.Hour)
	r, c := scopedReconciler(t,
		ScopeFacts{Namespaces: []string{scopeNamespace}, Environment: appv1.EnvironmentProd},
		session, request)
	now := created
	r.Now = func() time.Time { return now }
	key := client.ObjectKeyFromObject(request)
	check := func(want appv1.PermissionRequestPhase, after time.Duration) {
		t.Helper()
		result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
		if err != nil {
			t.Fatal(err)
		}
		stored := &appv1.PermissionRequest{}
		if err := c.Get(context.Background(), key, stored); err != nil {
			t.Fatal(err)
		}
		if stored.Status.Phase != want || result.RequeueAfter != after || result.Requeue {
			t.Errorf("phase %q and requeue %+v, want %q and %v", stored.Status.Phase, result, want, after)
		}
	}

	check(appv1.PermissionRequestPhasePending, 10*time.Minute)
	now = created.Add(9 * time.Minute)
	addApproval(t, c, request, "reviewer-a")
	check(appv1.PermissionRequestPhasePending, time.Minute)
	now = created.Add(10 * time.Minute)
	check(appv1.PermissionRequestPhaseExpired, 0)
	addApproval(t, c, request, "reviewer-b")
	check(appv1.PermissionRequestPhaseExpired, 0)
	grants := &appv1.AgentPermissionList{}
	if err := c.List(context.Background(), grants); err != nil || len(grants.Items) != 0 {
		t.Fatalf("expected no grant after expiry, got %d, err = %v", len(grants.Items), err)
	}
}

func TestPermissionRequestExpiresDuringScopeLookup(t *testing.T) {
	request := scopedRequestObject(scopeNamespace)
	request.CreationTimestamp = metav1.NewTime(time.Now().Truncate(time.Second))
	request.Status.Approvals = []appv1.ApprovalRecord{{User: "reviewer-a", At: metav1.Now()}}
	session := scopedSessionObject(appv1.SessionScopeKindTenant, scopeTenantName, scopeTenantUID, 2*time.Hour)
	r, c := testReconciler(t, session, request)
	now := request.CreationTimestamp.Time
	r.Now = func() time.Time { return now }
	r.ScopeFacts = func(context.Context, *appv1.AgentSession) (ScopeFacts, error) {
		now = request.CreationTimestamp.Add(request.Spec.TTL.Duration)
		return ScopeFacts{Namespaces: []string{scopeNamespace}, Environment: appv1.EnvironmentStaging}, nil
	}
	if stored := reconcileScopedRequest(t, r); stored.Status.Phase != appv1.PermissionRequestPhaseExpired {
		t.Errorf("phase = %s, want Expired before issuing a grant", stored.Status.Phase)
	}
	grants := &appv1.AgentPermissionList{}
	if err := c.List(context.Background(), grants); err != nil || len(grants.Items) != 0 {
		t.Fatalf("expected no grant after expiry, got %d, err = %v", len(grants.Items), err)
	}
}

func TestPermissionRequestRequeueBounds(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name        string
		environment appv1.Environment
		ttl         time.Duration
		want        time.Duration
	}{
		{"unobserved group near deadline", "", time.Second, time.Second},
		{"unobserved group with time left", "", time.Hour, unobservedGroupRequeue},
		{"no TTL", appv1.EnvironmentProd, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testRequestObject("pr-review")
			req.CreationTimestamp = metav1.NewTime(now)
			req.Spec.TTL = nil
			if tc.ttl > 0 {
				req.Spec.TTL = &metav1.Duration{Duration: tc.ttl}
			}
			r, _ := testReconciler(t, testGroupObject(tc.environment), testSessionObject(time.Hour), req)
			r.Now = func() time.Time { return now }
			result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(req)})
			if err != nil || result.Requeue || result.RequeueAfter != tc.want {
				t.Errorf("requeue %+v, err %v, want %v", result, err, tc.want)
			}
		})
	}
}

// A request whose TTL ran out before anybody decided it expires rather than waits
// forever.
func TestRequestExpiresWithItsTTL(t *testing.T) {
	request := testRequestObject("pr-6")
	request.CreationTimestamp = metav1.NewTime(time.Now().Add(-2 * time.Hour))
	r, _ := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(time.Hour), request)
	r.Now = func() time.Time { return time.Now() }

	stored := reconcileRequest(t, r, "pr-6")

	if stored.Status.Phase != appv1.PermissionRequestPhaseExpired {
		t.Errorf("phase = %q, want Expired", stored.Status.Phase)
	}
	if stored.Status.Message != expiredMessage {
		t.Errorf("message = %q, want the expiry reason", stored.Status.Message)
	}
}

// A request whose session is gone has nobody to grant anything to.
func TestRequestExpiresWithItsSession(t *testing.T) {
	r, _ := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testRequestObject("pr-7"))

	stored := reconcileRequest(t, r, "pr-7")

	if stored.Status.Phase != appv1.PermissionRequestPhaseExpired {
		t.Errorf("phase = %q, want Expired", stored.Status.Phase)
	}
	if stored.Status.Message != abandonedMessage {
		t.Errorf("message = %q, want the abandonment reason", stored.Status.Message)
	}
}

// Running the decision again is not a second decision: the authorization's name
// is derived from the request, so the same approval produces one grant.
func TestApprovalIsIdempotent(t *testing.T) {
	request := testRequestObject("pr-8")
	request.Status.Requester = testRequester
	request.Status.Approvals = []appv1.ApprovalRecord{
		{User: "reviewer-a", At: metav1.Now()},
		{User: "reviewer-b", At: metav1.Now()},
	}
	r, fakeClient := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(time.Hour), request)

	first := reconcileRequest(t, r, "pr-8")
	second := reconcileRequest(t, r, "pr-8")

	grant := readGrant(t, fakeClient, "pr-8")
	if first.Status.GrantRef == nil || first.Status.GrantRef.UID != string(grant.UID) {
		t.Fatalf("the first pass recorded the grant %+v, and the stored one is %s", first.Status.GrantRef, grant.UID)
	}
	if second.Status.GrantRef == nil || second.Status.GrantRef.Name != grant.Name {
		t.Errorf("the second pass recorded %+v, want the same authorization", second.Status.GrantRef)
	}

	list := &appv1.AgentPermissionList{}
	if err := fakeClient.List(context.Background(), list, client.InNamespace(testNamespace)); err != nil {
		t.Fatalf("listing authorizations: %v", err)
	}
	if len(list.Items) != 1 {
		t.Errorf("%d authorizations exist after two passes, want one", len(list.Items))
	}
}

// A decision another replica already made is answered with the record, not
// rewritten: the phase is terminal and this pass stops.
func TestTerminalRequestIsLeftAlone(t *testing.T) {
	request := testRequestObject("pr-9")
	request.Status.Phase = appv1.PermissionRequestPhaseApproved
	request.Status.Message = "approved by somebody else"
	r, _ := testReconciler(t, testGroupObject(appv1.EnvironmentProd), testSessionObject(time.Hour), request)

	stored := reconcileRequest(t, r, "pr-9")
	if stored.Status.Message != "approved by somebody else" {
		t.Errorf("message = %q, want the recorded decision", stored.Status.Message)
	}
}

// isReadTool reports whether a tool may appear in an authorization.
// A group whose environment has not been observed yet is not a production
// group. The bar recorded from it is a guess, and a dev request held at
// production's two reviewers would never be approved by anybody: dev asks for
// nobody, so no approval event will ever come to move it.
func TestRequestOverAnUnobservedGroupIsReconsidered(t *testing.T) {
	group := testGroupObject("")
	r, _ := testReconciler(t, group, testSessionObject(time.Hour), testRequestObject("pr-1"))

	result, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: "pr-1"},
	})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Errorf("a request over an unobserved group was left with no requeue: %+v", result)
	}
}

// Once the group records dev, the request is approved with nobody having to
// approve it: that is what the requeue above exists for.
func TestRequestIsApprovedOnceItsGroupRecordsDev(t *testing.T) {
	group := testGroupObject("")
	r, fakeClient := testReconciler(t, group, testSessionObject(time.Hour), testRequestObject("pr-1"))

	reconcileRequest(t, r, "pr-1")

	stored := &appv1.ResourceGroup{}
	if err := fakeClient.Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: testGroup}, stored); err != nil {
		t.Fatalf("reading the group back: %v", err)
	}
	stored.Status.Environment = appv1.EnvironmentDev
	if err := fakeClient.Status().Update(context.Background(), stored); err != nil {
		t.Fatalf("recording the environment: %v", err)
	}

	after := reconcileRequest(t, r, "pr-1")
	if after.Status.Phase != appv1.PermissionRequestPhaseApproved {
		t.Fatalf("phase = %q, want Approved: a dev request needs nobody", after.Status.Phase)
	}
	if after.Status.GrantRef.Name == "" {
		t.Errorf("the approved request names no authorization")
	}
}

// A group that exists but has no environment yet must not be answered as
// production by the request path either. The number a reviewer reads on the
// request is what the platform will ask of them, so writing production's two
// there would tell them to find two people for a change that needs nobody.
func TestPendingRequestOverAnUnobservedGroupClaimsNoBar(t *testing.T) {
	group := testGroupObject("")
	r, _ := testReconciler(t, group, testSessionObject(time.Hour), testRequestObject("pr-1"))

	stored := reconcileRequest(t, r, "pr-1")
	if stored.Status.RequiredApprovers != 0 {
		t.Errorf("requiredApprovers = %d, want nothing claimed while the group is unobserved",
			stored.Status.RequiredApprovers)
	}
	if stored.Status.Phase == appv1.PermissionRequestPhaseApproved {
		t.Errorf("an unobserved group was read as an environment and the request approved on it")
	}
}

func isReadTool(tool appv1.ToolName) bool {
	switch tool {
	case appv1.ToolGetResource, appv1.ToolGetEvents, appv1.ToolGetLogs,
		appv1.ToolRenderMember, appv1.ToolValidateChange, appv1.ToolListChartVersions:
		return true
	default:
		return false
	}
}
