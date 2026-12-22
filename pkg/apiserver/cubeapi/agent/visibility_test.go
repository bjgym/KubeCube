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

import (
	"context"
	"errors"
	"net/http"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// testTenant is the tenant the test namespace belongs to. A request is placed by
// the scope it reaches into, so the fixtures carry that scope.
const testTenant = "digital-retail"

// platformAdminUser is a User with the platform-admin status bit and no tenant
// membership. It is the identity this change exists for: it used to be refused
// the whole page, and it should instead see requests without being able to decide
// them.
func platformAdminUser() *userv1.User {
	return &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "platform-admin"},
		Status:     userv1.UserStatus{PlatformAdmin: true},
	}
}

// tenantAdminUser is a User that administers one tenant. Its binding is what
// makes it able to grant a request reaching that tenant: the authorization
// catalogue declares the approval item (agentpermissions.review) at tenant and
// project level, so a platform-wide operator permission is deliberately not one
// of them.
func tenantAdminUser(name, tenant string) *userv1.User {
	return &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: userv1.UserSpec{
			ScopeBindings: []userv1.ScopeBinding{
				{ScopeType: userv1.TenantScope, ScopeName: tenant, Role: constants.TenantAdmin},
			},
		},
		Status: userv1.UserStatus{BelongTenants: []string{tenant}},
	}
}

// tenantNamespace is the namespace a request lives in, labelled with its tenant
// the way the platform writes it.
func tenantNamespace(name, tenant string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: ownership.TenantLabels(tenant),
		},
	}
}

// ownerNamespace is a namespace a project owns: the scope a request reaching a
// project's space belongs to.
func ownerNamespace(name, tenant, project string) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: ownership.SpaceLabels(tenant, project),
		},
	}
}

// denyGrant makes every grant question answer "no", which is what a caller with
// no authority over the scope looks like.
func denyGrant(t *testing.T) {
	t.Helper()
	withAuthorize(t, func(context.Context, string, string, authorizer.Attributes) error {
		return errors.New("no rule allows it")
	})
}

// denyGrantExcept allows only the ledger write in the named namespace, which is
// the shape of a caller who may decide there and nowhere else.
func denyGrantExcept(t *testing.T, namespace string) {
	t.Helper()
	withAuthorize(t, func(_ context.Context, _ string, _ string, attrs authorizer.Attributes) error {
		if attrs.GetVerb() == "update" && attrs.GetNamespace() == namespace && attrs.GetResource() == "permissionrequests" {
			return nil
		}
		return errors.New("no rule allows it")
	})
}

// The four answers the rule produces, one test each, because the console's whole
// page depends on them being distinguishable.
func TestVisibilityGrantsWhatItCanDecide(t *testing.T) {
	request := pendingRequestForReview(testUser)
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		tenantAdminUser("tenant-admin-a", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	allowAllAuthorize(t)

	access, why := visibilityOf(context.Background(), "tenant-admin-a", request)
	if access != VisibilityDecide {
		t.Fatalf("access = %v (%q), want decide", access, why)
	}
}

// A project administrator decides inside its project, which is the nesting below
// the tenant: the binding names the project, so a space the project owns is in
// scope and another project's space is not.
func TestVisibilityFollowsAProjectBinding(t *testing.T) {
	request := pendingRequestForReview(testUser)
	request.Spec.Namespaces = []string{"shop-staging"}
	admin := &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "project-admin-a"},
		Spec: userv1.UserSpec{
			ScopeBindings: []userv1.ScopeBinding{
				{ScopeType: userv1.ProjectScope, ScopeName: "shop", Role: constants.ProjectAdmin},
			},
		},
	}
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		admin,
		ownerNamespace("shop-staging", testTenant, "shop"),
	}, nil)
	allowAllAuthorize(t)

	access, why := visibilityOf(context.Background(), "project-admin-a", request)
	if access != VisibilityDecide {
		t.Fatalf("access = %v (%q), want decide for the project's administrator", access, why)
	}

	// Same caller, a namespace belonging to another project.
	elsewhere := pendingRequestForReview(testUser)
	elsewhere.Spec.Namespaces = []string{"other-staging"}
	startPlatform(t, []client.Object{
		elsewhere,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		admin,
		ownerNamespace("other-staging", testTenant, "other"),
	}, nil)
	allowAllAuthorize(t)
	if access, _ := visibilityOf(context.Background(), "project-admin-a", elsewhere); access == VisibilityDecide {
		t.Errorf("access = decide for another project's space, want a weaker answer")
	}
}

// A reviewer decides requests without administering anything else. The platform
// binds reviewers at its own scope, where there is no tenant to match, so a
// platform-scoped reviewer decides the platform's queue.
func TestVisibilityPlatformReviewerDecides(t *testing.T) {
	request := pendingRequestForReview(testUser)
	reviewer := reviewerOf("reviewer-a", userv1.PlatformScope, "platform")
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		reviewer,
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	allowAllAuthorize(t)

	access, why := visibilityOf(context.Background(), "reviewer-a", request)
	if access != VisibilityDecide {
		t.Fatalf("access = %v (%q), want decide for a reviewer", access, why)
	}
}

// The reviewer's binding is a statement about where it decides. A reviewer bound
// to one tenant decides that tenant's requests and not another tenant's.
func TestVisibilityReviewerIsScopedToItsBinding(t *testing.T) {
	own := pendingRequestForReview(testUser)
	own.Spec.Namespaces = []string{testNamespace}
	reviewer := reviewerOf("reviewer-a", userv1.TenantScope, testTenant)
	startPlatform(t, []client.Object{
		own,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		reviewer,
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	allowAllAuthorize(t)
	if access, why := visibilityOf(context.Background(), "reviewer-a", own); access != VisibilityDecide {
		t.Fatalf("access = %v (%q), want decide inside the bound tenant", access, why)
	}

	// The same reviewer, a request reaching another tenant's namespace.
	foreign := pendingRequestForReview(testUser)
	foreign.Spec.Namespaces = []string{"other-space"}
	startPlatform(t, []client.Object{
		foreign,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		reviewer,
		tenantNamespace("other-space", "somebody-else"),
	}, nil)
	allowAllAuthorize(t)
	if access, why := visibilityOf(context.Background(), "reviewer-a", foreign); access == VisibilityDecide {
		t.Fatalf("access = decide for another tenant's request, want a weaker answer: %q", why)
	}
}

// reviewerOf builds a User bound as a reviewer at one scope.
func reviewerOf(name string, scope userv1.BindingScopeType, scopeName string) *userv1.User {
	return &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: userv1.UserSpec{
			ScopeBindings: []userv1.ScopeBinding{{ScopeType: scope, ScopeName: scopeName, Role: constants.Reviewer}},
		},
	}
}

// A platform administrator holds every verb on every agent object - that is how a
// break-glass operator runs the platform - but the catalogue declares the
// approval item (agentpermissions.review) at tenant and project level only.
// Deciding a request is therefore not something that permission buys: without
// this, "may I edit it" would answer "yes" everywhere and the approval would
// collapse into "whoever can write anything may approve anything".
func TestVisibilityPlatformAdminCannotDecideDespiteItsClusterWideVerbs(t *testing.T) {
	request := pendingRequestForReview(testUser)
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		platformAdminUser(),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	// The RBAC boundary allows the platform administrator everything, which is
	// exactly the fixture that used to read as "decidable".
	allowAllAuthorize(t)

	access, why := visibilityOf(context.Background(), "platform-admin", request)
	if access != VisibilityReadOnly {
		t.Fatalf("access = %v (%q), want readonly: a platform-wide grant is not authority over a tenant", access, why)
	}
	if why == "" {
		t.Errorf("why is empty, want the reason the platform administrator cannot decide")
	}
}

func TestVisibilityPlatformAdminSeesWithoutDeciding(t *testing.T) {
	request := pendingRequestForReview(testUser)
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		platformAdminUser(),
		tenantNamespace(testNamespace, "digital-retail"),
	}, nil)
	denyGrant(t)

	access, why := visibilityOf(context.Background(), "platform-admin", request)
	if access != VisibilityReadOnly {
		t.Fatalf("access = %v, want readonly for a platform administrator", access)
	}
	// The reason travels with the row: an administrator needs to know why they
	// cannot act, and the tenant is what tells them who can.
	if why == "" {
		t.Errorf("why is empty, want the reason the platform administrator cannot decide")
	}
	if tenant := tenantOfRequest(context.Background(), request); tenant != "digital-retail" {
		t.Errorf("tenant = %q, want digital-retail", tenant)
	}
}

func TestVisibilityOwnerSeesTheirOwnRequest(t *testing.T) {
	request := pendingRequestForReview(testUser)
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	denyGrant(t)

	access, _ := visibilityOf(context.Background(), testUser, request)
	if access != VisibilityReadOnly {
		t.Fatalf("access = %v, want readonly for the session's owner", access)
	}
}

func TestVisibilityRefusesAnUnrelatedCaller(t *testing.T) {
	request := pendingRequestForReview(testUser)
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	denyGrant(t)

	access, _ := visibilityOf(context.Background(), "somebody-else", request)
	if access != VisibilityNone {
		t.Fatalf("access = %v, want none for a caller with no relation to the request", access)
	}
}

// A request for a write tool can never become an authorization, so nobody may
// decide it however wide their grant authority is. Saying "decidable" would
// promise a decision the controller then refuses after the ledger is complete.
func TestVisibilityIsUndecidableWhenNoToolCouldBeGranted(t *testing.T) {
	request := pendingRequestForReview(testUser)
	request.Spec.Tools = []appv1.ToolName{appv1.ToolSandboxApply}
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		tenantAdminUser("tenant-admin-a", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	allowAllAuthorize(t)

	access, why := visibilityOf(context.Background(), "tenant-admin-a", request)
	if access == VisibilityDecide {
		t.Fatalf("access = decide, want a weaker answer: %q", why)
	}
	if why == "" {
		t.Errorf("why is empty, want the reason the request cannot be decided")
	}
}

// A caller who may grant in one namespace may not decide a request reaching a
// second one. The rule asks per namespace rather than in aggregate.
func TestVisibilityIsScopedToEveryRequestedNamespace(t *testing.T) {
	request := pendingRequestForReview(testUser)
	request.Spec.Namespaces = []string{testNamespace, "other-space"}
	startPlatform(t, []client.Object{
		request,
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		tenantAdminUser("tenant-admin-a", testTenant),
		tenantNamespace(testNamespace, testTenant),
		tenantNamespace("other-space", "somebody-else"),
	}, nil)
	// The binding covers the first namespace's tenant and not the second's,
	// which is the per-namespace question the rule has to ask.
	denyGrantExcept(t, testNamespace)

	access, why := visibilityOf(context.Background(), "tenant-admin-a", request)
	if access == VisibilityDecide {
		t.Fatalf("access = decide, want a weaker answer: %q", why)
	}
}

// A decision needs both permissions: the one on the request object's status and
// the ability to grant what the request asks for. A caller who holds the first
// and not the second is the hole this check exists to close - a reviewer bound
// anywhere could otherwise approve a request reaching a tenant they have no
// authority in.
func TestDecidingARequestRequiresGrantingItsScope(t *testing.T) {
	startPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		sessionObject("uid-1", appv1.SessionPhaseReady, ""),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, func(_ context.Context, _ string, _ string, attrs authorizer.Attributes) error {
		// Editing a request's status is allowed; granting its scope is not.
		if attrs.GetVerb() == "update" && attrs.GetResource() == "permissionrequests" {
			return nil
		}
		return errors.New("no rule allows it")
	})
	router := newManualRouter()

	path := "/api/v1/cube/permissionrequests/" + testNamespace + "/pr-review/approve"
	recorder := perform(router, http.MethodPost, path, "reviewer-anywhere", []byte(`{}`))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("approve = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if len(stored.Status.Approvals) != 0 {
		t.Fatalf("approvals = %+v, want the ledger untouched", stored.Status.Approvals)
	}
}

// allowAllAuthorize replaces the authorization boundary with an unconditional
// allow. It is named differently from the other helpers so a reader can tell a
// deliberate "everything is permitted" fixture from an accidental one.
func allowAllAuthorize(t *testing.T) {
	t.Helper()
	withAuthorize(t, allowAll)
}
