/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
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
)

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

// tenantAdminUser is a User that belongs to one tenant. The visibility rule reads
// the caller's own grant authority rather than this membership, but a realistic
// fixture keeps the tests honest about who is being asked.
func tenantAdminUser(name, tenant string) *userv1.User {
	return &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     userv1.UserStatus{BelongTenants: []string{tenant}},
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

// denyGrant makes every grant question answer "no", which is what a caller with
// no authority over the scope looks like.
func denyGrant(t *testing.T) {
	t.Helper()
	withAuthorize(t, func(context.Context, string, string, authorizer.Attributes) error {
		return errors.New("no rule allows it")
	})
}

// denyGrantExcept allows only the create verb on agentpermissions in the named
// namespace, which is the shape of a caller who may grant there and nowhere else.
func denyGrantExcept(t *testing.T, namespace string) {
	t.Helper()
	withAuthorize(t, func(_ context.Context, _ string, _ string, attrs authorizer.Attributes) error {
		if attrs.GetVerb() == "create" && attrs.GetNamespace() == namespace && attrs.GetResource() == "agentpermissions" {
			return nil
		}
		return errors.New("no rule allows it")
	})
}

// The four answers the rule produces, one test each, because the console's whole
// page depends on them being distinguishable.
func TestVisibilityGrantsWhatItCanDecide(t *testing.T) {
	request := pendingRequestForReview(testUser)
	startPlatform(t, []client.Object{request, sessionObject("uid-1", appv1.SessionPhaseReady, "")}, nil)
	allowAllAuthorize(t)

	access, why := visibilityOf(context.Background(), "tenant-admin-a", request)
	if access != VisibilityDecide {
		t.Fatalf("access = %v (%q), want decide", access, why)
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
	startPlatform(t, []client.Object{request, sessionObject("uid-1", appv1.SessionPhaseReady, "")}, nil)
	denyGrant(t)

	access, _ := visibilityOf(context.Background(), testUser, request)
	if access != VisibilityReadOnly {
		t.Fatalf("access = %v, want readonly for the session's owner", access)
	}
}

func TestVisibilityRefusesAnUnrelatedCaller(t *testing.T) {
	request := pendingRequestForReview(testUser)
	startPlatform(t, []client.Object{request, sessionObject("uid-1", appv1.SessionPhaseReady, "")}, nil)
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
	startPlatform(t, []client.Object{request, sessionObject("uid-1", appv1.SessionPhaseReady, "")}, nil)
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
	startPlatform(t, []client.Object{request, sessionObject("uid-1", appv1.SessionPhaseReady, "")}, nil)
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
	startPlatform(t, []client.Object{pendingRequestForReview(testUser), sessionObject("uid-1", appv1.SessionPhaseReady, "")}, nil)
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
