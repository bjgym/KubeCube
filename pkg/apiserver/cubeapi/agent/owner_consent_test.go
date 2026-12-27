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

	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
)

const privateReadPath = "/api/v1/cube/permissionrequests/" + testNamespace + "/pr-review"

func privateReadSetup(t *testing.T) http.Handler {
	t.Helper()
	request := permissionRequestObject("uid-1", "pr-review", appv1.PermissionRequestPhasePending)
	startReadPlatform(t, []client.Object{request, reviewSession(), tenantAdminUser("reviewer-a", testTenant), platformAdminUser(), tenantNamespace(testNamespace, testTenant)}, nil)
	withAuthorize(t, allowAll)
	return newManualRouter()
}

func readAction(t *testing.T, router http.Handler, user, expected string) {
	t.Helper()
	res := perform(router, http.MethodGet, privateReadPath, user, nil)
	if res.Code != http.StatusOK {
		t.Fatalf("detail %s = %d %s", user, res.Code, res.Body.String())
	}
	var data requestView
	decodeAnswer(t, res.Body.Bytes(), &data)
	if data.DecisionAction != expected || data.Decidable != (expected != readNone) {
		t.Fatalf("expected %s, got %+v", expected, data)
	}
}

func postRead(t *testing.T, router http.Handler, caller, action, body string, want int) {
	t.Helper()
	res := perform(router, http.MethodPost, privateReadPath+"/"+action, caller, []byte(body))
	if res.Code != want {
		t.Fatalf("%s %s = %d, want %d: %s", caller, action, res.Code, want, res.Body.String())
	}
}

func TestReadPrivateUntilExplicitEscalation(t *testing.T) {
	router := privateReadSetup(t)
	withReadAccess(t, false, nil)
	readAction(t, router, testUser, readEscalate)
	postRead(t, router, testUser, "approve", "{}", 409)
	for _, actor := range []string{"reviewer-a", "platform-admin", "unrelated"} {
		rec := perform(router, http.MethodGet, "/api/v1/cube/permissionrequests", actor, nil)
		var list struct {
			Total int           `json:"total"`
			Items []requestView `json:"items"`
		}
		decodeAnswer(t, rec.Body.Bytes(), &list)
		if list.Total != 0 || len(list.Items) != 0 {
			t.Fatalf("%s sees a private request", actor)
		}
		for _, suffix := range []string{"", "/resolved"} {
			if got := perform(router, http.MethodGet, privateReadPath+suffix, actor, nil); got.Code != 404 {
				t.Fatalf("private %s by %s = %d", suffix, actor, got.Code)
			}
		}
		for _, action := range []string{"approve", "reject"} {
			postRead(t, router, actor, action, "{}", 404)
		}
	}
	postRead(t, router, testUser, "approve", `{"escalate":true}`, 202)
	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if len(stored.Status.Approvals) != 0 || !requestregistry.ReadEscalated(stored) {
		t.Fatal("escalation must not count as approval")
	}
	readAction(t, router, testUser, readNone)
	readAction(t, router, "reviewer-a", readReview)
	postRead(t, router, "platform-admin", "approve", "{}", 404)
	postRead(t, router, testUser, "approve", "{}", 409)
	postRead(t, router, "reviewer-a", "approve", "{}", 409)
	withReadAccess(t, true, nil)
	postRead(t, router, "reviewer-a", "approve", "{}", 202)
	if !requestregistry.ReadApproved(readPermissionRequestObject(t, testNamespace, "pr-review"), testUser) {
		t.Fatal("missing administrator decision")
	}
}

func TestReadOwnerConsentUsesLiveResourcePermissions(t *testing.T) {
	router := privateReadSetup(t)
	// The owner needs the target read, not admin access to the request CRD.
	withAuthorize(t, func(context.Context, string, string, authorizer.Attributes) error { return errors.New("not a manager") })
	withReadAccess(t, true, nil)
	readAction(t, router, testUser, readApprove)
	postRead(t, router, testUser, "approve", `{"escalate":true}`, 409)
	withReadAccess(t, false, nil)
	postRead(t, router, testUser, "approve", "{}", 409)
	withReadAccess(t, false, errors.New("access review unavailable"))
	readAction(t, router, testUser, readNone)
	postRead(t, router, testUser, "approve", `{"escalate":true}`, 409)
	withReadAccess(t, true, nil)
	postRead(t, router, testUser, "approve", "{}", 202)
	postRead(t, router, testUser, "approve", "{}", 409)
	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if !requestregistry.ReadApproved(stored, testUser) || requestregistry.ReadEscalated(stored) {
		t.Fatal("expected private approval")
	}
	stored.Generation++
	if requestregistry.ReadApproved(stored, testUser) {
		t.Fatal("consent transferred to another generation")
	}
}

func TestReadOwnerRejectsWithoutEscalating(t *testing.T) {
	router := privateReadSetup(t)
	withReadAccess(t, false, nil)
	postRead(t, router, testUser, "reject", `{"message":"cancel"}`, 202)
	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if stored.Status.Phase != appv1.PermissionRequestPhaseRejected || requestregistry.ReadEscalated(stored) {
		t.Fatal("reject disclosed the request")
	}
	postRead(t, router, "reviewer-a", "approve", "{}", 404)
}
