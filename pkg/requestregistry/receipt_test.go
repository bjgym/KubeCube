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

package requestregistry

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// A record that exists but has no phase yet is pending rather than unknown: the
// controller has not looked at it, and the caller can still wait.
func TestPermissionReceiptDefaultsToPending(t *testing.T) {
	request := &appv1.PermissionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"}}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.Kind != agentapi.RequestKindPermission {
		t.Errorf("kind = %q, want a permission request", receipt.Kind)
	}
	if receipt.Phase != PendingPhase {
		t.Errorf("phase = %q, want %q", receipt.Phase, PendingPhase)
	}
	if receipt.NextAction != agentapi.ActionAwait {
		t.Errorf("next action = %q, want await", receipt.NextAction)
	}
	if len(receipt.WaitingOn) != 1 || receipt.WaitingOn[0] != "reviewer" {
		t.Errorf("waitingOn = %v, want a reviewer", receipt.WaitingOn)
	}
	if receipt.RetryAfterSeconds == nil || *receipt.RetryAfterSeconds != RetryAfterSeconds {
		t.Errorf("retryAfterSeconds = %v, want %d", receipt.RetryAfterSeconds, RetryAfterSeconds)
	}
}

// An approved request is finished: the authorization exists and nothing else will
// move the record, so the receipt says done and stops suggesting a retry.
func TestApprovedPermissionReceiptIsDone(t *testing.T) {
	request := &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"},
		Status:     appv1.PermissionRequestStatus{Phase: appv1.PermissionRequestPhaseApproved},
	}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.Phase != "Approved" {
		t.Errorf("phase = %q, want Approved", receipt.Phase)
	}
	if receipt.NextAction != agentapi.ActionDone {
		t.Errorf("next action = %q, want done", receipt.NextAction)
	}
	if receipt.RetryAfterSeconds != nil {
		t.Errorf("a terminal receipt still suggests a retry after %d", *receipt.RetryAfterSeconds)
	}
	if len(receipt.WaitingOn) != 0 {
		t.Errorf("a terminal receipt still waits on %v", receipt.WaitingOn)
	}
}

// An accepted change is not done: a person still has to land it.
func TestAcceptedChangeReceiptAwaitsTheLander(t *testing.T) {
	request := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "cr-0001"},
		Status:     appv1.ChangeRequestStatus{Phase: appv1.ChangeRequestPhaseAccepted},
	}

	receipt := ReceiptOfChangeRequest(request)

	if receipt.Kind != agentapi.RequestKindChange {
		t.Errorf("kind = %q, want a change request", receipt.Kind)
	}
	if receipt.NextAction != agentapi.ActionAwait {
		t.Errorf("next action = %q, want await", receipt.NextAction)
	}
	if len(receipt.WaitingOn) != 1 || receipt.WaitingOn[0] != "lander" {
		t.Errorf("waitingOn = %v, want the person who lands it", receipt.WaitingOn)
	}
}

func TestSmokeTestReceipt(t *testing.T) {
	pending := ReceiptOfSmokeTest(appv1.SmokeTestRecord{Name: "st-0001"})
	if pending.Kind != agentapi.RequestKindSmoke || pending.Phase != PendingPhase {
		t.Errorf("receipt = %+v, want a pending smoke test", pending)
	}
	if len(pending.WaitingOn) != 1 || pending.WaitingOn[0] != "platform" {
		t.Errorf("waitingOn = %v, want the platform", pending.WaitingOn)
	}

	finished := metav1.NewTime(time.Now())
	succeeded := ReceiptOfSmokeTest(appv1.SmokeTestRecord{
		Name: "st-0001", Phase: "Succeeded", FinishedAt: &finished,
	})
	if succeeded.NextAction != agentapi.ActionDone {
		t.Errorf("next action = %q, want done", succeeded.NextAction)
	}
	if succeeded.ExpiresAt == nil {
		t.Error("a finished smoke test carries no finish time")
	}
}

// A TTL is what the clock decides on, and it is derived from the moment the
// record was written so that editing the record cannot extend its own life.
func TestPermissionReceiptExpiry(t *testing.T) {
	created := time.Now().Add(-time.Minute)
	request := &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-0001", CreationTimestamp: metav1.NewTime(created)},
		Spec:       appv1.PermissionRequestSpec{TTL: &metav1.Duration{Duration: time.Hour}},
	}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.ExpiresAt == nil {
		t.Fatal("a request with a TTL carries no expiry")
	}
	want := created.Add(time.Hour)
	if !receipt.ExpiresAt.Equal(want) {
		t.Errorf("expiry = %v, want %v", receipt.ExpiresAt, want)
	}
}

// A receipt that names the authorization the approval produced saves the caller a
// second call, and that name is the one thing it needs the record for.
func TestPermissionReceiptCarriesTheGrant(t *testing.T) {
	request := &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"},
		Status: appv1.PermissionRequestStatus{
			Phase:    appv1.PermissionRequestPhaseApproved,
			GrantRef: &appv1.ObjectRef{Namespace: "demo-space1", Name: "grant-pr-0001", UID: "grant-uid-1"},
		},
	}

	receipt := ReceiptOfPermissionRequest(request)

	if receipt.GrantRef == nil {
		t.Fatal("an approved request's receipt carries no grant")
	}
	if receipt.GrantRef.Name != "grant-pr-0001" || receipt.GrantRef.UID != "grant-uid-1" {
		t.Errorf("grantRef = %+v, want the authorization the request produced", receipt.GrantRef)
	}
}

func TestPermissionReceiptWithoutTTLDoesNotExpire(t *testing.T) {
	request := &appv1.PermissionRequest{ObjectMeta: metav1.ObjectMeta{Name: "pr-0001"}}
	if receipt := ReceiptOfPermissionRequest(request); receipt.ExpiresAt != nil {
		t.Errorf("a request with no TTL carries the expiry %v", receipt.ExpiresAt)
	}
}
