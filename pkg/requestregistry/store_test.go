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

package requestregistry

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	storeNamespace = "demo-space1"
	storeSession   = "sess-1"
	storeSessionID = "uid-1"
)

func storeScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("building the scheme: %v", err)
	}
	return scheme
}

func storeClient(t *testing.T, objects ...client.Object) *ClientStore {
	t.Helper()
	return NewClientStore(fake.NewClientBuilder().
		WithScheme(storeScheme(t)).
		WithObjects(objects...).
		Build())
}

func storeSessionObject(smokeTests ...appv1.SmokeTestRecord) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      storeSession,
			Namespace: storeNamespace,
			UID:       types.UID(storeSessionID),
		},
		Status: appv1.AgentSessionStatus{SmokeTests: smokeTests},
	}
}

func permissionRequestOf(uid, name string) *appv1.PermissionRequest {
	return &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: storeNamespace,
			CreationTimestamp: metav1.NewTime(time.Now().Add(-time.Minute)),
		},
		Spec: appv1.PermissionRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: storeNamespace, Name: storeSession, UID: uid},
			TTL:        &metav1.Duration{Duration: time.Hour},
		},
	}
}

func modificationRequestOf(uid, name string, phase appv1.ModificationRequestPhase) *appv1.ModificationRequest {
	deadline := metav1.NewTime(time.Now().Add(10 * time.Minute).Truncate(time.Second))
	return &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: storeNamespace},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: storeNamespace, Name: storeSession, UID: uid},
		},
		Status: appv1.ModificationRequestStatus{
			Phase:            phase,
			DecisionDeadline: &deadline,
		},
	}
}

func TestStoreReadsAPermissionRequest(t *testing.T) {
	store := storeClient(t, permissionRequestOf(storeSessionID, "pr-0001"), storeSessionObject())

	receipt, found, err := store.Lookup(context.Background(), Scope{
		Namespace: storeNamespace, SessionUID: storeSessionID, SessionName: storeSession,
	}, "pr-0001")
	if err != nil || !found {
		t.Fatalf("Lookup = found:%v err:%v, want the request", found, err)
	}
	if receipt.Phase != PendingPhase {
		t.Errorf("phase = %q, want %q", receipt.Phase, PendingPhase)
	}
	if receipt.ExpiresAt == nil {
		t.Error("the request's TTL did not become an expiry")
	}
}

// Another session's request is answered as not found, not as somebody else's: the
// difference is what a caller would use to map other sessions' ids.
func TestStoreDoesNotReadAnotherSessionsRequest(t *testing.T) {
	store := storeClient(t, permissionRequestOf("uid-other", "pr-0001"))

	_, found, err := store.Lookup(context.Background(), Scope{
		Namespace: storeNamespace, SessionUID: storeSessionID, SessionName: storeSession,
	}, "pr-0001")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if found {
		t.Error("another session's request was readable")
	}
}

func TestStoreReadsAChangeRequest(t *testing.T) {
	request := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "cr-0001", Namespace: storeNamespace},
		Spec: appv1.ChangeRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: storeNamespace, Name: storeSession, UID: storeSessionID},
		},
		Status: appv1.ChangeRequestStatus{Phase: appv1.ChangeRequestPhaseAccepted},
	}
	store := storeClient(t, request)

	receipt, found, err := store.Lookup(context.Background(), Scope{
		Namespace: storeNamespace, SessionUID: storeSessionID, SessionName: storeSession,
	}, "cr-0001")
	if err != nil || !found {
		t.Fatalf("Lookup = found:%v err:%v, want the request", found, err)
	}
	if receipt.Phase != "Accepted" || receipt.NextAction != "await" {
		t.Errorf("receipt = %+v, want an accepted change still awaiting its landing", receipt)
	}
}

func TestStoreReadsAModificationRequest(t *testing.T) {
	store := storeClient(t, modificationRequestOf(storeSessionID, "mr-0001", appv1.ModificationRequestPhasePendingAuthority))

	receipt, found, err := store.Lookup(context.Background(), Scope{
		Namespace: storeNamespace, SessionUID: storeSessionID, SessionName: storeSession,
	}, "mr-0001")
	if err != nil || !found {
		t.Fatalf("Lookup = found:%v err:%v, want the request", found, err)
	}
	if receipt.Kind != agentapi.RequestKindModification || receipt.Phase != "PendingAuthority" {
		t.Errorf("receipt = %+v, want a pending-authority modification request", receipt)
	}
	if len(receipt.WaitingOn) != 1 || receipt.WaitingOn[0] != "authority" {
		t.Errorf("waitingOn = %v, want the authority", receipt.WaitingOn)
	}
	if receipt.ExpiresAt == nil {
		t.Error("the recorded decision deadline did not become an expiry")
	}
}

func TestStoreDoesNotReadAnotherSessionsModificationRequest(t *testing.T) {
	store := storeClient(t, modificationRequestOf("uid-other", "mr-0001", appv1.ModificationRequestPhasePendingUser))

	_, found, err := store.Lookup(context.Background(), Scope{
		Namespace: storeNamespace, SessionUID: storeSessionID, SessionName: storeSession,
	}, "mr-0001")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if found {
		t.Error("another session's modification request was readable")
	}
}

// A smoke test is one entry in the asking session's status, so it is addressed
// through the session rather than by a name of its own in the cluster.
func TestStoreReadsASmokeTestRecord(t *testing.T) {
	store := storeClient(t, storeSessionObject(appv1.SmokeTestRecord{Name: "st-0001", Phase: "Succeeded"}))

	receipt, found, err := store.Lookup(context.Background(), Scope{
		Namespace: storeNamespace, SessionUID: storeSessionID, SessionName: storeSession,
	}, "st-0001")
	if err != nil || !found {
		t.Fatalf("Lookup = found:%v err:%v, want the smoke test", found, err)
	}
	if receipt.Phase != "Succeeded" || receipt.NextAction != "done" {
		t.Errorf("receipt = %+v, want the finished smoke test", receipt)
	}
}

func TestStoreDoesNotReadASmokeTestOfAnotherSession(t *testing.T) {
	store := storeClient(t, storeSessionObject(appv1.SmokeTestRecord{Name: "st-0001"}))

	_, found, err := store.Lookup(context.Background(), Scope{
		Namespace: storeNamespace, SessionUID: "uid-other", SessionName: storeSession,
	}, "st-0001")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if found {
		t.Error("another session's smoke test was readable")
	}
}

func TestStoreDoesNotReadAnUnknownId(t *testing.T) {
	store := storeClient(t)
	for _, id := range []string{"", "not-a-request", "pr-missing", "mr-missing"} {
		if _, found, err := store.Lookup(context.Background(), Scope{Namespace: storeNamespace}, id); err != nil || found {
			t.Errorf("Lookup(%q) = found:%v err:%v, want not found", id, found, err)
		}
	}
}

func TestStoreWithoutAClientFails(t *testing.T) {
	store := NewClientStore(nil)
	if _, _, err := store.Lookup(context.Background(), Scope{Namespace: storeNamespace}, "pr-0001"); err == nil {
		t.Fatal("Lookup = nil, want a failure")
	}
}
