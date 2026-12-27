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
	"encoding/json"
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// TestChangeApprovalPolicyAPI covers the platform-level change-order threshold:
// any authenticated caller reads the effective numbers, only a platform
// administrator edits them, and the stored object is the singleton the
// change-request proposal reads.
func TestChangeApprovalPolicyAPI(t *testing.T) {
	_, _ = modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	human := newManualRouter()
	path := "/api/v1/cube/changeapprovalpolicy"

	read := func(user string) changeApprovalPolicyView {
		t.Helper()
		recorder := perform(human, http.MethodGet, path, user, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s GET policy = %d: %s", user, recorder.Code, recorder.Body.String())
		}
		var view changeApprovalPolicyView
		if err := json.Unmarshal(recorder.Body.Bytes(), &view); err != nil {
			t.Fatalf("decoding policy view: %v", err)
		}
		return view
	}

	view := read("bob")
	if view.Effective != (appv1.ChangeApprovalCounts{Dev: 0, Staging: 1, Prod: 2}) || view.Editable || view.Policy != nil {
		t.Fatalf("default policy view = %+v, want defaults and non-editable for a tenant admin", view)
	}

	forbidden := perform(human, http.MethodPut, path, "bob",
		[]byte(`{"spec":{"requiredApprovers":{"dev":1,"staging":1,"prod":2}}}`))
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("tenant admin update policy = %d, want 403: %s", forbidden.Code, forbidden.Body.String())
	}

	updated := perform(human, http.MethodPut, path, "carol",
		[]byte(`{"spec":{"requiredApprovers":{"dev":1,"staging":2,"prod":3}}}`))
	if updated.Code != http.StatusOK {
		t.Fatalf("platform admin update policy = %d: %s", updated.Code, updated.Body.String())
	}
	var saved changeApprovalPolicyView
	if err := json.Unmarshal(updated.Body.Bytes(), &saved); err != nil {
		t.Fatalf("decoding saved policy: %v", err)
	}
	if saved.Effective != (appv1.ChangeApprovalCounts{Dev: 1, Staging: 2, Prod: 3}) || !saved.Editable ||
		saved.Policy == nil || saved.Policy.Name != resourcegroup.ChangeApprovalPolicyName || saved.Policy.Namespace != "kubecube-system" {
		t.Fatalf("saved policy view = %+v", saved)
	}
	again := read("carol")
	if again.Effective != saved.Effective || again.Policy == nil || again.Policy.Spec.RequiredApprovers != saved.Effective {
		t.Fatalf("reread policy = %+v, want the saved singleton", again)
	}

	invalid := perform(human, http.MethodPut, path, "carol",
		[]byte(`{"spec":{"requiredApprovers":{"dev":0,"staging":0,"prod":6}}}`))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range update policy = %d, want 400: %s", invalid.Code, invalid.Body.String())
	}

	// The stored platform policy is what a proposed change request records.
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	stored := &appv1.ChangeApprovalPolicy{}
	if err := cli.Direct().Get(context.Background(), client.ObjectKey{Namespace: "kubecube-system", Name: resourcegroup.ChangeApprovalPolicyName}, stored); err != nil {
		t.Fatalf("reading stored change approval policy: %v", err)
	}
	if stored.Spec.RequiredApprovers != saved.Effective {
		t.Fatalf("stored policy = %+v, want %+v", stored.Spec.RequiredApprovers, saved.Effective)
	}
}

// TestProposeChangeUsesConfiguredPlatformCounts: the change-order threshold
// comes from the platform policy, not from the permission/modification
// environment table.
func TestProposeChangeUsesConfiguredPlatformCounts(t *testing.T) {
	session := sandboxSession()
	policy := &appv1.ChangeApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "platform", Namespace: "kubecube-system", UID: types.UID("cap-1")},
		Spec: appv1.ChangeApprovalPolicySpec{
			RequiredApprovers: appv1.ChangeApprovalCounts{Dev: 3, Staging: 1, Prod: 4},
		},
	}
	startPlatform(t, []client.Object{prodGroup(), session, policy}, nil)
	member := sandboxMemberClient(t, changeSetObject(t, validEvidence()))
	withSandboxClients(t, member, member)
	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeRequests(), "", bodyOf(t, map[string]interface{}{
		"summary":        "upgrade web",
		"changeSet":      "change-0001",
		"idempotencyKey": "cr-platform-policy",
	}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("propose with platform policy = %d: %s", recorder.Code, recorder.Body.String())
	}
	var answer agentapi.Receipt
	decodeInto(t, recorder, &answer)
	change := &appv1.ChangeRequest{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: answer.RequestID}, change); err != nil {
		t.Fatalf("reading proposed change request: %v", err)
	}
	if change.Status.RequiredApprovers != 4 {
		t.Fatalf("requiredApprovers = %d, want the configured platform prod count 4", change.Status.RequiredApprovers)
	}
}
