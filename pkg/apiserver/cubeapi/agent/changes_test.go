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
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const testChangeSetDigest = "sha256:abc123"

// prodGroup is the test group in production, which is where two approvals are
// needed.
func prodGroup() *appv1.ResourceGroup {
	group := groupObject()
	group.Status.Environment = appv1.EnvironmentProd
	return group
}

// changeSetObject is one recorded, validated change set.
func changeSetObject(t *testing.T, evidence changeSetEvidence) *corev1.ConfigMap {
	t.Helper()

	manifests := configManifest(testSandboxNamespace, "smoke", "v1")
	objects, err := parseManifests([]string{manifests})
	if err != nil {
		t.Fatalf("cannot parse the manifest: %v", err)
	}
	encoded, digest, err := encodeChangeSet(objects)
	if err != nil {
		t.Fatalf("cannot encode the change set: %v", err)
	}
	if evidence.Digest == "" {
		evidence.Digest = digest
	}
	evidenceEncoded, err := json.Marshal(evidence)
	if err != nil {
		t.Fatalf("cannot encode the evidence: %v", err)
	}

	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "change-0001",
			Namespace: testSandboxNamespace,
			Labels:    map[string]string{sandbox.ChangeSetLabel: constants.TrueStr},
		},
		Data: map[string]string{
			changeSetDataKey: encoded,
			"digest":         digest,
			"sandboxUID":     testSandboxUID,
			"sessionUID":     testSessionUID,
			"phase":          changeSetPhaseApplied,
			evidenceDataKey:  string(evidenceEncoded),
		},
	}
}

// validEvidence is what validate would have written on the set above.
func validEvidence() changeSetEvidence {
	return changeSetEvidence{
		SandboxUID: testSandboxUID,
		SessionUID: testSessionUID,
		DryRun:     appv1.EvidencePassed,
		Policy:     appv1.EvidencePassed,
		SmokeTest:  appv1.EvidencePassed,
		Quota: appv1.EvidenceQuota{Remaining: corev1.ResourceList{
			corev1.ResourceCPU: resource.MustParse("1"),
		}},
	}
}

// proposeSetup starts the platform and the sandbox clients a proposal needs.
func proposeSetup(t *testing.T, evidence changeSetEvidence) (*appv1.AgentSession, client.Client) {
	t.Helper()

	session := sandboxSession()
	startPlatform(t, []client.Object{prodGroup(), session}, []client.Object{sandboxNamespaceObject()})
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}, meta.RESTScopeNamespace)
	withMemberMapper(t, mapper)
	withMemberReads(t, newFakeDynamic())
	member := sandboxMemberClient(t, changeSetObject(t, evidence))
	withSandboxClients(t, member, member)
	return session, member
}

// A change whose evidence does not describe its change set is refused with 400,
// which is the refusal that keeps a reviewer from approving one thing and
// reading the checks for another (N16).
func TestProposeRefusesMismatchedEvidence(t *testing.T) {
	evidence := validEvidence()
	evidence.Digest = "sha256:something-else"
	session, _ := proposeSetup(t, evidence)

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeRequests(), "", bodyOf(t, map[string]interface{}{
		"summary":        "upgrade web",
		"changeSet":      "change-0001",
		"idempotencyKey": "cr-1",
	}))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("propose with mismatched evidence = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

// A change set that was never validated cannot be proposed.
func TestProposeRefusesAChangeSetWithoutEvidence(t *testing.T) {
	session := sandboxSession()
	startPlatform(t, []client.Object{prodGroup(), session}, nil)

	changeSet := changeSetObject(t, validEvidence())
	delete(changeSet.Data, evidenceDataKey)
	member := sandboxMemberClient(t, changeSet)
	withSandboxClients(t, member, member)

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeRequests(), "", bodyOf(t, map[string]interface{}{
		"summary":        "upgrade web",
		"changeSet":      "change-0001",
		"idempotencyKey": "cr-1",
	}))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("propose without evidence = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

// A validated proposal answers with a receipt and leaves a record a person
// decides about, with the environment's approval threshold already on it.
func TestProposeCreatesAChangeRequest(t *testing.T) {
	session, _ := proposeSetup(t, validEvidence())

	router := newSandboxRouter(session)
	recorder := perform(router, http.MethodPost, agentapi.ChangeRequests(), "", bodyOf(t, map[string]interface{}{
		"summary":        "upgrade web",
		"changeSet":      "change-0001",
		"idempotencyKey": "cr-1",
	}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("propose = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	var answer agentapi.Receipt
	decodeInto(t, recorder, &answer)
	if answer.Kind != agentapi.RequestKindChange {
		t.Errorf("the receipt is of kind %q, want %q", answer.Kind, agentapi.RequestKindChange)
	}
	if answer.Phase != string(appv1.ChangeRequestPhasePending) {
		t.Errorf("the receipt phase = %q, want Pending", answer.Phase)
	}

	change := &appv1.ChangeRequest{}
	key := types.NamespacedName{Namespace: testNamespace, Name: answer.RequestID}
	if err := clientOfPivot().Get(context.Background(), key, change); err != nil {
		t.Fatalf("the change request was not created: %v", err)
	}
	if change.Status.RequiredApprovers != 1 {
		t.Errorf("requiredApprovers = %d, want one final decision", change.Status.RequiredApprovers)
	}
	if change.Status.Requester != testUser {
		t.Errorf("requester = %q, want the session's owner %q", change.Status.Requester, testUser)
	}
	if change.Spec.ChangeSet.Digest == "" || change.Spec.ChangeSet.Digest != change.Spec.Evidence.Digest {
		t.Errorf("the evidence is not bound to the change set: %+v", change.Spec)
	}
	if change.Spec.ChangeSet.SandboxUID != testSandboxUID {
		t.Errorf("the change set names sandbox %q, want %q", change.Spec.ChangeSet.SandboxUID, testSandboxUID)
	}
}

// A retry of the same submission answers with the record the first attempt left.
func TestProposeRetryIsIdempotent(t *testing.T) {
	session, _ := proposeSetup(t, validEvidence())
	router := newSandboxRouter(session)

	body := bodyOf(t, map[string]interface{}{
		"summary":        "upgrade web",
		"changeSet":      "change-0001",
		"idempotencyKey": "cr-1",
	})
	first := perform(router, http.MethodPost, agentapi.ChangeRequests(), "", body)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first propose = %d: %s", first.Code, first.Body.String())
	}

	second := perform(router, http.MethodPost, agentapi.ChangeRequests(), "", body)
	if second.Code != http.StatusOK {
		t.Fatalf("a retry = %d, want 200 with the recorded change: %s", second.Code, second.Body.String())
	}
	var answer agentapi.Receipt
	decodeInto(t, second, &answer)
	if answer.RequestID == "" {
		t.Error("the retry answered without a receipt")
	}
}

// changeRequestObject is one pending change request a person reviews.
func changeRequestObject(requester string) *appv1.ChangeRequest {
	digest := testChangeSetDigest
	return &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: testChange, Namespace: testNamespace},
		Spec: appv1.ChangeRequestSpec{
			GroupRef: appv1.GroupRef{
				Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace,
			},
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: testSessionUID},
			Summary:    "upgrade web",
			ChangeSet: appv1.ChangeSet{
				Namespace: testSandboxNamespace, ConfigMapRef: "change-0001", Digest: digest, SandboxUID: testSandboxUID,
			},
			Evidence: appv1.Evidence{
				Digest: digest, SandboxUID: testSandboxUID,
				DryRun: appv1.EvidencePassed, Policy: appv1.EvidencePassed, SmokeTest: appv1.EvidencePassed,
			},
		},
		Status: appv1.ChangeRequestStatus{
			Phase:             appv1.ChangeRequestPhasePending,
			Requester:         requester,
			RequiredApprovers: 2,
		},
	}
}

func readChangeRequestObject(t *testing.T) *appv1.ChangeRequest {
	t.Helper()
	stored := &appv1.ChangeRequest{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testChange}, stored); err != nil {
		t.Fatalf("cannot read the change request: %v", err)
	}
	return stored
}

const (
	testChange = "cr-3d91c4a0b7f18e22"
)

// approve records the caller's approval and refuses a second one by the same
// person.
func TestHumanApproveRecordsOneApprovalPerPerson(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/approve"
	first := perform(router, http.MethodPost, path, "reviewer-a", nil)
	if first.Code != http.StatusAccepted {
		t.Fatalf("approve = %d, want 202: %s", first.Code, first.Body.String())
	}
	again := perform(router, http.MethodPost, path, "reviewer-a", nil)
	if again.Code != http.StatusConflict {
		t.Fatalf("the same person approving twice = %d, want 409: %s", again.Code, again.Body.String())
	}

	stored := &appv1.ChangeRequest{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testChange}, stored); err != nil {
		t.Fatalf("cannot read the change request: %v", err)
	}
	if len(stored.Status.Approvals) != 1 || stored.Status.Approvals[0].User != "reviewer-a" {
		t.Errorf("the ledger = %+v, want one approval by reviewer-a", stored.Status.Approvals)
	}
	if stored.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Errorf("approving wrote phase %q; the controller advances it", stored.Status.Phase)
	}
}

// The requester's own approval never counts, so it is refused rather than
// recorded and silently ignored.
func TestHumanApproveByRequesterIsRefused(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, allowChangeRequestSubresource("approvals"))

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/approve"
	recorder := perform(newManualRouter(), http.MethodPost, path, "alice", nil)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("the requester approving = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
}

// A rejection records the reviewer and the trimmed reason in the same message.
func TestHumanRejectPersistsTheReason(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, allowAll)

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/reject"
	recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-b",
		bodyOf(t, map[string]interface{}{"message": "  证据已过期，请重新验证  "}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("reject = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readChangeRequestObject(t)
	if stored.Status.Phase != appv1.ChangeRequestPhaseRejected {
		t.Errorf("phase = %q, want %q", stored.Status.Phase, appv1.ChangeRequestPhaseRejected)
	}
	if stored.Status.Message != "rejected by reviewer-b: 证据已过期，请重新验证" {
		t.Errorf("message = %q, want the reviewer and the trimmed reason", stored.Status.Message)
	}
}

// An absent or empty rejection body keeps the old message shape.
func TestHumanRejectWithoutAReasonKeepsTheLegacyMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{name: "empty body"},
		{name: "empty object", body: []byte(`{}`)},
		{name: "whitespace message", body: []byte(`{"message":"   "}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
			withAuthorize(t, allowAll)

			path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/reject"
			recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-b", tc.body)
			if recorder.Code != http.StatusAccepted {
				t.Fatalf("reject = %d, want 202: %s", recorder.Code, recorder.Body.String())
			}

			stored := readChangeRequestObject(t)
			if stored.Status.Phase != appv1.ChangeRequestPhaseRejected {
				t.Errorf("phase = %q, want %q", stored.Status.Phase, appv1.ChangeRequestPhaseRejected)
			}
			if stored.Status.Message != "rejected by reviewer-b" {
				t.Errorf("message = %q, want the legacy shape", stored.Status.Message)
			}
		})
	}
}

// Invalid JSON and an overlong reason are refused before the record changes.
func TestHumanRejectRefusesAnInvalidOrOverlongReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{name: "invalid json", body: []byte(`{"message":`)},
		{name: "overlong reason", body: bodyOf(t, map[string]string{"message": strings.Repeat("证", 501)})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
			withAuthorize(t, allowAll)
			before := readChangeRequestObject(t)

			path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/reject"
			recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-b", tc.body)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("reject with an invalid reason = %d, want 400: %s", recorder.Code, recorder.Body.String())
			}

			after := readChangeRequestObject(t)
			if after.Status.Phase != before.Status.Phase || after.Status.Message != before.Status.Message ||
				len(after.Status.Approvals) != len(before.Status.Approvals) {
				t.Errorf("an invalid reject changed the record: before %+v, after %+v", before.Status, after.Status)
			}
		})
	}
}

// The limit counts Unicode characters, not bytes.
func TestHumanRejectAcceptsAReasonAtTheUnicodeLimit(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, allowAll)

	reason := strings.Repeat("证", 500)
	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/reject"
	recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-b",
		bodyOf(t, map[string]string{"message": reason}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("reject with 500 Unicode characters = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readChangeRequestObject(t)
	if stored.Status.Message != "rejected by reviewer-b: "+reason {
		t.Errorf("message = %q, want the reviewer and the 500-character reason", stored.Status.Message)
	}
}

// Approve takes no reason: a body on that endpoint cannot rewrite its message.
func TestHumanApproveIgnoresARejectionMessage(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, allowAll)

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/approve"
	recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-b",
		bodyOf(t, map[string]string{"message": "evidence expired"}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("approve = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readChangeRequestObject(t)
	if stored.Status.Phase != appv1.ChangeRequestPhasePending {
		t.Errorf("phase = %q, want Pending", stored.Status.Phase)
	}
	if stored.Status.Message != "approved by reviewer-b" {
		t.Errorf("message = %q, want the approval message without the body", stored.Status.Message)
	}
}

// land records who landed it and writes the phase; it applies nothing.
func TestHumanLandRecordsTheLander(t *testing.T) {
	change := changeRequestObject("alice")
	change.Status.Phase = appv1.ChangeRequestPhaseAccepted
	startPlatform(t, []client.Object{groupObject(), change}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/land"
	recorder := perform(router, http.MethodPost, path, "reviewer-b", nil)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("land = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := &appv1.ChangeRequest{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testChange}, stored); err != nil {
		t.Fatalf("cannot read the change request: %v", err)
	}
	if stored.Status.Phase != appv1.ChangeRequestPhaseApplied {
		t.Errorf("phase = %q, want %q", stored.Status.Phase, appv1.ChangeRequestPhaseApplied)
	}
	if stored.Status.LandedBy != "reviewer-b" {
		t.Errorf("landedBy = %q, want the login user", stored.Status.LandedBy)
	}

	// Landing it twice is a conflict, not a rewrite of the record.
	if again := perform(router, http.MethodPost, path, "reviewer-b", nil); again.Code != http.StatusConflict {
		t.Errorf("landing twice = %d, want 409", again.Code)
	}
}

// A change that has not been accepted cannot be landed: the record has to say
// who took responsibility before it says who landed it.
func TestHumanLandBeforeAcceptanceIsConflict(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, allowAll)

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/land"
	recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-b", nil)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("land a pending change = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "accepted") {
		t.Errorf("the refusal does not say a change is accepted first: %s", recorder.Body.String())
	}
}

// A pending change can be withdrawn; a terminal one cannot.
func TestHumanCancelEndsAPendingChange(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/cancel"
	recorder := perform(router, http.MethodPost, path, "alice",
		bodyOf(t, map[string]string{"message": "cancelled for testing"}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("cancel = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := &appv1.ChangeRequest{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testChange}, stored); err != nil {
		t.Fatalf("cannot read the change request: %v", err)
	}
	if stored.Status.Phase != appv1.ChangeRequestPhaseCancelled {
		t.Errorf("phase = %q, want %q", stored.Status.Phase, appv1.ChangeRequestPhaseCancelled)
	}
	if stored.Status.Message != "withdrawn by alice" {
		t.Errorf("message = %q, want the withdrawal message without the body", stored.Status.Message)
	}
}

// The human API authorizes every decision on the change's cluster.
func TestHumanDecisionIsRefusedWithoutPermission(t *testing.T) {
	startPlatform(t, []client.Object{groupObject(), changeRequestObject("alice")}, nil)
	withAuthorize(t, func(context.Context, string, string, authorizer.Attributes) error {
		return errString("forbidden: no rule allows it")
	})

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/approve"
	recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-a", nil)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("approve without a grant = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
}

// allowChangeRequestSubresource answers only one update subresource on the
// test cluster, rejecting every other action so a test can prove which grant
// an endpoint actually requires.
func allowChangeRequestSubresource(subresource string) func(context.Context, string, string, authorizer.Attributes) error {
	return func(_ context.Context, cluster, _ string, attrs authorizer.Attributes) error {
		record, ok := attrs.(*authorizer.AttributesRecord)
		if !ok {
			return errString("forbidden: unexpected authorization attributes")
		}
		if cluster != testCluster || record.APIGroup != appGroupVersion.Group ||
			record.Verb != constants.UpdateVerb || record.Namespace != testNamespace ||
			record.Resource != "changerequests" || record.Subresource != subresource {
			return errString("forbidden")
		}
		return nil
	}
}

// Approving, cancelling and landing a change request are separate duties, and
// the legacy changerequests/status grant authorizes none of them.
func TestChangeRequestActionsRequireTheirOwnUpdateSubresource(t *testing.T) {
	actions := []struct {
		name    string
		prepare func(*appv1.ChangeRequest)
	}{
		{name: "approve"},
		{name: "reject"},
		{name: "cancel"},
		{name: "land", prepare: func(change *appv1.ChangeRequest) {
			change.Status.Phase = appv1.ChangeRequestPhaseAccepted
		}},
	}

	cases := []struct {
		name    string
		granted string
		want    map[string]int
	}{
		{
			name:    "approvals only",
			granted: "approvals",
			want: map[string]int{
				"approve": http.StatusAccepted,
				"reject":  http.StatusAccepted,
				"cancel":  http.StatusForbidden,
				"land":    http.StatusForbidden,
			},
		},
		{
			name:    "land only",
			granted: "land",
			want: map[string]int{
				"approve": http.StatusForbidden,
				"reject":  http.StatusForbidden,
				"cancel":  http.StatusForbidden,
				"land":    http.StatusAccepted,
			},
		},
		{
			name:    "cancel only",
			granted: "cancel",
			want: map[string]int{
				"approve": http.StatusForbidden,
				"reject":  http.StatusForbidden,
				"cancel":  http.StatusAccepted,
				"land":    http.StatusForbidden,
			},
		},
		{
			name:    "legacy status only",
			granted: "status",
			want: map[string]int{
				"approve": http.StatusForbidden,
				"reject":  http.StatusForbidden,
				"cancel":  http.StatusForbidden,
				"land":    http.StatusForbidden,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, action := range actions {
				t.Run(action.name, func(t *testing.T) {
					change := changeRequestObject("alice")
					if action.prepare != nil {
						action.prepare(change)
					}
					startPlatform(t, []client.Object{groupObject(), change}, nil)
					withAuthorize(t, allowChangeRequestSubresource(tc.granted))

					path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/" + action.name
					recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-b", nil)
					want := tc.want[action.name]
					if recorder.Code != want {
						t.Fatalf("%s with only update changerequests/%s = %d, want %d: %s",
							action.name, tc.granted, recorder.Code, want, recorder.Body.String())
					}
				})
			}
		})
	}
}

// The list answers only the records the caller may read.
func TestHumanChangeRequestListFiltersByAuthorization(t *testing.T) {
	allowed := changeRequestObject("alice")
	other := changeRequestObject("bob")
	other.Name = "cr-other"
	other.Spec.GroupRef.Cluster = "member-b"
	startPlatform(t, []client.Object{groupObject(), allowed, other}, nil)
	withAuthorize(t, func(_ context.Context, cluster, _ string, _ authorizer.Attributes) error {
		if cluster != testCluster {
			return errString("forbidden: another cluster")
		}
		return nil
	})

	recorder := perform(newManualRouter(), http.MethodGet, "/api/v1/cube/changerequests?namespace="+testNamespace, "reviewer-a", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("list = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer struct {
		Total int                   `json:"total"`
		Items []appv1.ChangeRequest `json:"items"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Total != 1 || len(answer.Items) != 1 || answer.Items[0].Name != testChange {
		t.Errorf("the list = %+v, want only the readable change", answer)
	}
}

// A change request whose requester is not yet recorded cannot accept an
// approval: counting against an empty requester would let the requester's own
// approval pass as somebody else's.
func TestHumanApproveRefusesChangeWithoutRequester(t *testing.T) {
	change := changeRequestObject("alice")
	change.Status.Requester = ""
	startPlatform(t, []client.Object{groupObject(), change}, nil)
	withAuthorize(t, allowAll)

	path := "/api/v1/cube/changerequests/" + testNamespace + "/" + testChange + "/approve"
	recorder := perform(newManualRouter(), http.MethodPost, path, "reviewer-a", nil)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("approve without a recorded requester = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	stored := readChangeRequestObject(t)
	if len(stored.Status.Approvals) != 0 {
		t.Errorf("approvals = %+v, want no approval recorded", stored.Status.Approvals)
	}
}

// Listing a readable record must not offer a vote to the requester, an
// existing approver or a reader who cannot update its status.
func TestChangeListApprovalHints(t *testing.T) {
	change := changeRequestObject("alice")
	change.Status.Approvals = []appv1.ApprovalRecord{{User: "prior"}}
	startPlatform(t, []client.Object{groupObject(), change}, nil)
	withAuthorize(t, func(_ context.Context, cluster, user string, attrs authorizer.Attributes) error {
		if attrs.GetVerb() == constants.GetVerb {
			return nil
		}
		if cluster == testCluster && attrs.GetVerb() == constants.UpdateVerb && attrs.GetResource() == "changerequests" && attrs.GetSubresource() == "approvals" && attrs.GetNamespace() == testNamespace && user != "reader" {
			return nil
		}
		return errString("approval refused")
	})
	for _, tc := range []struct {
		user string
		want bool
	}{{"alice", false}, {"prior", false}, {"reader", false}, {"reviewer", true}} {
		recorder := perform(newManualRouter(), http.MethodGet, "/api/v1/cube/changerequests", tc.user, nil)
		var response struct{ Items []changeRequestRow }
		decodeInto(t, recorder, &response)
		if len(response.Items) != 1 || response.Items[0].Name != testChange || response.Items[0].CanApprove != tc.want {
			t.Fatalf("unexpected review list for %s: %s", tc.user, recorder.Body.String())
		}
	}
	change.Status.Phase = appv1.ChangeRequestPhaseAccepted
	if awaitingApproval(change, "reviewer") {
		t.Fatal("an accepted request cannot take a vote")
	}
}

func TestSandboxFinalDecision(t *testing.T) {
	c := changeRequestObject("owner")
	c.Spec.Source = appv1.ChangeSourceSandbox
	c.Status.ApprovalSnapshot = &appv1.ApprovalSnapshot{RequiredApprovers: 1}
	if !awaitingApproval(c, "owner") || awaitingApproval(c, "other") {
		t.Fatal("missing owner fallback")
	}
	c.Status.ApprovalSnapshot.FinalApprovers = []string{"alice", "bob"}
	if awaitingApproval(c, "owner") || !awaitingApproval(c, "alice") || !awaitingApproval(c, "bob") {
		t.Fatal("wrong final reviewers")
	}
	c.Status.Approvals = []appv1.ApprovalRecord{{User: "bob"}}
	if awaitingApproval(c, "alice") {
		t.Fatal("second decision must not be accepted")
	}
}

func TestSandboxDestinationWritesOnlyApprovedTargets(t *testing.T) {
	s, member := proposeSetup(t, validEvidence())
	objects := newFakeDynamic()
	withMemberReads(t, objects)
	ctx := context.Background()
	r, err := loadChangeSet(ctx, member, s.Status.SandboxNamespace, "change-0001")
	if err != nil {
		t.Fatal(err)
	}
	g := prodGroup()
	targets, err := sandboxDestination(ctx, s, g, r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Namespace != g.Namespace {
		t.Fatalf("targets: %+v", targets)
	}
	configs := objects.Resource(schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}).Namespace(g.Namespace)
	if _, err := configs.Get(ctx, "smoke", metav1.GetOptions{}); err == nil {
		t.Fatal("submission wrote formal resource")
	}
	if _, err := sandboxDestination(ctx, s, g, r, targets); err != nil {
		t.Fatal(err)
	}
	if _, err := configs.Get(ctx, "smoke", metav1.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := sandboxDestination(ctx, s, g, r, targets); err == nil {
		t.Fatal("create became an unapproved update")
	}
}
