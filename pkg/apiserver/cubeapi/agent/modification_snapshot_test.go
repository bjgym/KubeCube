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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/modification"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func modificationTechnicalPath(name string) string {
	return "/api/v1/cube/modificationrequests/" + modTestNamespace + "/" + name + "/technical"
}

func scaleBodyFor(name, key string, replicas int) string {
	return fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":%q,"replicas":%d,"reason":"capacity for a release","idempotencyKey":%q}`,
		modTestNamespace, name, replicas, key)
}

// withModificationRBACDecision replaces the live member RBAC decision for one
// test, including error outcomes. Existing tests use the bool-only helper in
// modification_test.go for decision flows.
func withModificationRBACDecision(t *testing.T, decide func(user, verb, resource, namespace string) (bool, error)) {
	t.Helper()
	previous := reviewModificationAction
	reviewModificationAction = func(_ context.Context, _, user string, attrs authorizationv1.ResourceAttributes) (bool, error) {
		return decide(user, attrs.Verb, attrs.Resource, attrs.Namespace)
	}
	t.Cleanup(func() { reviewModificationAction = previous })
}

func allowModificationReads(t *testing.T, user string) {
	t.Helper()
	withModificationRBAC(t, func(askUser, verb, resource, namespace string) bool {
		return askUser == user && verb == constants.GetVerb && resource == "deployments" && namespace == modTestNamespace
	})
}

func readModificationSnapshotConfigMap(t *testing.T, namespace, name string) *corev1.ConfigMap {
	t.Helper()
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	cm := &corev1.ConfigMap{}
	if err := cli.Direct().Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: name}, cm); err != nil {
		t.Fatalf("reading snapshot ConfigMap %s/%s: %v", namespace, name, err)
	}
	return cm
}

func storedModificationSnapshot(t *testing.T, request *appv1.ModificationRequest) modification.Snapshot {
	t.Helper()
	ref := request.Spec.Preview.SnapshotRef
	if ref == nil {
		t.Fatalf("request %s has no snapshotRef", request.Name)
	}
	cm := readModificationSnapshotConfigMap(t, ref.Namespace, ref.Name)
	raw, ok := cm.Data[modification.SnapshotContentKey]
	if !ok {
		t.Fatalf("snapshot ConfigMap %s/%s has no %s key", cm.Namespace, cm.Name, modification.SnapshotContentKey)
	}
	var snapshot modification.Snapshot
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		t.Fatalf("decoding stored snapshot: %v", err)
	}
	return snapshot
}

func decodeTechnical(t *testing.T, recorder *httptest.ResponseRecorder) modificationTechnical {
	t.Helper()
	var answer modificationTechnical
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decoding technical response %q: %v", recorder.Body.String(), err)
	}
	return answer
}

type apiErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func decodeAPIError(t *testing.T, recorder *httptest.ResponseRecorder) apiErrorBody {
	t.Helper()
	var body apiErrorBody
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding error response %q: %v", recorder.Body.String(), err)
	}
	if body.Code != recorder.Code {
		t.Errorf("error code field = %d, HTTP status = %d: %s", body.Code, recorder.Code, recorder.Body.String())
	}
	return body
}

func assertTextContains(t *testing.T, text, want string) {
	t.Helper()
	if !strings.Contains(text, want) {
		t.Errorf("text does not contain %q:\n%s", want, text)
	}
}

func assertTextOmits(t *testing.T, text, unwanted string) {
	t.Helper()
	if strings.Contains(text, unwanted) {
		t.Errorf("text unexpectedly contains %q:\n%s", unwanted, text)
	}
}

func diffHasChangedLine(diff string, sign byte, want string) bool {
	for _, line := range strings.Split(diff, "\n") {
		if len(line) > 1 && line[0] == sign && strings.Contains(line[1:], want) {
			return true
		}
	}
	return false
}

func TestModificationSnapshotCreatedAndTechnicalEndpointReturnsIt(t *testing.T) {
	recorder, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	var readCalls []string
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		readCalls = append(readCalls, fmt.Sprintf("%s:%s:%s:%s", user, verb, resource, namespace))
		return user == "alice" && verb == constants.GetVerb && resource == "deployments" && namespace == modTestNamespace
	})

	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("tech-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	request := getModification(t, session.Namespace, receipt.RequestID)

	ref := request.Spec.Preview.SnapshotRef
	if ref == nil {
		t.Fatal("the request carries no snapshotRef")
	}
	wantName := modification.SnapshotConfigMapName(request.Name)
	if ref.Namespace != session.Namespace || ref.Name != wantName {
		t.Fatalf("snapshotRef = %+v, want %s/%s", ref, session.Namespace, wantName)
	}
	cm := readModificationSnapshotConfigMap(t, ref.Namespace, ref.Name)
	if ref.UID != string(cm.UID) {
		t.Errorf("snapshotRef.UID = %q, ConfigMap UID = %q", ref.UID, cm.UID)
	}
	if cm.Labels[modificationSnapshotRequestLabel] != request.Name {
		t.Errorf("snapshot request label = %q, want %q", cm.Labels[modificationSnapshotRequestLabel], request.Name)
	}
	if cm.Labels[constants.LabelSessionUID] != string(session.UID) {
		t.Errorf("snapshot session label = %q, want %q", cm.Labels[constants.LabelSessionUID], session.UID)
	}
	if _, ok := cm.Data[modification.SnapshotContentKey]; !ok {
		t.Fatalf("snapshot ConfigMap has no %s key: %v", modification.SnapshotContentKey, cm.Data)
	}

	// The immutable preview that the digest binds includes the snapshot ref.
	digest, err := modification.RequestDigest(request.Name, request.Spec.Target, request.Spec.Operation, request.Spec.Preview, request.Spec.RequestedTimeout)
	if err != nil {
		t.Fatalf("recomputing RequestDigest: %v", err)
	}
	if digest != request.Spec.RequestDigest {
		t.Errorf("request digest = %q, recomputed = %q; the snapshot ref must be bound", request.Spec.RequestDigest, digest)
	}

	snapshot := storedModificationSnapshot(t, request)
	if snapshot.Truncated {
		t.Fatal("small snapshot was marked truncated")
	}
	assertTextContains(t, snapshot.Before, "kind: Deployment")
	assertTextContains(t, snapshot.Before, "name: web")
	assertTextContains(t, snapshot.Before, "replicas: 2")
	assertTextContains(t, snapshot.After, "replicas: 3")
	assertTextOmits(t, snapshot.Before, "managedFields")
	assertTextOmits(t, snapshot.Before, "resourceVersion")
	assertTextOmits(t, snapshot.Before, "creationTimestamp")
	if !diffHasChangedLine(snapshot.Diff, '-', "replicas: 2") || !diffHasChangedLine(snapshot.Diff, '+', "replicas: 3") {
		t.Fatalf("scale snapshot diff:\n%s", snapshot.Diff)
	}

	recorded := perform(newManualRouter(), http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if recorded.Code != http.StatusOK {
		t.Fatalf("GET technical = %d, want 200: %s", recorded.Code, recorded.Body.String())
	}
	answer := decodeTechnical(t, recorded)
	if answer.RequestID != request.Name {
		t.Errorf("requestId = %q, want %q", answer.RequestID, request.Name)
	}
	if answer.Target != request.Spec.Target {
		t.Errorf("target = %+v, want %+v", answer.Target, request.Spec.Target)
	}
	if answer.Snapshot != snapshot {
		t.Errorf("served snapshot does not match the stored snapshot")
	}
	if answer.Note != modificationTechnicalNote {
		t.Errorf("note = %q, want %q", answer.Note, modificationTechnicalNote)
	}
	if len(readCalls) != 1 || readCalls[0] != "alice:get:deployments:"+modTestNamespace {
		t.Errorf("live read RBAC calls = %v, want exactly alice get deployments in the target namespace", readCalls)
	}
	if len(recorder.calls) != 0 {
		t.Fatalf("the technical endpoint wrote to the member: %+v", recorder.calls)
	}
	// The raw ConfigMap object is not exposed; only the snapshot fields are.
	assertTextOmits(t, recorded.Body.String(), `"data":`)
	assertTextOmits(t, recorded.Body.String(), modificationSnapshotRequestLabel)
}

func TestModificationTechnicalRequiresReadRBACAndVisibility(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	readAllowed := true
	readErr := error(nil)
	var readUsers []string
	withModificationRBACDecision(t, func(user, verb, resource, namespace string) (bool, error) {
		if verb != constants.GetVerb || resource != "deployments" || namespace != modTestNamespace {
			return false, nil
		}
		readUsers = append(readUsers, user)
		if readErr != nil {
			return false, readErr
		}
		return readAllowed, nil
	})

	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("guard-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	name := decodeReceipt(t, submitted).RequestID
	human := newManualRouter()

	// The owner with live read RBAC sees the technical details.
	allowed := perform(human, http.MethodGet, modificationTechnicalPath(name), "alice", nil)
	if allowed.Code != http.StatusOK {
		t.Fatalf("owner with read RBAC = %d, want 200: %s", allowed.Code, allowed.Body.String())
	}

	// A foreign caller cannot read them even though the read RBAC stub would
	// allow the read: visibility is checked first.
	readUsers = nil
	foreign := perform(human, http.MethodGet, modificationTechnicalPath(name), "erin", nil)
	if foreign.Code != http.StatusForbidden {
		t.Fatalf("foreign caller = %d, want 403: %s", foreign.Code, foreign.Body.String())
	}
	if len(readUsers) != 0 {
		t.Errorf("a foreign caller reached the read RBAC check: %v", readUsers)
	}

	// Target and platform administrators cannot open a private snapshot.
	for _, caller := range []string{"bob", "carol"} {
		denied := perform(human, http.MethodGet, modificationTechnicalPath(name), caller, nil)
		if denied.Code != http.StatusForbidden || len(readUsers) > 0 {
			t.Fatalf("private snapshot leaked to %s: %d", caller, denied.Code)
		}
	}

	// Without the live read permission the response is a forbidden refusal.
	readAllowed = false
	denied := perform(human, http.MethodGet, modificationTechnicalPath(name), "alice", nil)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("owner without read RBAC = %d, want 403: %s", denied.Code, denied.Body.String())
	}
	if body := decodeAPIError(t, denied); !strings.Contains(body.Message, "read RBAC") {
		t.Errorf("refusal message = %q, want it to name read RBAC", body.Message)
	}

	// An RBAC check that cannot be completed fails closed with 503.
	readErr = errors.New("authorizer unavailable")
	unavailable := perform(human, http.MethodGet, modificationTechnicalPath(name), "alice", nil)
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("read RBAC error = %d, want 503: %s", unavailable.Code, unavailable.Body.String())
	}
	if body := decodeAPIError(t, unavailable); !strings.Contains(body.Message, "could not be checked") {
		t.Errorf("refusal message = %q, want it to name the failed check", body.Message)
	}
}

func TestModificationTechnicalRequiresCallerAndExistingRequest(t *testing.T) {
	_, _ = modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	human := newManualRouter()

	unauthenticated := perform(human, http.MethodGet, modificationTechnicalPath("mr-missing"), "", nil)
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("technical without caller = %d, want 401: %s", unauthenticated.Code, unauthenticated.Body.String())
	}

	missing := perform(human, http.MethodGet, modificationTechnicalPath("mr-missing"), "alice", nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("technical for a missing request = %d, want 404: %s", missing.Code, missing.Body.String())
	}
}

func TestModificationSnapshotsForAllFourTools(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	allowModificationReads(t, "alice")
	agentRouter := newModificationAgentRouter(session)
	human := newManualRouter()

	imageBody := fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","container":"web","image":"example/web:2","reason":"update the image","idempotencyKey":"all-image"}`,
		modTestNamespace)
	restartBody := fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","reason":"roll the pods","idempotencyKey":"all-restart"}`,
		modTestNamespace)
	deleteBody := fmt.Sprintf(`{"namespace":%q,"apiVersion":"apps/v1","kind":"Deployment","name":"web","reason":"retire the workload","idempotencyKey":"all-delete"}`,
		modTestNamespace)

	cases := []struct {
		name   string
		action string
		body   string
		check  func(t *testing.T, request *appv1.ModificationRequest, snapshot modification.Snapshot)
	}{
		{
			name: "scale", action: agentapi.ModificationActionScale, body: scaleBody("all-scale", 3),
			check: func(t *testing.T, _ *appv1.ModificationRequest, snapshot modification.Snapshot) {
				assertTextContains(t, snapshot.Before, "replicas: 2")
				assertTextContains(t, snapshot.After, "replicas: 3")
				if !diffHasChangedLine(snapshot.Diff, '-', "replicas: 2") || !diffHasChangedLine(snapshot.Diff, '+', "replicas: 3") {
					t.Fatalf("scale diff:\n%s", snapshot.Diff)
				}
			},
		},
		{
			name: "set-container-image", action: agentapi.ModificationActionSetContainerImage, body: imageBody,
			check: func(t *testing.T, _ *appv1.ModificationRequest, snapshot modification.Snapshot) {
				assertTextContains(t, snapshot.Before, "image: example/web:1")
				assertTextContains(t, snapshot.After, "image: example/web:2")
				if !diffHasChangedLine(snapshot.Diff, '-', "image: example/web:1") || !diffHasChangedLine(snapshot.Diff, '+', "image: example/web:2") {
					t.Fatalf("image diff:\n%s", snapshot.Diff)
				}
			},
		},
		{
			name: "restart", action: agentapi.ModificationActionRestart, body: restartBody,
			check: func(t *testing.T, request *appv1.ModificationRequest, snapshot modification.Snapshot) {
				annotation := modification.RestartAnnotationKey + ": " + request.Name
				assertTextOmits(t, snapshot.Before, modification.RestartAnnotationKey)
				assertTextContains(t, snapshot.After, annotation)
				if !diffHasChangedLine(snapshot.Diff, '+', annotation) {
					t.Fatalf("restart diff does not carry the exact annotation value:\n%s", snapshot.Diff)
				}
			},
		},
		{
			name: "delete", action: agentapi.ModificationActionDelete, body: deleteBody,
			check: func(t *testing.T, _ *appv1.ModificationRequest, snapshot modification.Snapshot) {
				assertTextContains(t, snapshot.Before, "kind: Deployment")
				if snapshot.After != "" {
					t.Errorf("delete snapshot carries After YAML: %q", snapshot.After)
				}
				assertTextContains(t, snapshot.Diff, "+++ /dev/null")
				if !diffHasChangedLine(snapshot.Diff, '-', "kind: Deployment") || !diffHasChangedLine(snapshot.Diff, '-', "name: web") {
					t.Fatalf("delete diff does not show the removal:\n%s", snapshot.Diff)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			submitted := submitModification(t, agentRouter, tc.action, tc.body)
			if submitted.Code != http.StatusAccepted {
				t.Fatalf("submit = %d, want 202: %s", submitted.Code, submitted.Body.String())
			}
			receipt := decodeReceipt(t, submitted)
			request := getModification(t, session.Namespace, receipt.RequestID)
			if request.Spec.Preview.SnapshotRef == nil {
				t.Fatal("submitted request carries no snapshotRef")
			}
			snapshot := storedModificationSnapshot(t, request)
			if snapshot.Truncated {
				t.Fatal("snapshot was unexpectedly truncated")
			}
			assertTextOmits(t, snapshot.Before, "managedFields")
			assertTextOmits(t, snapshot.Before, "resourceVersion")
			assertTextOmits(t, snapshot.Before, "creationTimestamp")
			assertTextOmits(t, snapshot.Before, "kind: Secret")
			tc.check(t, request, snapshot)

			recorded := perform(human, http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
			if recorded.Code != http.StatusOK {
				t.Fatalf("GET technical = %d, want 200: %s", recorded.Code, recorded.Body.String())
			}
			if answer := decodeTechnical(t, recorded); answer.Snapshot != snapshot {
				t.Errorf("served snapshot differs from the stored snapshot for %s", tc.name)
			}
		})
	}
}

func TestModificationOversizedSnapshotIsOmittedWithoutFailingSubmission(t *testing.T) {
	big := modTestGroupMemberDeployment(modTestNamespace, "big", 2, "big-uid")
	big.Annotations = map[string]string{"huge": strings.Repeat("x", modification.MaxSnapshotBytes+4096)}
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, []client.Object{big})
	allowModificationReads(t, "alice")

	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBodyFor("big", "oversized-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("oversized submission = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	receipt := decodeReceipt(t, submitted)
	if receipt.Phase != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("receipt phase = %q, want PendingUser", receipt.Phase)
	}
	request := getModification(t, session.Namespace, receipt.RequestID)
	if request.Spec.Preview.SnapshotRef != nil {
		t.Fatalf("oversized request carries snapshotRef = %+v", request.Spec.Preview.SnapshotRef)
	}

	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	cm := &corev1.ConfigMap{}
	if err := cli.Direct().Get(context.Background(), types.NamespacedName{
		Namespace: session.Namespace, Name: modification.SnapshotConfigMapName(request.Name),
	}, cm); !apierrors.IsNotFound(err) {
		t.Fatalf("oversized snapshot ConfigMap lookup error = %v, want NotFound", err)
	}

	// The technical endpoint tells the console why no details exist rather
	// than treating the request as invalid or reading the live target.
	recorded := perform(newManualRouter(), http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if recorded.Code != http.StatusConflict {
		t.Fatalf("technical for an omitted snapshot = %d, want 409: %s", recorded.Code, recorded.Body.String())
	}
	body := decodeAPIError(t, recorded)
	if !strings.Contains(body.Message, "no technical snapshot") || !strings.Contains(body.Message, "size limit") {
		t.Errorf("refusal message = %q, want it to explain the omitted oversized snapshot", body.Message)
	}
}

func TestModificationSnapshotReplayDoesNotRegenerate(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	allowModificationReads(t, "alice")
	router := newModificationAgentRouter(session)
	body := scaleBody("replay-1", 3)

	first := submitModification(t, router, agentapi.ModificationActionScale, body)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first submit = %d: %s", first.Code, first.Body.String())
	}
	request := getModification(t, session.Namespace, decodeReceipt(t, first).RequestID)
	original := storedModificationSnapshot(t, request)
	originalCM := readModificationSnapshotConfigMap(t, request.Spec.Preview.SnapshotRef.Namespace, request.Spec.Preview.SnapshotRef.Name)

	// Remove the live target. A replay must answer from the stored record and
	// must not read or regenerate the snapshot from the live object.
	member := clients.Interface().Kubernetes(testCluster).Direct()
	live := &unstructured.Unstructured{}
	live.SetGroupVersionKind(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"})
	if err := member.Get(context.Background(), types.NamespacedName{Namespace: modTestNamespace, Name: "web"}, live); err != nil {
		t.Fatalf("reading the live deployment: %v", err)
	}
	if err := member.Delete(context.Background(), live); err != nil {
		t.Fatalf("removing the live deployment: %v", err)
	}

	second := submitModification(t, router, agentapi.ModificationActionScale, body)
	if second.Code != http.StatusAccepted {
		t.Fatalf("replay submit = %d: %s", second.Code, second.Body.String())
	}
	replayed := decodeReceipt(t, second)
	if replayed.RequestID != request.Name {
		t.Fatalf("replay request ID = %q, want %q", replayed.RequestID, request.Name)
	}
	if items := listModifications(t, "alice"); len(items) != 1 {
		t.Fatalf("after replay the owner sees %d requests, want 1", len(items))
	}

	current := getModification(t, session.Namespace, request.Name)
	if got := storedModificationSnapshot(t, current); got != original {
		t.Errorf("replay changed the stored snapshot")
	}
	afterCM := readModificationSnapshotConfigMap(t, originalCM.Namespace, originalCM.Name)
	if afterCM.Data[modification.SnapshotContentKey] != originalCM.Data[modification.SnapshotContentKey] {
		t.Error("replay rewrote the snapshot ConfigMap data")
	}
	cmList := &corev1.ConfigMapList{}
	if err := mustPivotClient(t).Direct().List(context.Background(), cmList, client.InNamespace(session.Namespace), client.MatchingLabels{modificationSnapshotRequestLabel: request.Name}); err != nil {
		t.Fatalf("listing snapshot ConfigMaps: %v", err)
	}
	if len(cmList.Items) != 1 {
		t.Errorf("snapshot ConfigMaps for the request = %d, want 1", len(cmList.Items))
	}

	// The stored evidence still answers, unchanged by the live move.
	recorded := perform(newManualRouter(), http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if recorded.Code != http.StatusOK {
		t.Fatalf("GET technical after replay = %d: %s", recorded.Code, recorded.Body.String())
	}
	if answer := decodeTechnical(t, recorded); answer.Snapshot != original {
		t.Error("technical endpoint returned regenerated snapshot after replay")
	}
}

func mustPivotClient(t *testing.T) mgrclient.Client {
	t.Helper()
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	return cli
}

func TestModificationTechnicalSnapshotAbsentOrMalformed(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	allowModificationReads(t, "alice")
	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("gone-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	request := getModification(t, session.Namespace, decodeReceipt(t, submitted).RequestID)
	ref := request.Spec.Preview.SnapshotRef
	if ref == nil {
		t.Fatal("request has no snapshotRef")
	}
	cli := mustPivotClient(t)
	human := newManualRouter()

	// A snapshot that disappeared after approval is a clear conflict, not a
	// request to re-read the live object and not a 500.
	cm := readModificationSnapshotConfigMap(t, ref.Namespace, ref.Name)
	if err := cli.Direct().Delete(context.Background(), cm); err != nil {
		t.Fatalf("deleting the snapshot ConfigMap: %v", err)
	}
	missing := perform(human, http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if missing.Code != http.StatusConflict {
		t.Fatalf("technical with a missing snapshot = %d, want 409: %s", missing.Code, missing.Body.String())
	}
	if body := decodeAPIError(t, missing); !strings.Contains(body.Message, "no longer available") {
		t.Errorf("missing-snapshot message = %q", body.Message)
	}

	replacement := newModificationSnapshotConfigMap(session, request.Name, ref.Name, []byte("not-json"))
	if err := cli.Direct().Create(context.Background(), replacement); err != nil {
		t.Fatalf("recreating a malformed snapshot: %v", err)
	}
	malformed := perform(human, http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if malformed.Code != http.StatusConflict {
		t.Fatalf("technical with malformed snapshot = %d, want 409: %s", malformed.Code, malformed.Body.String())
	}
	if body := decodeAPIError(t, malformed); !strings.Contains(body.Message, "not readable") {
		t.Errorf("malformed-snapshot message = %q", body.Message)
	}

	// A stored oversized marker is refused explicitly; a normal torn-down
	// ConfigMap never carries content in that state.
	truncated, err := json.Marshal(modification.Snapshot{Truncated: true})
	if err != nil {
		t.Fatalf("encoding truncated snapshot: %v", err)
	}
	if err := cli.Direct().Delete(context.Background(), replacement); err != nil {
		t.Fatalf("deleting malformed snapshot: %v", err)
	}
	truncatedCM := newModificationSnapshotConfigMap(session, request.Name, ref.Name, truncated)
	if err := cli.Direct().Create(context.Background(), truncatedCM); err != nil {
		t.Fatalf("creating truncated snapshot marker: %v", err)
	}
	omitted := perform(human, http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if omitted.Code != http.StatusConflict {
		t.Fatalf("technical with truncated marker = %d, want 409: %s", omitted.Code, omitted.Body.String())
	}
	if body := decodeAPIError(t, omitted); !strings.Contains(body.Message, "omitted") {
		t.Errorf("truncated-snapshot message = %q", body.Message)
	}

	// A ConfigMap that is not tied to the request is refused even though the
	// request still points at its name.
	if err := cli.Direct().Delete(context.Background(), truncatedCM); err != nil {
		t.Fatalf("deleting truncated snapshot marker: %v", err)
	}
	foreign := newModificationSnapshotConfigMap(session, "someone-else", ref.Name, []byte(`{"before":"a","diff":"b","truncated":false}`))
	foreign.Labels[modificationSnapshotRequestLabel] = "someone-else"
	if err := cli.Direct().Create(context.Background(), foreign); err != nil {
		t.Fatalf("creating foreign snapshot: %v", err)
	}
	unrelated := perform(human, http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if unrelated.Code != http.StatusConflict {
		t.Fatalf("technical with a foreign snapshot = %d, want 409: %s", unrelated.Code, unrelated.Body.String())
	}
	if body := decodeAPIError(t, unrelated); !strings.Contains(body.Message, "not usable") {
		t.Errorf("foreign-snapshot message = %q", body.Message)
	}
}

func TestModificationSnapshotOrphanIsReplacedOnRetry(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	allowModificationReads(t, "alice")
	const key = "orphan-1"
	requestName, err := agentapi.RequestName(constants.RequestIDPrefixModification, string(session.UID), key)
	if err != nil {
		t.Fatalf("RequestName: %v", err)
	}
	cli := mustPivotClient(t)
	orphan := newModificationSnapshotConfigMap(session, requestName, modification.SnapshotConfigMapName(requestName),
		[]byte(`{"before":"stale","diff":"stale","truncated":false}`))
	if err := cli.Direct().Create(context.Background(), orphan); err != nil {
		t.Fatalf("creating orphan snapshot: %v", err)
	}

	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody(key, 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit over an orphan snapshot = %d, want 202: %s", submitted.Code, submitted.Body.String())
	}
	request := getModification(t, session.Namespace, requestName)
	if request.Spec.Preview.SnapshotRef == nil || request.Spec.Preview.SnapshotRef.Name != modification.SnapshotConfigMapName(requestName) {
		t.Fatalf("snapshotRef = %+v", request.Spec.Preview.SnapshotRef)
	}
	snapshot := storedModificationSnapshot(t, request)
	assertTextContains(t, snapshot.Before, "kind: Deployment")
	if strings.Contains(snapshot.Before, "stale") || snapshot.Diff == "stale" {
		t.Fatal("the orphan snapshot content was adopted instead of replaced")
	}

	recorded := perform(newManualRouter(), http.MethodGet, modificationTechnicalPath(request.Name), "alice", nil)
	if recorded.Code != http.StatusOK {
		t.Fatalf("GET technical over the refreshed snapshot = %d: %s", recorded.Code, recorded.Body.String())
	}
}

func TestModificationEmptyStatusRecoveryKeepsSnapshot(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	allowModificationReads(t, "alice")
	router := newModificationAgentRouter(session)
	body := scaleBody("recover-1", 3)

	first := submitModification(t, router, agentapi.ModificationActionScale, body)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first submit = %d: %s", first.Code, first.Body.String())
	}
	request := getModification(t, session.Namespace, decodeReceipt(t, first).RequestID)
	ref := request.Spec.Preview.SnapshotRef
	if ref == nil {
		t.Fatal("request has no snapshotRef")
	}
	original := storedModificationSnapshot(t, request)
	originalData := readModificationSnapshotConfigMap(t, ref.Namespace, ref.Name).Data[modification.SnapshotContentKey]

	// Simulate the status write not landing: the immutable spec, including
	// the approved snapshot reference, is already stored.
	request.Status = appv1.ModificationRequestStatus{}
	if err := mustPivotClient(t).Direct().Status().Update(context.Background(), request); err != nil {
		t.Fatalf("clearing the initial status: %v", err)
	}

	second := submitModification(t, router, agentapi.ModificationActionScale, body)
	if second.Code != http.StatusAccepted {
		t.Fatalf("recovery submit = %d: %s", second.Code, second.Body.String())
	}
	recovered := decodeReceipt(t, second)
	if recovered.RequestID != request.Name || recovered.Phase != string(appv1.ModificationRequestPhasePendingUser) {
		t.Fatalf("recovered receipt = %+v, want the same request initialized PendingUser", recovered)
	}
	current := getModification(t, session.Namespace, request.Name)
	if current.Spec.Preview.SnapshotRef == nil || *current.Spec.Preview.SnapshotRef != *ref {
		t.Fatalf("recovery rewrote snapshotRef: %+v, want %+v", current.Spec.Preview.SnapshotRef, ref)
	}
	if got := storedModificationSnapshot(t, current); got != original {
		t.Error("recovery changed the stored snapshot")
	}
	if got := readModificationSnapshotConfigMap(t, ref.Namespace, ref.Name).Data[modification.SnapshotContentKey]; got != originalData {
		t.Error("recovery rewrote the snapshot ConfigMap")
	}
}

func TestCleanupModificationSnapshotRespectsReferencingRequest(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	cli := mustPivotClient(t)
	ctx := context.Background()
	create := func(requestName string) (*appv1.ObjectRef, *corev1.ConfigMap) {
		cm := newModificationSnapshotConfigMap(session, requestName, modification.SnapshotConfigMapName(requestName),
			[]byte(`{"before":"a","diff":"b","truncated":false}`))
		if err := cli.Direct().Create(ctx, cm); err != nil {
			t.Fatalf("creating snapshot for %s: %v", requestName, err)
		}
		return modificationSnapshotRef(cm), cm
	}
	exists := func(name string) bool {
		err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: name}, &corev1.ConfigMap{})
		if err == nil {
			return true
		}
		if apierrors.IsNotFound(err) {
			return false
		}
		t.Fatalf("reading ConfigMap %s: %v", name, err)
		return false
	}

	// A snapshot created by an attempt whose request never appeared is removed.
	unreferenced, _ := create("mr-cleanup-unreferenced")
	cleanupModificationSnapshot(ctx, cli, unreferenced, nil)
	if exists(unreferenced.Name) {
		t.Error("an unreferenced snapshot was not cleaned up")
	}

	// A snapshot the existing request points at is kept.
	kept, _ := create("mr-cleanup-kept")
	existing := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-cleanup-kept", Namespace: session.Namespace},
		Spec: appv1.ModificationRequestSpec{
			Preview: appv1.ModificationPreview{SnapshotRef: kept},
		},
	}
	cleanupModificationSnapshot(ctx, cli, kept, existing)
	if !exists(kept.Name) {
		t.Error("cleanup deleted the snapshot an existing request references")
	}

	// A different request does not keep another request's snapshot alive.
	other, _ := create("mr-cleanup-other")
	cleanupModificationSnapshot(ctx, cli, other, existing)
	if exists(other.Name) {
		t.Error("cleanup kept a snapshot the existing request does not reference")
	}
}

func TestModificationSnapshotBindAddsRequestOwnershipWhenUIDKnown(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	cli := mustPivotClient(t)
	requestName := "mr-bind-test"
	cm := newModificationSnapshotConfigMap(session, requestName, modification.SnapshotConfigMapName(requestName),
		[]byte(`{"before":"a","diff":"b","truncated":false}`))
	if err := cli.Direct().Create(context.Background(), cm); err != nil {
		t.Fatalf("creating snapshot ConfigMap: %v", err)
	}
	request := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: requestName, Namespace: session.Namespace, UID: types.UID("request-uid-1")},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
			Preview:    appv1.ModificationPreview{SnapshotRef: modificationSnapshotRef(cm)},
		},
	}
	bindModificationSnapshot(context.Background(), cli, request)

	bound := readModificationSnapshotConfigMap(t, cm.Namespace, cm.Name)
	if len(bound.OwnerReferences) != 1 {
		t.Fatalf("ownerReferences = %+v, want one request owner", bound.OwnerReferences)
	}
	owner := bound.OwnerReferences[0]
	if owner.Kind != modificationRequestKind || owner.Name != requestName || owner.UID != request.UID || owner.APIVersion != appv1.GroupVersion.String() {
		t.Errorf("ownerReference = %+v, want the ModificationRequest %s with its UID", owner, requestName)
	}
	if bound.Annotations[modificationSnapshotRequestUIDAnnotation] != string(request.UID) {
		t.Errorf("request UID annotation = %q, want %q", bound.Annotations[modificationSnapshotRequestUIDAnnotation], request.UID)
	}

	// With no request UID (the fake API server) nothing is fabricated.
	unbound := newModificationSnapshotConfigMap(session, "mr-unbound", modification.SnapshotConfigMapName("mr-unbound"),
		[]byte(`{"before":"a","diff":"b","truncated":false}`))
	if err := cli.Direct().Create(context.Background(), unbound); err != nil {
		t.Fatalf("creating unbound snapshot ConfigMap: %v", err)
	}
	noUID := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-unbound", Namespace: session.Namespace},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
			Preview:    appv1.ModificationPreview{SnapshotRef: modificationSnapshotRef(unbound)},
		},
	}
	bindModificationSnapshot(context.Background(), cli, noUID)
	stored := readModificationSnapshotConfigMap(t, unbound.Namespace, unbound.Name)
	if len(stored.OwnerReferences) != 0 || stored.Annotations[modificationSnapshotRequestUIDAnnotation] != "" {
		t.Errorf("binding with no request UID fabricated ownership: %+v %v", stored.OwnerReferences, stored.Annotations)
	}
}

func TestTargetReadRBACUsesGetOnExactTargetKind(t *testing.T) {
	previous := reviewModificationAction
	t.Cleanup(func() { reviewModificationAction = previous })
	var calls []string
	reviewModificationAction = func(_ context.Context, cluster, user string, a authorizationv1.ResourceAttributes) (bool, error) {
		calls = append(calls, fmt.Sprintf("%s/%s/%s/%s/%s/%s/%s/%s/%s", cluster, user, a.Verb, a.Group, a.Version, a.Resource, a.Subresource, a.Namespace, a.Name))
		return true, nil
	}
	for _, tc := range []struct {
		kind, resource string
	}{
		{"Deployment", "deployments"},
		{"StatefulSet", "statefulsets"},
		{"DaemonSet", "daemonsets"},
	} {
		allowed, err := targetReadRBAC(context.Background(), testCluster, "alice", tc.kind, "shop", "web")
		if err != nil || !allowed {
			t.Fatalf("targetReadRBAC(%s) = %v, %v; want true, nil", tc.kind, allowed, err)
		}
		want := fmt.Sprintf("%s/alice/get/apps/v1/%s//shop/web", testCluster, tc.resource)
		if got := calls[len(calls)-1]; got != want {
			t.Errorf("targetReadRBAC(%s) call = %q, want %q", tc.kind, got, want)
		}
	}
	if _, err := targetReadRBAC(context.Background(), testCluster, "alice", "Secret", "shop", "web"); err == nil {
		t.Error("targetReadRBAC(Secret) must refuse an unlisted kind")
	}
}

func TestAgentReceiptsDoNotExposeModificationSnapshot(t *testing.T) {
	_, session := modTestPlatform(t, appv1.EnvironmentDev, nil, nil)
	allowModificationReads(t, "alice")
	submitted := submitModification(t, newModificationAgentRouter(session), agentapi.ModificationActionScale, scaleBody("agent-1", 3))
	if submitted.Code != http.StatusAccepted {
		t.Fatalf("submit = %d: %s", submitted.Code, submitted.Body.String())
	}
	request := getModification(t, session.Namespace, decodeReceipt(t, submitted).RequestID)
	snapshot := storedModificationSnapshot(t, request)

	agentSession := *session
	agentSession.Spec.Tools = append(append([]appv1.ToolName{}, session.Spec.Tools...), appv1.ToolListRequests, appv1.ToolGetRequest)
	router := newSurfaceRouter(&agentSession, stubResolver{})

	listed := perform(router, http.MethodGet, agentapi.Requests()+"?kind=ModificationRequest", "", nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("agent list requests = %d: %s", listed.Code, listed.Body.String())
	}
	var list struct {
		Total int                `json:"total"`
		Items []agentapi.Receipt `json:"items"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &list); err != nil {
		t.Fatalf("decoding agent request list: %v", err)
	}
	if list.Total != 1 || len(list.Items) != 1 || list.Items[0].RequestID != request.Name {
		t.Fatalf("agent request list = %+v, want the one receipt for %s", list, request.Name)
	}

	fetched := perform(router, http.MethodGet, agentapi.Requests()+"/"+request.Name, "", nil)
	if fetched.Code != http.StatusOK {
		t.Fatalf("agent get request = %d: %s", fetched.Code, fetched.Body.String())
	}
	for _, body := range []string{listed.Body.String(), fetched.Body.String()} {
		assertTextOmits(t, body, "snapshot")
		assertTextOmits(t, body, "before")
		assertTextOmits(t, body, "diff")
		assertTextOmits(t, body, snapshot.Before)
		assertTextOmits(t, body, "replicas: 2")
	}
}
