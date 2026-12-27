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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// agentSessionWithTools is the test session with an allowlist the request tools
// need. The catalogue's default list is not used: a test that asked for a tool
// the session does not carry would be refused before it reached the handler.
func agentSessionWithTools(tools ...appv1.ToolName) *appv1.AgentSession {
	session := sessionObject("uid-1", appv1.SessionPhaseReady, "jti-1")
	session.Spec.Tools = tools
	return session
}

func permissionRequestObject(uid, name string, phase appv1.PermissionRequestPhase) *appv1.PermissionRequest {
	return &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, UID: types.UID("pr-uid-" + name)},
		Spec: appv1.PermissionRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: uid},
			Namespaces: []string{testNamespace},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource},
			Reason:     "read the deployment",
		},
		Status: appv1.PermissionRequestStatus{Phase: phase},
	}
}

func decodeAnswer(t *testing.T, body []byte, into interface{}) {
	t.Helper()
	if err := json.Unmarshal(body, into); err != nil {
		t.Fatalf("decoding %q: %v", string(body), err)
	}
}

// requestSubmissionBody is one well-formed request_permission body.
func requestSubmissionBody(key string, tools []string, reason string) []byte {
	body := map[string]interface{}{
		"namespaces":     []string{testNamespace},
		"target":         map[string]interface{}{"kinds": []string{"apps/v1/Deployment"}},
		"tools":          tools,
		"reason":         reason,
		"ttl":            "1h",
		"idempotencyKey": key,
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return encoded
}

// newAgentRouter is the surface behind the same stand-in for the session
// middleware the other surface tests use.
func newAgentRouter(session *appv1.AgentSession) http.Handler {
	return newSurfaceRouter(session, stubResolver{})
}

func readPermissionRequestObject(t *testing.T, namespace, name string) *appv1.PermissionRequest {
	t.Helper()
	stored := &appv1.PermissionRequest{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(
		context.Background(), clientKey(namespace, name), stored); err != nil {
		t.Fatalf("reading %s/%s: %v", namespace, name, err)
	}
	return stored
}

func modificationRequestObject(uid, name string, phase appv1.ModificationRequestPhase) *appv1.ModificationRequest {
	deadline := metav1.NewTime(time.Now().Add(10 * time.Minute).Truncate(time.Second))
	return &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: testNamespace,
			UID:       types.UID("mr-uid-" + name),
		},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: uid},
			Target: appv1.ModificationTarget{
				Cluster:         testCluster,
				APIVersion:      "apps/v1",
				Kind:            "Deployment",
				Namespace:       testNamespace,
				Name:            "web",
				UID:             "deploy-uid-1",
				ResourceVersion: "1",
			},
			Operation:      appv1.ModificationOperation{Tool: "request_scale_workload", Version: "v1"},
			RequestDigest:  "sha256:req",
			IdempotencyKey: "mod-1",
			ArgsDigest:     "sha256:args",
		},
		Status: appv1.ModificationRequestStatus{
			Phase:            phase,
			DecisionDeadline: &deadline,
		},
	}
}

func readModificationRequestObject(t *testing.T, namespace, name string) *appv1.ModificationRequest {
	t.Helper()
	stored := &appv1.ModificationRequest{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(
		context.Background(), clientKey(namespace, name), stored); err != nil {
		t.Fatalf("reading %s/%s: %v", namespace, name, err)
	}
	return stored
}

// The receipt is what a submit tool answers with, so a recorded request has to
// answer with the id a caller polls, before any person has looked at it.
func TestCreatePermissionRequestAnswersAReceipt(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolRequestPermission, appv1.ToolGetResource)
	startPlatform(t, []client.Object{session}, nil)
	router := newAgentRouter(session)

	recorder := perform(router, http.MethodPost, agentapi.PermissionRequests(), "", requestSubmissionBody("perm-1", []string{"get_resource"}, "read the deployment"))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("POST permission request = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	var answer agentapi.Receipt
	decodeAnswer(t, recorder.Body.Bytes(), &answer)
	if answer.RequestID == "" || !strings.HasPrefix(answer.RequestID, constants.RequestIDPrefixPermission+"-") {
		t.Errorf("requestId = %q, want a deterministic permission request name", answer.RequestID)
	}
	if answer.Kind != agentapi.RequestKindPermission || answer.Phase != "Pending" {
		t.Errorf("answer = %+v, want a pending permission request", answer)
	}
	if answer.NextAction != agentapi.ActionAwait {
		t.Errorf("next action = %q, want await", answer.NextAction)
	}

	stored := readPermissionRequestObject(t, testNamespace, answer.RequestID)
	if stored.Labels[constants.LabelSessionUID] != "uid-1" {
		t.Errorf("the request's session label = %q, want the session UID", stored.Labels[constants.LabelSessionUID])
	}
	if stored.Spec.SessionRef.UID != "uid-1" || stored.Spec.SessionRef.Name != "sess-1" {
		t.Errorf("the request's sessionRef = %+v, want the asking session", stored.Spec.SessionRef)
	}
	if stored.Spec.ArgsDigest == "" {
		t.Error("the request recorded no arguments digest, so a retry could not be compared")
	}
}

// A retry has to answer with the record the first attempt left behind, and a key
// reused for other arguments is a conflict rather than a replay.
func TestCreatePermissionRequestIsIdempotent(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolRequestPermission, appv1.ToolGetResource, appv1.ToolGetLogs)
	startPlatform(t, []client.Object{session}, nil)
	router := newAgentRouter(session)

	first := perform(router, http.MethodPost, agentapi.PermissionRequests(), "", requestSubmissionBody("perm-1", []string{"get_resource"}, "read the deployment"))
	if first.Code != http.StatusAccepted {
		t.Fatalf("first POST = %d, want 202: %s", first.Code, first.Body.String())
	}
	var created agentapi.Receipt
	decodeAnswer(t, first.Body.Bytes(), &created)

	replay := perform(router, http.MethodPost, agentapi.PermissionRequests(), "", requestSubmissionBody("perm-1", []string{"get_resource"}, "read the deployment"))
	if replay.Code != http.StatusOK {
		t.Fatalf("replay = %d, want 200 with the recorded receipt: %s", replay.Code, replay.Body.String())
	}
	var replayed agentapi.Receipt
	decodeAnswer(t, replay.Body.Bytes(), &replayed)
	if replayed.RequestID != created.RequestID {
		t.Errorf("the replay named %q, and the first submission named %q", replayed.RequestID, created.RequestID)
	}

	mismatch := perform(router, http.MethodPost, agentapi.PermissionRequests(), "", requestSubmissionBody("perm-1", []string{"get_resource", "get_logs"}, "read the deployment"))
	if mismatch.Code != http.StatusConflict {
		t.Fatalf("a key reused with other arguments = %d, want 409: %s", mismatch.Code, mismatch.Body.String())
	}
	if !strings.Contains(mismatch.Body.String(), "different arguments") {
		t.Errorf("the conflict does not say the arguments differ: %s", mismatch.Body.String())
	}
}

// This path widens what a session reads and never what it writes: a write tool in
// a request is refused before anything is recorded.
func TestCreatePermissionRequestRefusesAWriteTool(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolRequestPermission, appv1.ToolSandboxApply)
	startPlatform(t, []client.Object{session}, nil)

	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.PermissionRequests(), "",
		requestSubmissionBody("perm-bad", []string{"sandbox_apply"}, "install something"))

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("a write tool in a request = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

func TestCreatePermissionRequestRequiresAnIdempotencyKey(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolRequestPermission, appv1.ToolGetResource)
	startPlatform(t, []client.Object{session}, nil)

	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.PermissionRequests(), "",
		requestSubmissionBody("", []string{"get_resource"}, "read the deployment"))

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("a request without an idempotency key = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

// A session that was not issued request_permission may not ask for scope.
func TestCreatePermissionRequestRequiresTheTool(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolGetResource)
	startPlatform(t, []client.Object{session}, nil)

	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.PermissionRequests(), "",
		requestSubmissionBody("perm-1", []string{"get_resource"}, "read the deployment"))

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a session without the tool = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
}

// Another session's request is not found, and neither is one that never existed:
// the two answers are the same because telling them apart would map other
// sessions' ids.
func TestGetRequestDoesNotLeakAnotherSessionsRecord(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolGetRequest)
	foreign := permissionRequestObject("uid-other", "pr-foreign", appv1.PermissionRequestPhasePending)
	startPlatform(t, []client.Object{session, foreign}, nil)
	router := newAgentRouter(session)

	for _, id := range []string{"pr-foreign", "pr-missing"} {
		recorder := perform(router, http.MethodGet, agentapi.Prefix+"/requests/"+id, "", nil)
		if recorder.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404: %s", id, recorder.Code, recorder.Body.String())
		}
	}
}

func TestGetRequestAnswersTheReceipt(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolGetRequest)
	request := permissionRequestObject("uid-1", "pr-own", appv1.PermissionRequestPhaseApproved)
	request.Status.GrantRef = &appv1.ObjectRef{Namespace: testNamespace, Name: "grant-pr-own", UID: "grant-uid"}
	startPlatform(t, []client.Object{session, request}, nil)

	recorder := perform(newAgentRouter(session), http.MethodGet, agentapi.Prefix+"/requests/pr-own", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET request = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var answer agentapi.Receipt
	decodeAnswer(t, recorder.Body.Bytes(), &answer)
	if answer.Phase != "Approved" || answer.NextAction != agentapi.ActionDone {
		t.Errorf("answer = %+v, want the approved record", answer)
	}
	if answer.GrantRef == nil || answer.GrantRef.Name != "grant-pr-own" {
		t.Errorf("grantRef = %+v, want the authorization the request produced", answer.GrantRef)
	}
}

// A modification request's id is addressed the same way, and the receipt says
// which stage it is at and when the decision stops being answerable.
func TestGetModificationRequestAnswersTheReceipt(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolGetRequest)
	request := modificationRequestObject("uid-1", "mr-own", appv1.ModificationRequestPhasePendingAuthority)
	foreign := modificationRequestObject("uid-other", "mr-foreign", appv1.ModificationRequestPhasePendingUser)
	startPlatform(t, []client.Object{session, request, foreign}, nil)
	router := newAgentRouter(session)

	recorder := perform(router, http.MethodGet, agentapi.Prefix+"/requests/mr-own", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET modification request = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer agentapi.Receipt
	decodeAnswer(t, recorder.Body.Bytes(), &answer)
	if answer.Kind != agentapi.RequestKindModification || answer.Phase != "PendingAuthority" {
		t.Errorf("answer = %+v, want the pending-authority modification request", answer)
	}
	if len(answer.WaitingOn) != 1 || answer.WaitingOn[0] != "authority" {
		t.Errorf("waitingOn = %v, want the authority", answer.WaitingOn)
	}
	if answer.ExpiresAt == nil {
		t.Error("the answer carries no decision deadline")
	}

	hidden := perform(router, http.MethodGet, agentapi.Prefix+"/requests/mr-foreign", "", nil)
	if hidden.Code != http.StatusNotFound {
		t.Errorf("GET another session's modification request = %d, want 404: %s", hidden.Code, hidden.Body.String())
	}
}

// A finished receipt stays readable: reading it is not an authorization question,
// and a grant revoked afterwards does not rewrite what happened.
func TestTerminalReceiptIsReadableAfterTheGrantIsRevoked(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolGetRequest)
	request := permissionRequestObject("uid-1", "pr-own", appv1.PermissionRequestPhaseApproved)
	request.Status.GrantRef = &appv1.ObjectRef{Namespace: testNamespace, Name: "grant-pr-own"}
	revoked := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "grant-pr-own", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster: testCluster, Effect: appv1.PermissionEffectAllow, Source: appv1.PermissionSourceRequest,
			SessionRef: &appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "uid-1"},
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseRevoked},
	}
	startPlatform(t, []client.Object{session, request, revoked}, nil)

	recorder := perform(newAgentRouter(session), http.MethodGet, agentapi.Prefix+"/requests/pr-own", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET a terminal receipt = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
}

// The list is the session's own queue: other sessions' requests, and records of
// another kind, do not appear.
func TestListRequestsIsFilteredBySessionAndKind(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolListRequests)
	own := permissionRequestObject("uid-1", "pr-own", appv1.PermissionRequestPhasePending)
	foreign := permissionRequestObject("uid-other", "pr-foreign", appv1.PermissionRequestPhasePending)
	change := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "cr-own", Namespace: testNamespace},
		Spec: appv1.ChangeRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "uid-1"},
		},
	}
	startPlatform(t, []client.Object{session, own, foreign, change}, nil)
	router := newAgentRouter(session)

	recorder := perform(router, http.MethodGet, agentapi.Requests(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET requests = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var all struct {
		Total int                `json:"total"`
		Items []agentapi.Receipt `json:"items"`
	}
	decodeAnswer(t, recorder.Body.Bytes(), &all)
	if all.Total != 2 {
		t.Errorf("total = %d, want the session's two records", all.Total)
	}
	for _, item := range all.Items {
		if item.RequestID == "pr-foreign" {
			t.Error("another session's request appeared in the list")
		}
	}

	filtered := perform(router, http.MethodGet, agentapi.Requests()+"?kind=ChangeRequest", "", nil)
	if filtered.Code != http.StatusOK {
		t.Fatalf("GET requests with a kind filter = %d, want 200: %s", filtered.Code, filtered.Body.String())
	}
	var changes struct {
		Total int                `json:"total"`
		Items []agentapi.Receipt `json:"items"`
	}
	decodeAnswer(t, filtered.Body.Bytes(), &changes)
	if changes.Total != 1 || changes.Items[0].RequestID != "cr-own" {
		t.Errorf("kind filter answered %+v, want the one change request", changes)
	}

	badKind := perform(router, http.MethodGet, agentapi.Requests()+"?kind=Nonsense", "", nil)
	if badKind.Code != http.StatusBadRequest {
		t.Errorf("an unknown kind filter = %d, want 400: %s", badKind.Code, badKind.Body.String())
	}
}

// The list carries the session's modification requests beside its other records,
// and the kind and phase filters narrow to them without leaking another session's.
func TestListRequestsIncludesModificationRequests(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolListRequests)
	own := modificationRequestObject("uid-1", "mr-own", appv1.ModificationRequestPhasePendingUser)
	authority := modificationRequestObject("uid-1", "mr-authority", appv1.ModificationRequestPhasePendingAuthority)
	foreign := modificationRequestObject("uid-other", "mr-foreign", appv1.ModificationRequestPhasePendingUser)
	startPlatform(t, []client.Object{session, own, authority, foreign}, nil)
	router := newAgentRouter(session)

	recorder := perform(router, http.MethodGet, agentapi.Requests(), "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET requests = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var all struct {
		Total int                `json:"total"`
		Items []agentapi.Receipt `json:"items"`
	}
	decodeAnswer(t, recorder.Body.Bytes(), &all)
	if all.Total != 2 {
		t.Errorf("total = %d, want the session's two modification requests", all.Total)
	}
	for _, item := range all.Items {
		if item.Kind != agentapi.RequestKindModification {
			t.Errorf("the list answered a %q among the modification requests", item.Kind)
		}
		if item.RequestID == "mr-foreign" {
			t.Error("another session's modification request appeared in the list")
		}
	}

	filtered := perform(router, http.MethodGet, agentapi.Requests()+"?kind=ModificationRequest&phase=PendingAuthority", "", nil)
	if filtered.Code != http.StatusOK {
		t.Fatalf("GET modification requests with a kind and phase filter = %d, want 200: %s", filtered.Code, filtered.Body.String())
	}
	var narrowed struct {
		Total int                `json:"total"`
		Items []agentapi.Receipt `json:"items"`
	}
	decodeAnswer(t, filtered.Body.Bytes(), &narrowed)
	if narrowed.Total != 1 || narrowed.Items[0].RequestID != "mr-authority" {
		t.Errorf("filtered list = %+v, want the pending-authority request", narrowed)
	}
	if len(narrowed.Items[0].WaitingOn) != 1 || narrowed.Items[0].WaitingOn[0] != "authority" {
		t.Errorf("waitingOn = %v, want the authority", narrowed.Items[0].WaitingOn)
	}
}

// A wait that outlives its timeout is a normal answer: the request is still
// pending, and the receipt says to ask again.
func TestAwaitTimesOutWithAPendingReceipt(t *testing.T) {
	resetAwaitGuard(t)
	session := agentSessionWithTools(appv1.ToolAwaitRequest)
	request := permissionRequestObject("uid-1", "pr-await", appv1.PermissionRequestPhasePending)
	startPlatform(t, []client.Object{session, request}, nil)

	started := time.Now()
	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.Prefix+"/requests/pr-await/await", "",
		[]byte(`{"timeoutSeconds":1}`))
	elapsed := time.Since(started)

	if recorder.Code != http.StatusOK {
		t.Fatalf("await = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer agentapi.Receipt
	decodeAnswer(t, recorder.Body.Bytes(), &answer)
	if answer.Phase != "Pending" {
		t.Errorf("phase = %q, want Pending", answer.Phase)
	}
	if answer.RetryAfterSeconds == nil {
		t.Error("a timed-out wait does not say when to ask again")
	}
	if elapsed < 900*time.Millisecond {
		t.Errorf("await returned after %v, before its 1s bound", elapsed)
	}
}

// A wait ends when the record moves, and the answer is the state the record moved
// to rather than the notification's claim.
func TestAwaitWakesWhenTheRecordIsApproved(t *testing.T) {
	resetAwaitGuard(t)
	session := agentSessionWithTools(appv1.ToolAwaitRequest)
	request := permissionRequestObject("uid-1", "pr-await", appv1.PermissionRequestPhasePending)
	startPlatform(t, []client.Object{session, request}, nil)

	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(50 * time.Millisecond)
		stored := readPermissionRequestObject(t, testNamespace, "pr-await")
		stored.Status.Phase = appv1.PermissionRequestPhaseApproved
		if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Status().Update(context.Background(), stored); err != nil {
			return
		}
		requestregistry.Notify("pr-await")
	}()

	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.Prefix+"/requests/pr-await/await", "",
		[]byte(`{"timeoutSeconds":10}`))
	<-done

	if recorder.Code != http.StatusOK {
		t.Fatalf("await = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer agentapi.Receipt
	decodeAnswer(t, recorder.Body.Bytes(), &answer)
	if answer.Phase != "Approved" || answer.NextAction != agentapi.ActionDone {
		t.Errorf("answer = %+v, want the approved record", answer)
	}
}

// One session waits on one request at a time: a model that is waiting on two has
// lost track of what it asked for.
func TestSecondConcurrentAwaitIsRefused(t *testing.T) {
	resetAwaitGuard(t)
	session := agentSessionWithTools(appv1.ToolAwaitRequest)
	request := permissionRequestObject("uid-1", "pr-await", appv1.PermissionRequestPhasePending)
	startPlatform(t, []client.Object{session, request}, nil)
	router := newAgentRouter(session)

	firstDone := make(chan int, 1)
	go func() {
		recorder := perform(router, http.MethodPost, agentapi.Prefix+"/requests/pr-await/await", "",
			[]byte(`{"timeoutSeconds":1}`))
		firstDone <- recorder.Code
	}()

	time.Sleep(100 * time.Millisecond)
	second := perform(router, http.MethodPost, agentapi.Prefix+"/requests/pr-await/await", "",
		[]byte(`{"timeoutSeconds":1}`))
	if second.Code != http.StatusTooManyRequests {
		t.Errorf("the second concurrent await = %d, want 429: %s", second.Code, second.Body.String())
	}
	if code := <-firstDone; code != http.StatusOK {
		t.Errorf("the first await = %d, want 200", code)
	}
}

// A wait is long enough for the session to end underneath it, so the answer is
// only sent while the session that asked still stands.
func TestAwaitRefusesWhenTheSessionEndsDuringTheWait(t *testing.T) {
	resetAwaitGuard(t)
	session := agentSessionWithTools(appv1.ToolAwaitRequest)
	request := permissionRequestObject("uid-1", "pr-await", appv1.PermissionRequestPhasePending)
	startPlatform(t, []client.Object{session, request}, nil)

	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(50 * time.Millisecond)
		client := clients.Interface().Kubernetes(constants.LocalCluster).Direct()

		latestSession := &appv1.AgentSession{}
		if err := client.Get(context.Background(), clientKey(testNamespace, "sess-1"), latestSession); err == nil {
			latestSession.Status.Phase = appv1.SessionPhaseRevoked
			_ = client.Status().Update(context.Background(), latestSession)
		}
		latestRequest := &appv1.PermissionRequest{}
		if err := client.Get(context.Background(), clientKey(testNamespace, "pr-await"), latestRequest); err == nil {
			latestRequest.Status.Phase = appv1.PermissionRequestPhaseApproved
			_ = client.Status().Update(context.Background(), latestRequest)
		}
		requestregistry.Notify("pr-await")
	}()

	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.Prefix+"/requests/pr-await/await", "",
		[]byte(`{"timeoutSeconds":10}`))
	<-done

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("await after the session was revoked = %d, want 401: %s", recorder.Code, recorder.Body.String())
	}
}

// Only a pending request is withdrawn, and the record says so afterwards.
func TestCancelPermissionRequest(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	request := permissionRequestObject("uid-1", "pr-cancel", appv1.PermissionRequestPhasePending)
	startPlatform(t, []client.Object{session, request}, nil)
	router := newAgentRouter(session)

	recorder := perform(router, http.MethodPost, agentapi.Prefix+"/requests/pr-cancel/cancel", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("cancel = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer agentapi.Receipt
	decodeAnswer(t, recorder.Body.Bytes(), &answer)
	if answer.Phase != "Cancelled" || answer.NextAction != agentapi.ActionDone {
		t.Errorf("answer = %+v, want the withdrawn record", answer)
	}

	stored := readPermissionRequestObject(t, testNamespace, "pr-cancel")
	if stored.Status.Phase != appv1.PermissionRequestPhaseCancelled {
		t.Errorf("the record's phase = %q, want Cancelled", stored.Status.Phase)
	}

	again := perform(router, http.MethodPost, agentapi.Prefix+"/requests/pr-cancel/cancel", "", nil)
	if again.Code != http.StatusConflict {
		t.Errorf("cancelling a finished request = %d, want 409: %s", again.Code, again.Body.String())
	}
}

// A change request is withdrawn through the same state machine a person uses, so
// the two halves cannot disagree about which transitions exist.
func TestCancelChangeRequestUsesTheStateMachine(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	pending := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "cr-pending", Namespace: testNamespace},
		Spec: appv1.ChangeRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "uid-1"},
		},
		Status: appv1.ChangeRequestStatus{Phase: appv1.ChangeRequestPhasePending},
	}
	accepted := &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "cr-accepted", Namespace: testNamespace},
		Spec: appv1.ChangeRequestSpec{
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "uid-1"},
		},
		Status: appv1.ChangeRequestStatus{Phase: appv1.ChangeRequestPhaseAccepted},
	}
	startPlatform(t, []client.Object{session, pending, accepted}, nil)
	router := newAgentRouter(session)

	recorder := perform(router, http.MethodPost, agentapi.Prefix+"/requests/cr-pending/cancel", "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("cancel a pending change = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	stored := &appv1.ChangeRequest{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().
		Get(context.Background(), clientKey(testNamespace, "cr-pending"), stored); err != nil {
		t.Fatalf("reading the change request: %v", err)
	}
	if stored.Status.Phase != appv1.ChangeRequestPhaseCancelled {
		t.Errorf("the change request's phase = %q, want Cancelled", stored.Status.Phase)
	}

	// Once somebody accepted the change, withdrawing it is another request.
	recorder = perform(router, http.MethodPost, agentapi.Prefix+"/requests/cr-accepted/cancel", "", nil)
	if recorder.Code != http.StatusConflict {
		t.Errorf("cancel an accepted change = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
}

// A modification request is withdrawn only before execution starts, by the
// session that made it, and the record says who withdrew it.
func TestCancelModificationRequest(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	pendingUser := modificationRequestObject("uid-1", "mr-pending-user", appv1.ModificationRequestPhasePendingUser)
	pendingAuthority := modificationRequestObject("uid-1", "mr-pending-authority", appv1.ModificationRequestPhasePendingAuthority)
	unobserved := modificationRequestObject("uid-1", "mr-unobserved", "")
	startPlatform(t, []client.Object{session, pendingUser, pendingAuthority, unobserved}, nil)
	router := newAgentRouter(session)

	for _, id := range []string{"mr-pending-user", "mr-pending-authority", "mr-unobserved"} {
		recorder := perform(router, http.MethodPost, agentapi.Prefix+"/requests/"+id+"/cancel", "", nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("cancel %s = %d, want 200: %s", id, recorder.Code, recorder.Body.String())
		}
		var answer agentapi.Receipt
		decodeAnswer(t, recorder.Body.Bytes(), &answer)
		if answer.Kind != agentapi.RequestKindModification || answer.Phase != "Cancelled" {
			t.Errorf("cancel %s answered %+v, want a cancelled modification request", id, answer)
		}
		if answer.NextAction != agentapi.ActionDone {
			t.Errorf("cancel %s next action = %q, want done", id, answer.NextAction)
		}
		if answer.Message != "withdrawn by the session" {
			t.Errorf("cancel %s message = %q, want the withdrawal notice", id, answer.Message)
		}

		stored := readModificationRequestObject(t, testNamespace, id)
		if stored.Status.Phase != appv1.ModificationRequestPhaseCancelled || stored.Status.Message != "withdrawn by the session" {
			t.Errorf("stored %s = %+v, want the cancelled phase and message", id, stored.Status)
		}
	}

	again := perform(router, http.MethodPost, agentapi.Prefix+"/requests/mr-pending-user/cancel", "", nil)
	if again.Code != http.StatusConflict {
		t.Errorf("cancelling a cancelled modification request = %d, want 409: %s", again.Code, again.Body.String())
	}
}

// Once execution has started, or the record has ended, withdrawing it is not
// this call, and the handler leaves the record as it was.
func TestCancelModificationRequestRefusesExecutingAndTerminal(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	cases := []struct {
		id    string
		phase appv1.ModificationRequestPhase
	}{
		{"mr-executing", appv1.ModificationRequestPhaseExecuting},
		{"mr-applied", appv1.ModificationRequestPhaseApplied},
		{"mr-rejected", appv1.ModificationRequestPhaseRejected},
		{"mr-timed-out", appv1.ModificationRequestPhaseTimedOut},
		{"mr-cancelled", appv1.ModificationRequestPhaseCancelled},
		{"mr-failed", appv1.ModificationRequestPhaseFailed},
		{"mr-unknown", appv1.ModificationRequestPhaseUnknown},
	}
	objects := []client.Object{session}
	for _, tc := range cases {
		objects = append(objects, modificationRequestObject("uid-1", tc.id, tc.phase))
	}
	startPlatform(t, objects, nil)
	router := newAgentRouter(session)

	for _, tc := range cases {
		recorder := perform(router, http.MethodPost, agentapi.Prefix+"/requests/"+tc.id+"/cancel", "", nil)
		if recorder.Code != http.StatusConflict {
			t.Errorf("cancel %s = %d, want 409: %s", tc.id, recorder.Code, recorder.Body.String())
		}
		stored := readModificationRequestObject(t, testNamespace, tc.id)
		if stored.Status.Phase != tc.phase {
			t.Errorf("cancel %s moved its phase to %q, want %q", tc.id, stored.Status.Phase, tc.phase)
		}
	}
}

// Another session's modification request is not there to withdraw, and its
// record is left untouched.
func TestCancelModificationRequestIsHiddenFromAnotherSession(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	foreign := modificationRequestObject("uid-other", "mr-foreign", appv1.ModificationRequestPhasePendingUser)
	startPlatform(t, []client.Object{session, foreign}, nil)

	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.Prefix+"/requests/mr-foreign/cancel", "", nil)
	if recorder.Code != http.StatusNotFound {
		t.Errorf("cancel another session's modification request = %d, want 404: %s", recorder.Code, recorder.Body.String())
	}
	stored := readModificationRequestObject(t, testNamespace, "mr-foreign")
	if stored.Status.Phase != appv1.ModificationRequestPhasePendingUser {
		t.Errorf("the foreign request's phase = %q, want it untouched", stored.Status.Phase)
	}
}

// The write checks the session reference on the record itself, so a request
// that reached the helper for another session is refused even when a lookup
// would have admitted the id.
func TestCancelModificationRequestChecksTheRecordSession(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	foreign := modificationRequestObject("uid-other", "mr-foreign", appv1.ModificationRequestPhasePendingUser)
	startPlatform(t, []client.Object{session, foreign}, nil)
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)

	if _, err := cancelModificationRequest(c, cli, *session, "mr-foreign"); err == nil {
		t.Fatal("cancelModificationRequest = nil, want a refusal for another session's record")
	} else {
		var conflict *cancelConflict
		if !errors.As(err, &conflict) {
			t.Errorf("cancelModificationRequest error = %v, want a cancelConflict", err)
		}
	}

	stored := readModificationRequestObject(t, testNamespace, "mr-foreign")
	if stored.Status.Phase != appv1.ModificationRequestPhasePendingUser {
		t.Errorf("the foreign request's phase = %q, want it untouched", stored.Status.Phase)
	}
}

// A request the session may not see is not there to withdraw.
func TestCancelUnknownRequestIs404(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	startPlatform(t, []client.Object{session}, nil)

	recorder := perform(newAgentRouter(session), http.MethodPost, agentapi.Prefix+"/requests/not-a-request/cancel", "", nil)
	if recorder.Code != http.StatusNotFound {
		t.Errorf("cancel an unknown id = %d, want 404: %s", recorder.Code, recorder.Body.String())
	}
}

// resetAwaitGuard clears the process-wide wait count between tests: a leaked wait
// would make the next test's first await answer 429.
func resetAwaitGuard(t *testing.T) {
	t.Helper()
	previous := sessionWaits
	sessionWaits = newAwaitGuard()
	t.Cleanup(func() { sessionWaits = previous })
}

// --- the human API ---

func pendingRequestForReview(requester string) *appv1.PermissionRequest {
	request := permissionRequestObject("uid-1", "pr-review", appv1.PermissionRequestPhasePending)
	requestregistry.RecordReadConsent(request, requester, true, metav1.Now())
	return request
}

func TestListPermissionRequestsIsAuthorizedAndFiltered(t *testing.T) {
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantAdminUser("tenant-admin-a", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	recorder := perform(router, http.MethodGet, "/api/v1/cube/permissionrequests?namespace="+testNamespace+"&phase=Pending", "tenant-admin-a", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET permission requests = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var list struct {
		Total int           `json:"total"`
		Items []requestView `json:"items"`
	}
	decodeAnswer(t, recorder.Body.Bytes(), &list)
	if list.Total != 1 {
		t.Fatalf("list = %+v, want the pending request", list)
	}
	// A caller who may grant the scope decides it, and the response says so:
	// the console renders its approval buttons from this field, not from its own
	// copy of the rule.
	if got := list.Items[0].Access; got != VisibilityDecide.String() {
		t.Errorf("access = %q, want %q", got, VisibilityDecide.String())
	}
	if !list.Items[0].Decidable {
		t.Errorf("decidable = false, want true for a caller who may grant the scope")
	}
	if list.Items[0].Request.Status.RequiredApprovers != 1 {
		t.Errorf("required approvers = %d, want 1", list.Items[0].Request.Status.RequiredApprovers)
	}

	other := perform(router, http.MethodGet, "/api/v1/cube/permissionrequests?namespace="+testNamespace+"&phase=Approved", "tenant-admin-a", nil)
	var filtered struct {
		Total int `json:"total"`
	}
	decodeAnswer(t, other.Body.Bytes(), &filtered)
	if filtered.Total != 0 {
		t.Errorf("a phase filter answered %d records, want none", filtered.Total)
	}
}

// A caller with no relation to any request sees an empty queue rather than a
// refusal. The list is a reverse lookup now: "nothing for you" is an answer, and
// answering 403 instead is what used to make a platform administrator's page fail
// to load at all.
func TestListPermissionRequestsWithoutAnyRelationIsEmpty(t *testing.T) {
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, func(context.Context, string, string, authorizer.Attributes) error {
		return errors.New("the caller may not grant this scope")
	})
	router := newManualRouter()

	recorder := perform(router, http.MethodGet, "/api/v1/cube/permissionrequests?namespace="+testNamespace, "stranger", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET permission requests = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var list struct {
		Total int `json:"total"`
	}
	decodeAnswer(t, recorder.Body.Bytes(), &list)
	if list.Total != 0 {
		t.Errorf("list = %+v, want nothing visible to this caller", list)
	}
}

func reviewSession() *appv1.AgentSession {
	return agentSessionWithTools(appv1.ToolRequestPermission, appv1.ToolGetResource)
}

func withReadAccess(t *testing.T, allowed bool, err error) {
	t.Helper()
	old := checkReadAccess
	checkReadAccess = func(context.Context, *appv1.AgentSession, *appv1.PermissionRequest) (bool, error) {
		return allowed, err
	}
	t.Cleanup(func() { checkReadAccess = old })
}

func TestApprovePermissionRequestRecordsTheLedger(t *testing.T) {
	withReadAccess(t, true, nil)
	// The requester is a tenant administrator too, so the only thing left to
	// refuse their own approval is the ledger's rule rather than a grant check.
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantAdminUser(testUser, testTenant),
		tenantAdminUser("reviewer-a", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()
	path := "/api/v1/cube/permissionrequests/" + testNamespace + "/pr-review/approve"

	recorder := perform(router, http.MethodPost, path, "reviewer-a", []byte(`{}`))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("the first approval = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}
	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if len(stored.Status.Approvals) != 1 || stored.Status.Approvals[0].User != "reviewer-a" {
		t.Fatalf("approvals = %+v, want reviewer-a's one entry", stored.Status.Approvals)
	}
	if stored.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Errorf("the API advanced the phase to %q; that is the controller's decision", stored.Status.Phase)
	}

	again := perform(router, http.MethodPost, path, "reviewer-a", []byte(`{}`))
	if again.Code != http.StatusConflict {
		t.Errorf("the same person approving twice = %d, want 409: %s", again.Code, again.Body.String())
	}

	self := perform(router, http.MethodPost, path, testUser, []byte(`{}`))
	if self.Code != http.StatusConflict {
		t.Errorf("the requester approving their own request = %d, want 409: %s", self.Code, self.Body.String())
	}
}

func TestExpiredPermissionRequestRefusesLateDecision(t *testing.T) {
	request := pendingRequestForReview(testUser)
	request.CreationTimestamp = metav1.NewTime(time.Now().Add(-time.Hour))
	request.Spec.TTL = &metav1.Duration{Duration: 10 * time.Minute}
	startReadPlatform(t, []client.Object{
		request,
		reviewSession(),
		tenantAdminUser("reviewer-a", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()
	for _, action := range []string{"approve", "reject"} {
		path := "/api/v1/cube/permissionrequests/" + testNamespace + "/pr-review/" + action
		recorder := perform(router, http.MethodPost, path, "reviewer-a", []byte(`{}`))
		if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "expired") {
			t.Errorf("%s = %d: %s, want 409 with expiry reason", action, recorder.Code, recorder.Body.String())
		}
	}
	stored := readPermissionRequestObject(t, testNamespace, request.Name)
	if len(stored.Status.Approvals) != 0 || stored.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Fatalf("a late decision modified the ledger: %+v", stored.Status)
	}
}

func TestRejectPermissionRequestEndsIt(t *testing.T) {
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantAdminUser("reviewer-b", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/permissionrequests/"+testNamespace+"/pr-review/reject", "reviewer-b", []byte(`{}`))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("reject = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if stored.Status.Phase != appv1.PermissionRequestPhaseRejected {
		t.Errorf("phase = %q, want Rejected", stored.Status.Phase)
	}
	if stored.Status.Message != "rejected by reviewer-b" {
		t.Errorf("message = %q, want the legacy shape", stored.Status.Message)
	}
}

func TestRejectPermissionRequestPersistsTheReason(t *testing.T) {
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantAdminUser("reviewer-b", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/permissionrequests/"+testNamespace+"/pr-review/reject", "reviewer-b",
		bodyOf(t, map[string]string{"message": "  申请范围过大，请缩小后重试  "}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("reject = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if stored.Status.Phase != appv1.PermissionRequestPhaseRejected {
		t.Errorf("phase = %q, want Rejected", stored.Status.Phase)
	}
	if stored.Status.Message != "rejected by reviewer-b: 申请范围过大，请缩小后重试" {
		t.Errorf("message = %q, want the reviewer and the trimmed reason", stored.Status.Message)
	}
}

func TestRejectPermissionRequestWithoutBodyKeepsTheLegacyMessage(t *testing.T) {
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantAdminUser("reviewer-b", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/permissionrequests/"+testNamespace+"/pr-review/reject", "reviewer-b", nil)
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("reject = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if stored.Status.Phase != appv1.PermissionRequestPhaseRejected {
		t.Errorf("phase = %q, want Rejected", stored.Status.Phase)
	}
	if stored.Status.Message != "rejected by reviewer-b" {
		t.Errorf("message = %q, want the legacy shape", stored.Status.Message)
	}
}

func TestRejectPermissionRequestRefusesAnInvalidOrOverlongReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{name: "invalid json", body: []byte(`{"message":`)},
		{name: "overlong reason", body: bodyOf(t, map[string]string{"message": strings.Repeat("证", 501)})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startReadPlatform(t, []client.Object{
				pendingRequestForReview(testUser),
				reviewSession(),
				tenantAdminUser("reviewer-b", testTenant),
				tenantNamespace(testNamespace, testTenant),
			}, nil)
			withAuthorize(t, allowAll)
			before := readPermissionRequestObject(t, testNamespace, "pr-review")

			recorder := perform(newManualRouter(), http.MethodPost,
				"/api/v1/cube/permissionrequests/"+testNamespace+"/pr-review/reject", "reviewer-b", tc.body)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("reject with an invalid reason = %d, want 400: %s", recorder.Code, recorder.Body.String())
			}

			after := readPermissionRequestObject(t, testNamespace, "pr-review")
			if after.Status.Phase != before.Status.Phase || after.Status.Message != before.Status.Message ||
				len(after.Status.Approvals) != len(before.Status.Approvals) {
				t.Errorf("an invalid reject changed the request: before %+v, after %+v", before.Status, after.Status)
			}
		})
	}
}

func TestRejectPermissionRequestAcceptsAReasonAtTheUnicodeLimit(t *testing.T) {
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantAdminUser("reviewer-b", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)

	reason := strings.Repeat("证", 500)
	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/permissionrequests/"+testNamespace+"/pr-review/reject", "reviewer-b",
		bodyOf(t, map[string]string{"message": reason}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("reject with 500 Unicode characters = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if stored.Status.Message != "rejected by reviewer-b: "+reason {
		t.Errorf("message = %q, want the reviewer and the 500-character reason", stored.Status.Message)
	}
}

func TestApprovePermissionRequestIgnoresARejectionMessage(t *testing.T) {
	withReadAccess(t, true, nil)
	startReadPlatform(t, []client.Object{
		pendingRequestForReview(testUser),
		reviewSession(),
		tenantAdminUser(testUser, testTenant),
		tenantAdminUser("reviewer-a", testTenant),
		tenantNamespace(testNamespace, testTenant),
	}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/permissionrequests/"+testNamespace+"/pr-review/approve", "reviewer-a",
		bodyOf(t, map[string]string{"message": "evidence expired"}))
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("approve = %d, want 202: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermissionRequestObject(t, testNamespace, "pr-review")
	if stored.Status.Phase != appv1.PermissionRequestPhasePending {
		t.Errorf("phase = %q, want Pending", stored.Status.Phase)
	}
	if strings.Contains(stored.Status.Message, "evidence expired") {
		t.Errorf("message = %q, want it unchanged by an approval body", stored.Status.Message)
	}
}

func TestResolvePermissionRequestPreviewsTheScope(t *testing.T) {
	session := sessionObject("uid-1", appv1.SessionPhaseReady, "jti-1")
	request := pendingRequestForReview(testUser)
	request.Spec.Namespaces = []string{testNamespace}
	request.Spec.Target = appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}, MatchLabels: map[string]string{"app": "shop-web"}}

	startReadPlatform(t, []client.Object{session, request, tenantAdminUser("tenant-admin-a", testTenant), tenantNamespace(testNamespace, testTenant)}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "shop-web"}),
		unstructuredObject("apps/v1", "Deployment", testNamespace, "other", map[string]string{"app": "other"}),
	))

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/permissionrequests/"+testNamespace+"/pr-review/resolved", "tenant-admin-a", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET resolved = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var preview scopePreview
	decodeAnswer(t, recorder.Body.Bytes(), &preview)
	if preview.Objects != 1 {
		t.Errorf("objects = %d, want the one deployment the labels match", preview.Objects)
	}
	if preview.Namespaces != 1 || len(preview.Sample) != 1 {
		t.Errorf("preview = %+v, want one namespace and one sample", preview)
	}
	// A request states what it is asking for, and names itself: an approver
	// previewing it has to see the tools and the selectors, not only the reach.
	if preview.Request != request.Name {
		t.Errorf("request = %q, want the request's own name %q", preview.Request, request.Name)
	}
	if len(preview.Tools) == 0 {
		t.Errorf("tools = %v, want the tools this request asks for", preview.Tools)
	}
	if preview.MatchLabels["app"] != "shop-web" {
		t.Errorf("matchLabels = %v, want the selector the request asks for", preview.MatchLabels)
	}
	if preview.Source != string(appv1.PermissionSourceRequest) {
		t.Errorf("source = %q, want %q", preview.Source, appv1.PermissionSourceRequest)
	}
}

func TestCancelReadDuringGrantIssuance(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolCancelRequest)
	r := permissionRequestObject("uid-1", "pr-cancel", appv1.PermissionRequestPhasePending)
	requestregistry.RecordReadConsent(r, testUser, false, metav1.Now())
	startPlatform(t, []client.Object{session, r}, nil)
	got := perform(newAgentRouter(session), http.MethodPost, agentapi.Prefix+"/requests/pr-cancel/cancel", "", nil)
	if got.Code != 409 {
		t.Fatalf("cancel during issuance = %d, want 409", got.Code)
	}
}

func TestUnsupportedReadRefusedBeforeCreatingARequest(t *testing.T) {
	session := agentSessionWithTools(appv1.ToolRequestPermission, appv1.ToolGetResource, appv1.ToolValidateChange)
	err := validatePermissionRequest(context.Background(), *session, &permissionRequestSubmission{
		Namespaces: []string{testNamespace}, Tools: []appv1.ToolName{appv1.ToolGetResource, appv1.ToolValidateChange},
		IdempotencyKey: "mixed-read", Reason: "validate the scope",
	})
	if err == nil || !strings.Contains(err.Error(), "validate_change") {
		t.Fatalf("unsupported mixed read: %v", err)
	}
}
