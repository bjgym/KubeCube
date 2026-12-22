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
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	agentpermission "github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/agentpermission"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// refuseAll is the human API's authorization boundary answering "no".
func refuseAll(context.Context, string, string, authorizer.Attributes) error {
	return errors.New("the caller may not manage authorizations")
}

func manualPermission(name string) *appv1.AgentPermission {
	return &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    testCluster,
			SessionRef: &appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: "uid-1"},
			Namespaces: []string{testNamespace},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Tools:      []appv1.ToolName{appv1.ToolGetResource},
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
		},
	}
}

func readPermission(t *testing.T, namespace, name string) *appv1.AgentPermission {
	t.Helper()
	stored := &appv1.AgentPermission{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(
		context.Background(), clientKey(namespace, name), stored); err != nil {
		t.Fatalf("reading %s/%s: %v", namespace, name, err)
	}
	return stored
}

func permissionBody(name string, tools []string, source appv1.PermissionSource) []byte {
	body := map[string]interface{}{
		"metadata": map[string]interface{}{"name": name, "namespace": testNamespace},
		"spec": map[string]interface{}{
			"cluster":    testCluster,
			"sessionRef": map[string]interface{}{"namespace": testNamespace, "name": "sess-1", "uid": "uid-1"},
			"namespaces": []string{testNamespace},
			"target":     map[string]interface{}{"kinds": []string{"apps/v1/Deployment"}},
			"tools":      tools,
			"effect":     "Allow",
			"source":     source,
			"ttl":        "1h",
		},
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return encoded
}

// A person writes a Manual authorization; the derived sources belong to the
// controller that owns their lifecycle.
func TestCreateAgentPermissionForcesTheManualSource(t *testing.T) {
	startPlatform(t, nil, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	recorder := perform(router, http.MethodPost, "/api/v1/cube/agentpermissions?namespace="+testNamespace, testUser,
		permissionBody("perm-manual", []string{"get_resource"}, ""))
	if recorder.Code != http.StatusOK {
		t.Fatalf("POST authorization = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	if stored := readPermission(t, testNamespace, "perm-manual"); stored.Spec.Source != appv1.PermissionSourceManual {
		t.Errorf("source = %q, want Manual", stored.Spec.Source)
	}

	// The same body claiming to be a baseline is refused rather than rewritten:
	// an object that says it is derived would inherit a lifecycle nobody gave it.
	baseline := perform(router, http.MethodPost, "/api/v1/cube/agentpermissions?namespace="+testNamespace, testUser,
		permissionBody("perm-fake-baseline", []string{"get_resource"}, appv1.PermissionSourceBaseline))
	if baseline.Code != http.StatusBadRequest {
		t.Errorf("a hand-written baseline = %d, want 400: %s", baseline.Code, baseline.Body.String())
	}
}

// An authorization may only narrow reads: a write tool in one is refused.
func TestCreateAgentPermissionRefusesAWriteTool(t *testing.T) {
	startPlatform(t, nil, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost, "/api/v1/cube/agentpermissions?namespace="+testNamespace, testUser,
		permissionBody("perm-write", []string{"sandbox_apply"}, ""))
	if recorder.Code != http.StatusBadRequest {
		t.Errorf("an authorization carrying a write tool = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

func TestCreateAgentPermissionRefusesAConflict(t *testing.T) {
	startPlatform(t, []client.Object{manualPermission("perm-manual")}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost, "/api/v1/cube/agentpermissions?namespace="+testNamespace, testUser,
		permissionBody("perm-manual", []string{"get_resource"}, ""))
	if recorder.Code != http.StatusConflict {
		t.Errorf("creating an existing authorization = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
}

// Revoking ends what the authorization allows and keeps the record of it.
func TestRevokeAgentPermissionKeepsTheRecord(t *testing.T) {
	startPlatform(t, []client.Object{manualPermission("perm-manual")}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	recorder := perform(router, http.MethodPost,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/perm-manual/revoke", testUser, []byte(`{}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("revoke = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermission(t, testNamespace, "perm-manual")
	if stored.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want Revoked", stored.Status.Phase)
	}
}

// Revoking a baseline is a person stopping the group's sessions from reading,
// not a phase the controller will derive back on its next pass. The annotation
// is the decision; the phase written beside it is only what the table shows
// until the reconcile agrees.
func TestRevokeBaselineRecordsThePause(t *testing.T) {
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{
			Name:      agentpermission.BaselineName("shop-web"),
			Namespace: testNamespace,
			Labels:    map[string]string{agentpermission.BaselineLabel: "true"},
		},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  testCluster,
			GroupRef: &appv1.GroupRef{Name: "shop-web", UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}

	startPlatform(t, []client.Object{baseline}, nil)
	withAuthorize(t, allowAll)

	name := agentpermission.BaselineName("shop-web")
	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/"+name+"/revoke", testUser, []byte(`{}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("revoke = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermission(t, testNamespace, name)
	if stored.Annotations[agentpermission.PausedAnnotation] != "true" {
		t.Errorf("annotations = %v, want the pause recorded: a phase alone is recomputed by the controller",
			stored.Annotations)
	}
	if stored.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want Revoked", stored.Status.Phase)
	}
}

// A scoped authorization keeps its old shape: the pause is for a derived
// baseline, and putting it on somebody's own grant would make the field mean
// two things.
func TestRevokeScopedAuthorizationRecordsNoPause(t *testing.T) {
	startPlatform(t, []client.Object{manualPermission("perm-manual")}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/perm-manual/revoke", testUser, []byte(`{}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("revoke = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermission(t, testNamespace, "perm-manual")
	if stored.Annotations[agentpermission.PausedAnnotation] != "" {
		t.Errorf("annotations = %v, want no pause on a scoped authorization", stored.Annotations)
	}
}

// A pause that cannot be taken back is a trap: the controller keeps the
// revocation, which is what it is supposed to do with a person's decision, so
// the way out has to be an explicit one.
func TestRestoringABaselineClearsThePause(t *testing.T) {
	name := agentpermission.BaselineName("shop-web")
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   testNamespace,
			Labels:      map[string]string{agentpermission.BaselineLabel: "true"},
			Annotations: map[string]string{agentpermission.PausedAnnotation: "true"},
		},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  testCluster,
			GroupRef: &appv1.GroupRef{Name: "shop-web", UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseRevoked},
	}

	startPlatform(t, []client.Object{baseline}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/"+name+"/restore", testUser, []byte(`{}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("restore = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	stored := readPermission(t, testNamespace, name)
	if stored.Annotations[agentpermission.PausedAnnotation] != "" {
		t.Errorf("annotations = %v, want the pause cleared", stored.Annotations)
	}
	// The phase is the controller's to derive, and this route does not guess it.
	if stored.Status.Phase != appv1.PermissionPhaseRevoked {
		t.Errorf("phase = %q, want the phase left for the controller to recompute", stored.Status.Phase)
	}
}

// Restoring a scoped authorization would be a second way to un-revoke somebody's
// grant, past the route that retired it.
func TestRestoreRefusesAScopedAuthorization(t *testing.T) {
	startPlatform(t, []client.Object{manualPermission("perm-manual")}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/perm-manual/restore", testUser, []byte(`{}`))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("restore of a scoped authorization = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

func TestDeleteAgentPermissionRemovesIt(t *testing.T) {
	startPlatform(t, []client.Object{manualPermission("perm-manual")}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodDelete,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/perm-manual", testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("DELETE authorization = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	stored := &appv1.AgentPermission{}
	err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(
		context.Background(), clientKey(testNamespace, "perm-manual"), stored)
	if err == nil {
		t.Error("the authorization was not deleted")
	}
}

// The preview is computed from live objects, so a reviewer decides about what a
// scope reaches now rather than what it reached when it was written.
func TestResolveAgentPermissionPreviewsLiveObjects(t *testing.T) {
	grant := manualPermission("perm-manual")
	grant.Spec.Target.MatchLabels = map[string]string{"app": "shop-web"}
	grant.Status.AbsorbedBy = "perm-wide"
	session := sessionObject("uid-1", appv1.SessionPhaseReady, "jti-1")

	startPlatform(t, []client.Object{grant, session}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(
		unstructuredObject("apps/v1", "Deployment", testNamespace, "web", map[string]string{"app": "shop-web"}),
		unstructuredObject("apps/v1", "Deployment", testNamespace, "other", map[string]string{"app": "other"}),
	))

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/perm-manual/resolved", testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET resolved = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var preview scopePreview
	decodeAnswer(t, recorder.Body.Bytes(), &preview)
	if preview.Objects != 1 {
		t.Errorf("objects = %d, want the one deployment the labels match", preview.Objects)
	}
	if preview.AbsorbedBy != "perm-wide" {
		t.Errorf("absorbedBy = %q, want the covering authorization", preview.AbsorbedBy)
	}

	// The other half of the answer: what the scope permits, stated as data rather
	// than left to the console's own reading of the spec. "Is this too wide?" is
	// a question about the permission, and a reviewer cannot answer it from an
	// object count alone.
	if len(preview.Tools) != 1 || preview.Tools[0] != string(appv1.ToolGetResource) {
		t.Errorf("tools = %v, want the authorization's own tool list", preview.Tools)
	}
	if len(preview.Kinds) != 1 || preview.Kinds[0] != "apps/v1/Deployment" {
		t.Errorf("kinds = %v, want the kind the authorization was written for", preview.Kinds)
	}
	if preview.MatchLabels["app"] != "shop-web" {
		t.Errorf("matchLabels = %v, want the selector the scope was written with", preview.MatchLabels)
	}
	if preview.Source != string(appv1.PermissionSourceManual) {
		t.Errorf("source = %q, want the record's own source", preview.Source)
	}
	if byKind := preview.ByKind["Deployment"]; byKind != 1 {
		t.Errorf("byKind = %v, want the counted object split by kind", preview.ByKind)
	}
	if preview.Request != "" {
		t.Errorf("request = %q, want none: a manual authorization was not produced by one", preview.Request)
	}
}

// An authorization tied to a session that was deleted and recreated is not a
// platform fault: the record names a session by UID precisely so a recreated
// name inherits nothing, and once the two disagree nothing can compute the
// scope and nothing can use the record either. The answer says so and says what
// to do, and it is a 409 rather than the 502 it used to be - a 502 tells every
// operator that a member cluster is down, which is the opposite of the truth.
func TestResolveStaleSessionIsAClientConflict(t *testing.T) {
	grant := manualPermission("perm-stale")
	// The grant carries the old session's UID; the live session of that name
	// carries another, which is what a delete-and-recreate leaves behind.
	grant.Spec.SessionRef.UID = "uid-old"

	startPlatform(t, []client.Object{
		grant,
		sessionObject("uid-new", appv1.SessionPhaseReady, "jti-1"),
	}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic())

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/perm-stale/resolved", testUser, nil)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("GET resolved = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{"deleted and recreated", "revoke it and delete the record"} {
		if !strings.Contains(body, want) {
			t.Errorf("the refusal does not say %q: %s", want, body)
		}
	}
}

// A baseline has no stored scope, so its preview is the count the controller keeps
// rather than a new read of the whole group.
func TestResolveBaselineUsesTheStoredCount(t *testing.T) {
	baseline := &appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline-shop-web", Namespace: testNamespace},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  testCluster,
			GroupRef: &appv1.GroupRef{Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: testNamespace},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{
			Phase:    appv1.PermissionPhaseActive,
			Resolved: appv1.PermissionResolved{Objects: 7, Namespaces: 1},
		},
	}
	startPlatform(t, []client.Object{baseline}, nil)
	withAuthorize(t, allowAll)

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/baseline-shop-web/resolved", testUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET resolved = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}

	var preview scopePreview
	decodeAnswer(t, recorder.Body.Bytes(), &preview)
	// A baseline's reach is a member snapshot, and it is reported as such: the
	// live-count field belongs to scoped authorizations, whose reach is a read.
	if preview.Members != 7 || preview.Namespaces != 1 {
		t.Errorf("preview = %+v, want the controller's stored member count", preview)
	}
	if preview.Objects != 0 {
		t.Errorf("objects = %d, want 0: a baseline reaches members, not a live match", preview.Objects)
	}
}

func TestResolveAgentPermissionWithoutTheRightIs403(t *testing.T) {
	startPlatform(t, []client.Object{manualPermission("perm-manual")}, nil)
	withAuthorize(t, refuseAll)

	recorder := perform(newManualRouter(), http.MethodGet,
		"/api/v1/cube/agentpermissions/"+testNamespace+"/perm-manual/resolved", testUser, nil)
	if recorder.Code != http.StatusForbidden {
		t.Errorf("GET resolved without the right = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
}
