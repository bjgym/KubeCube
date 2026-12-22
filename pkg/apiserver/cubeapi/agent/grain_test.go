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
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainCluster   = "sit-98"
	grainSecond    = "sit-99"
	grainNS        = "gym"
	grainUID       = "cluster-uid-sit-98"
	grainSecondUID = "cluster-uid-sit-99"
	grainGroupUID  = "group-uid-grain"
	grainUser      = "root"
	grainOtherUser = "alice"
)

func grainPlatformAdmin() *userv1.User {
	return &userv1.User{
		ObjectMeta: metav1.ObjectMeta{Name: grainUser},
		Status:     userv1.UserStatus{PlatformAdmin: true},
	}
}

func grainTenantUser() *userv1.User {
	return &userv1.User{ObjectMeta: metav1.ObjectMeta{Name: grainOtherUser}}
}

func addGrainCluster(t *testing.T, name, uid, managed string, objs ...client.Object) {
	t.Helper()
	scheme := testScheme(t)
	raw := &clusterv1.Cluster{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID(uid)},
		Spec: clusterv1.ClusterSpec{
			IsMemberCluster:  true,
			AccessScope:      clusterv1.NamespaceScope,
			ManagedNamespace: managed,
		},
	}
	internal := &multicluster.InternalCluster{
		Name:       name,
		Client:     mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme, Objs: objs}),
		Config:     &rest.Config{Host: "127.0.0.1"},
		RawCluster: raw,
	}
	if err := multicluster.Interface().Add(name, internal); err != nil {
		t.Fatalf("adding grain cluster %q: %v", name, err)
	}
}

func startGrainPlatform(t *testing.T, pivotObjects, memberObjects []client.Object) string {
	t.Helper()
	startPlatform(t, append([]client.Object{grainPlatformAdmin(), grainTenantUser()}, pivotObjects...), memberObjects)
	addGrainCluster(t, grainCluster, grainUID, grainNS, memberObjects...)
	return agentgrain.StorageNamespaceFor(grainUID, grainNS)
}

func grainGroup(storage string) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "shop-web",
			Namespace: storage,
			UID:       types.UID(grainGroupUID),
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         grainCluster,
				constants.AgentMemberNamespaceAnnotation: grainNS,
			},
		},
		Spec: appv1.ResourceGroupSpec{
			DisplayName: "Shop Web",
			Cluster:     grainCluster,
			Agent:       appv1.AgentPolicy{DefaultMode: appv1.SessionModeReadOnly},
		},
		Status: appv1.ResourceGroupStatus{Phase: appv1.GroupPhaseReady, GroupUID: grainGroupUID},
	}
}

func grainSession(storage, name string, phase appv1.SessionPhase) *appv1.AgentSession {
	expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: storage,
			UID:       types.UID("sess-uid-" + name),
			Annotations: map[string]string{
				constants.AgentClusterAnnotation:         grainCluster,
				constants.AgentMemberNamespaceAnnotation: grainNS,
			},
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: grainUser, Client: "claude-code"},
			GroupRef: appv1.GroupRef{
				Name:      "shop-web",
				UID:       grainGroupUID,
				Cluster:   grainCluster,
				Namespace: storage,
			},
			Mode:  appv1.SessionModeReadOnly,
			Tools: agentgrain.GrainSessionTools(),
		},
		Status: appv1.AgentSessionStatus{Phase: phase, ExpiresAt: &expiresAt},
	}
}

func TestGrainResourceGroupCRUDUsesDerivedStorage(t *testing.T) {
	storage := startGrainPlatform(t, nil, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	body := []byte(`{"apiVersion":"app.kubecube.io/v1","kind":"ResourceGroup",
		"metadata":{"name":"shop-web","namespace":"gym"},
		"spec":{"cluster":"sit-98","displayName":"Shop Web"}}`)
	created := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace=gym&cluster=sit-98", grainUser, body)
	if created.Code != http.StatusOK {
		t.Fatalf("POST group = %d, want 200: %s", created.Code, created.Body.String())
	}
	var answer appv1.ResourceGroup
	decodeInto(t, created, &answer)
	if answer.Namespace != grainNS {
		t.Errorf("the API answered namespace %q, want the logical member namespace %q", answer.Namespace, grainNS)
	}
	if answer.Spec.Agent.DefaultMode != appv1.SessionModeReadOnly {
		t.Errorf("grain group default mode = %q, want readonly", answer.Spec.Agent.DefaultMode)
	}

	// The object is stored in the derived pivot namespace, not in a pivot
	// namespace named gym, and it records the logical address.
	pivot := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	stored := &appv1.ResourceGroup{}
	if err := pivot.Get(context.Background(), client.ObjectKey{Namespace: storage, Name: "shop-web"}, stored); err != nil {
		t.Fatalf("reading the stored group from the derived storage namespace: %v", err)
	}
	if target := stored.Annotations[constants.AgentMemberNamespaceAnnotation]; target != grainNS {
		t.Errorf("stored member namespace annotation = %q, want %q", target, grainNS)
	}
	notThere := &appv1.ResourceGroup{}
	if err := pivot.Get(context.Background(), client.ObjectKey{Namespace: grainNS, Name: "shop-web"}, notThere); err == nil {
		t.Error("the group was stored in a pivot namespace named gym")
	}
	ns := &corev1.Namespace{}
	if err := pivot.Get(context.Background(), client.ObjectKey{Name: storage}, ns); err != nil {
		t.Fatalf("the derived pivot namespace was not created: %v", err)
	}
	if !agentgrain.IsStorageNamespace(ns) {
		t.Error("the derived pivot namespace is not labelled as agent storage")
	}
	if len(ns.OwnerReferences) != 1 || ns.OwnerReferences[0].UID != types.UID(grainUID) {
		t.Errorf("the storage namespace owner = %+v, want cluster UID %q", ns.OwnerReferences, grainUID)
	}

	// List through the workspace address returns the logical namespace and does
	// not expose the internal storage namespace.
	listed := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups?namespace=gym&cluster=sit-98", grainUser, nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("GET groups = %d, want 200: %s", listed.Code, listed.Body.String())
	}
	var list struct {
		Total int                   `json:"total"`
		Items []appv1.ResourceGroup `json:"items"`
	}
	decodeInto(t, listed, &list)
	if list.Total != 1 || len(list.Items) != 1 || list.Items[0].Namespace != grainNS {
		t.Fatalf("grain group list = %+v, want one logically-addressed group", list)
	}
	unscoped := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups", grainUser, nil)
	if unscoped.Code != http.StatusOK || strings.Contains(unscoped.Body.String(), "shop-web") {
		t.Errorf("an unscoped normal list exposed a grain object: %d %s", unscoped.Code, unscoped.Body.String())
	}

	// A read without the cluster context cannot address the grain workspace.
	noCluster := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups/gym/shop-web", grainUser, nil)
	if noCluster.Code != http.StatusNotFound {
		t.Errorf("GET grain group without cluster = %d, want 404", noCluster.Code)
	}

	got := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups/gym/shop-web?cluster=sit-98", grainUser, nil)
	if got.Code != http.StatusOK {
		t.Fatalf("GET group = %d, want 200: %s", got.Code, got.Body.String())
	}
	var fetched appv1.ResourceGroup
	decodeInto(t, got, &fetched)
	if fetched.Namespace != grainNS || fetched.Spec.DisplayName != "Shop Web" {
		t.Errorf("GET group answered %+v", fetched)
	}

	// Patching display name works; sandbox default and moving the cluster are
	// refused before either is written.
	patched := perform(router, http.MethodPatch, "/api/v1/cube/resourcegroups/gym/shop-web?cluster=sit-98", grainUser,
		[]byte(`{"spec":{"displayName":"Shop Web 2"}}`))
	if patched.Code != http.StatusOK {
		t.Fatalf("PATCH displayName = %d, want 200: %s", patched.Code, patched.Body.String())
	}
	for name, patch := range map[string]string{
		"sandbox default": `{"spec":{"agent":{"defaultMode":"sandbox"}}}`,
		"cluster change":  `{"spec":{"cluster":"member-a"}}`,
	} {
		recorder := perform(router, http.MethodPatch, "/api/v1/cube/resourcegroups/gym/shop-web?cluster=sit-98", grainUser, []byte(patch))
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("PATCH %s = %d, want 400: %s", name, recorder.Code, recorder.Body.String())
		}
	}
	redirect := perform(router, http.MethodPatch, "/api/v1/cube/resourcegroups/gym/shop-web?cluster=sit-98", grainUser,
		[]byte(`{"metadata":{"annotations":{"kubecube.io/agent-member-namespace":"other","note":"kept"}}}`))
	if redirect.Code != http.StatusOK {
		t.Fatalf("PATCH annotations = %d: %s", redirect.Code, redirect.Body.String())
	}
	stored = &appv1.ResourceGroup{}
	if err := pivot.Get(context.Background(), client.ObjectKey{Namespace: storage, Name: "shop-web"}, stored); err != nil {
		t.Fatalf("read group after patch: %v", err)
	}
	if stored.Annotations[constants.AgentMemberNamespaceAnnotation] != grainNS {
		t.Errorf("a patch redirected the member namespace to %q", stored.Annotations[constants.AgentMemberNamespaceAnnotation])
	}
	if stored.Annotations["note"] != "kept" {
		t.Error("a patch's ordinary annotation was dropped")
	}

	deleted := perform(router, http.MethodDelete, "/api/v1/cube/resourcegroups/gym/shop-web?cluster=sit-98", grainUser, nil)
	if deleted.Code != http.StatusOK {
		t.Fatalf("DELETE group = %d, want 200: %s", deleted.Code, deleted.Body.String())
	}
	if err := pivot.Get(context.Background(), client.ObjectKey{Namespace: storage, Name: "shop-web"}, &appv1.ResourceGroup{}); err == nil {
		t.Error("the group still exists after deletion")
	}
}

func TestGrainSameNamespaceNameInTwoClustersDoesNotCollide(t *testing.T) {
	startGrainPlatform(t, nil, nil)
	addGrainCluster(t, grainSecond, grainSecondUID, grainNS)
	router := newManualRouter()

	for _, cluster := range []string{grainCluster, grainSecond} {
		body := []byte(`{"apiVersion":"app.kubecube.io/v1","kind":"ResourceGroup",
			"metadata":{"name":"shop-web","namespace":"gym"},"spec":{"cluster":"` + cluster + `"}}`)
		recorder := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace=gym&cluster="+cluster, grainUser, body)
		if recorder.Code != http.StatusOK {
			t.Fatalf("POST group for %s = %d: %s", cluster, recorder.Code, recorder.Body.String())
		}
	}

	first := agentgrain.StorageNamespaceFor(grainUID, grainNS)
	second := agentgrain.StorageNamespaceFor(grainSecondUID, grainNS)
	if first == second {
		t.Fatal("two clusters resolved the same storage namespace")
	}
	pivot := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	for storage, cluster := range map[string]string{first: grainCluster, second: grainSecond} {
		stored := &appv1.ResourceGroup{}
		if err := pivot.Get(context.Background(), client.ObjectKey{Namespace: storage, Name: "shop-web"}, stored); err != nil {
			t.Fatalf("group of %s is not in its own storage namespace: %v", cluster, err)
		}
		if stored.Spec.Cluster != cluster {
			t.Errorf("storage %q holds a group for %q, want %q", storage, stored.Spec.Cluster, cluster)
		}
	}

	for _, cluster := range []string{grainCluster, grainSecond} {
		recorder := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups/gym/shop-web?cluster="+cluster, grainUser, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET group from %s = %d: %s", cluster, recorder.Code, recorder.Body.String())
		}
		var got appv1.ResourceGroup
		decodeInto(t, recorder, &got)
		if got.Spec.Cluster != cluster {
			t.Errorf("GET from %s answered group for %s", cluster, got.Spec.Cluster)
		}
	}

	cross := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups/gym/shop-web?cluster="+grainSecond, grainUser, nil)
	if cross.Code != http.StatusOK {
		t.Fatalf("second cluster should have its own group: %s", cross.Body.String())
	}
}

func TestGrainNonAdminIsForbiddenAndCreatesNothing(t *testing.T) {
	storage := startGrainPlatform(t, nil, nil)
	router := newManualRouter()
	body := []byte(`{"metadata":{"name":"shop-web","namespace":"gym"},"spec":{"cluster":"sit-98"}}`)
	post := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace=gym&cluster=sit-98", grainOtherUser, body)
	if post.Code != http.StatusForbidden {
		t.Fatalf("POST as non-admin = %d, want 403: %s", post.Code, post.Body.String())
	}
	list := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups?namespace=gym&cluster=sit-98", grainOtherUser, nil)
	if list.Code != http.StatusForbidden {
		t.Fatalf("GET as non-admin = %d, want 403: %s", list.Code, list.Body.String())
	}
	pivot := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	if err := pivot.Get(context.Background(), client.ObjectKey{Name: storage}, &corev1.Namespace{}); err == nil {
		t.Error("a forbidden create prepared the grain storage namespace")
	}
}

func TestGrainSessionIsReadonlyAndRefusesWriteToolsAndTTL(t *testing.T) {
	const secret = "grain-session-secret"
	t.Setenv("MCP_TOKEN_SECRET", secret)
	storage := agentgrain.StorageNamespaceFor(grainUID, grainNS)
	startGrainPlatform(t, []client.Object{
		grainGroup(storage),
		grainSession(storage, "sess-existing", appv1.SessionPhasePending),
	}, nil)
	router := newManualRouter()
	groupPath := "/api/v1/cube/resourcegroups/gym/shop-web/sessions?cluster=sit-98"

	for name, body := range map[string]string{
		"sandbox mode":              `{"metadata":{"name":"sess-sandbox"},"spec":{"mode":"sandbox"}}`,
		"write tool":                `{"metadata":{"name":"sess-write"},"spec":{"mode":"readonly","tools":["get_resource","sandbox_apply"]}}`,
		"propose tool":              `{"metadata":{"name":"sess-propose"},"spec":{"mode":"readonly","tools":["propose_change"]}}`,
		"request tool":              `{"metadata":{"name":"sess-request"},"spec":{"mode":"readonly","tools":["request_permission"]}}`,
		"modification request tool": `{"metadata":{"name":"sess-modify"},"spec":{"mode":"readonly","tools":["request_scale_workload"]}}`,
		"sandbox ttl":               `{"metadata":{"name":"sess-ttl"},"spec":{"mode":"readonly","sandbox":{"ttl":"1h"}}}`,
		"modification approval":     `{"metadata":{"name":"sess-policy"},"spec":{"mode":"readonly","modificationApproval":{"allowedTools":["request_scale_workload"]}}}`,
	} {
		recorder := perform(router, http.MethodPost, groupPath, grainUser, []byte(body))
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("POST %s = %d, want 400: %s", name, recorder.Code, recorder.Body.String())
		}
	}

	created := perform(router, http.MethodPost, groupPath, grainUser,
		[]byte(`{"metadata":{"name":"sess-read","namespace":"gym"},"spec":{"mode":"readonly","owner":{"user":"mallory","client":"codex"}}}`))
	if created.Code != http.StatusAccepted {
		t.Fatalf("POST readonly session = %d, want 202: %s", created.Code, created.Body.String())
	}
	var answer struct {
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, created, &answer)
	if answer.Session.Namespace != grainNS {
		t.Errorf("answered session namespace = %q, want %q", answer.Session.Namespace, grainNS)
	}
	if answer.Session.Spec.Owner.User != grainUser {
		t.Errorf("session owner = %q, want the logged-in administrator", answer.Session.Spec.Owner.User)
	}
	if answer.Session.Spec.Mode != appv1.SessionModeReadOnly {
		t.Errorf("session mode = %q, want readonly", answer.Session.Spec.Mode)
	}
	if len(answer.Session.Spec.Tools) != len(agentgrain.GrainSessionTools()) {
		t.Errorf("session tools = %v, want the grain readonly set", answer.Session.Spec.Tools)
	}

	stored := &appv1.AgentSession{}
	pivot := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	if err := pivot.Get(context.Background(), client.ObjectKey{Namespace: storage, Name: "sess-read"}, stored); err != nil {
		t.Fatalf("reading the stored session: %v", err)
	}
	if stored.Annotations[constants.AgentMemberNamespaceAnnotation] != grainNS || stored.Spec.GroupRef.Namespace != storage {
		t.Errorf("stored session address = annotations %v, groupRef.namespace %q", stored.Annotations, stored.Spec.GroupRef.Namespace)
	}
	for _, tool := range stored.Spec.Tools {
		if !agentgrain.GrainSessionToolAllowed(tool) {
			t.Errorf("stored grain session carries disallowed tool %q", tool)
		}
	}

	listed := perform(router, http.MethodGet, "/api/v1/cube/resourcegroups/gym/shop-web/sessions?cluster=sit-98", grainUser, nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("GET sessions = %d: %s", listed.Code, listed.Body.String())
	}
	var sessions struct {
		Items []appv1.AgentSession `json:"items"`
	}
	decodeInto(t, listed, &sessions)
	if len(sessions.Items) != 2 {
		t.Errorf("grain session list = %+v", sessions.Items)
	}
	for i := range sessions.Items {
		if sessions.Items[i].Namespace != grainNS || sessions.Items[i].Spec.GroupRef.Namespace != grainNS {
			t.Errorf("listed session presents namespace %q / groupRef %q, want %q",
				sessions.Items[i].Namespace, sessions.Items[i].Spec.GroupRef.Namespace, grainNS)
		}
	}

	got := perform(router, http.MethodGet, "/api/v1/cube/agentsessions/gym/sess-existing?cluster=sit-98", grainUser, nil)
	if got.Code != http.StatusOK {
		t.Fatalf("GET session = %d: %s", got.Code, got.Body.String())
	}
	withoutCluster := perform(router, http.MethodGet, "/api/v1/cube/agentsessions/gym/sess-existing", grainUser, nil)
	if withoutCluster.Code != http.StatusNotFound {
		t.Errorf("GET grain session without cluster = %d, want 404", withoutCluster.Code)
	}
	revoked := perform(router, http.MethodDelete, "/api/v1/cube/agentsessions/gym/sess-existing?cluster=sit-98", grainUser, nil)
	if revoked.Code != http.StatusOK {
		t.Fatalf("DELETE session = %d: %s", revoked.Code, revoked.Body.String())
	}
	var revokedAnswer appv1.AgentSession
	decodeInto(t, revoked, &revokedAnswer)
	if revokedAnswer.Status.Phase != appv1.SessionPhaseRevoked || revokedAnswer.Namespace != grainNS {
		t.Errorf("revoked session = %+v", revokedAnswer)
	}
}

func TestGrainReadySessionIssuesToken(t *testing.T) {
	const secret = "grain-token-secret"
	t.Setenv("MCP_TOKEN_SECRET", secret)
	storage := agentgrain.StorageNamespaceFor(grainUID, grainNS)
	startGrainPlatform(t, []client.Object{grainGroup(storage), grainSession(storage, "sess-ready", appv1.SessionPhaseReady)}, nil)

	recorder := perform(newManualRouter(), http.MethodPost,
		"/api/v1/cube/agentsessions/gym/sess-ready/token?cluster=sit-98", grainUser, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("POST token = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer struct {
		Token   string             `json:"token"`
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, recorder, &answer)
	if answer.Token == "" {
		t.Fatal("no token was issued")
	}
	if answer.Session.Namespace != grainNS || answer.Session.Spec.GroupRef.Namespace != grainNS {
		t.Errorf("token answer presents session at %q / groupRef %q, want %q", answer.Session.Namespace, answer.Session.Spec.GroupRef.Namespace, grainNS)
	}
	established := tokenOf(t, secret, answer.Token)
	if established.SessionNamespace != storage || established.SessionName != "sess-ready" {
		t.Errorf("token points at session %s/%s, want stored %s/sess-ready", established.SessionNamespace, established.SessionName, storage)
	}
	if established.GroupUID != grainGroupUID || established.Owner != grainUser {
		t.Errorf("token scope = group %q owner %q", established.GroupUID, established.Owner)
	}
}

func TestGrainMemberBindingIsRejected(t *testing.T) {
	storage := agentgrain.StorageNamespaceFor(grainUID, grainNS)
	member := anchorObject(grainNS, "env-1", "node-mysql", map[string]string{"app": "shop-web"})
	startGrainPlatform(t, []client.Object{grainGroup(storage)}, nil)
	withMemberMapper(t, memberMapper())
	withMemberReads(t, newFakeDynamic(member))
	router := newManualRouter()

	declared := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups/gym/shop-web/members?cluster=sit-98", grainUser,
		[]byte(`{"apiVersion":"app.kubecube.io/v1","kind":"AgentEnvironment","name":"env-1"}`))
	if declared.Code != http.StatusBadRequest {
		t.Fatalf("POST member = %d, want 400: %s", declared.Code, declared.Body.String())
	}
	if !strings.Contains(declared.Body.String(), "namespace-grain") {
		t.Errorf("POST member refusal does not name the namespace-grain reason: %s", declared.Body.String())
	}

	released := perform(router, http.MethodDelete,
		"/api/v1/cube/resourcegroups/gym/shop-web/members/AgentEnvironment/env-1?apiVersion=app.kubecube.io/v1&cluster=sit-98", grainUser, nil)
	if released.Code != http.StatusBadRequest {
		t.Fatalf("DELETE member = %d, want 400: %s", released.Code, released.Body.String())
	}
	if !strings.Contains(released.Body.String(), "namespace-grain") {
		t.Errorf("DELETE member refusal does not name the namespace-grain reason: %s", released.Body.String())
	}

	// The administrator boundary decides first: an ordinary grain user is
	// refused with 403, not told about the binding rule.
	forbidden := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups/gym/shop-web/members?cluster=sit-98", grainOtherUser,
		[]byte(`{"apiVersion":"app.kubecube.io/v1","kind":"AgentEnvironment","name":"env-1"}`))
	if forbidden.Code != http.StatusForbidden {
		t.Errorf("POST member as non-admin = %d, want 403", forbidden.Code)
	}
}

func TestGrainUnsupportedAPIAnswerExplicitly(t *testing.T) {
	startGrainPlatform(t, nil, nil)
	router := newManualRouter()
	for _, path := range []string{
		"/api/v1/cube/agentpermissions?namespace=gym&cluster=sit-98",
		"/api/v1/cube/permissionrequests?cluster=sit-98",
		"/api/v1/cube/changerequests?cluster=sit-98",
		"/api/v1/cube/modificationapprovalpolicies?cluster=sit-98",
	} {
		admin := perform(router, http.MethodGet, path, grainUser, nil)
		if admin.Code != http.StatusBadRequest {
			t.Errorf("GET %s as admin = %d, want 400 with an explanation: %s", path, admin.Code, admin.Body.String())
		}
		if !strings.Contains(admin.Body.String(), "namespace-grain workspace") {
			t.Errorf("GET %s refusal does not name the limitation: %s", path, admin.Body.String())
		}
		other := perform(router, http.MethodGet, path, grainOtherUser, nil)
		if other.Code != http.StatusForbidden {
			t.Errorf("GET %s as non-admin = %d, want 403", path, other.Code)
		}
	}
}

func TestGrainMissingClusterUIDFailsClosed(t *testing.T) {
	startGrainPlatform(t, nil, nil)
	// A malformed grain record has a managed namespace but no UID.
	addGrainCluster(t, "no-uid", "", grainNS)
	router := newManualRouter()
	body := []byte(`{"metadata":{"name":"shop-web","namespace":"gym"},"spec":{"cluster":"no-uid"}}`)
	admin := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace=gym", grainUser, body)
	if admin.Code != http.StatusBadRequest {
		t.Fatalf("POST against a grain without UID = %d, want 400: %s", admin.Code, admin.Body.String())
	}
	other := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace=gym", grainOtherUser, body)
	if other.Code != http.StatusForbidden {
		t.Errorf("POST as non-admin against a grain without UID = %d, want 403: %s", other.Code, other.Body.String())
	}
}

func TestGrainRejectsAnotherNamespaceAsTarget(t *testing.T) {
	storage := startGrainPlatform(t, nil, nil)
	router := newManualRouter()
	body := []byte(`{"metadata":{"name":"shop-web","namespace":"other"},"spec":{"cluster":"sit-98"}}`)
	admin := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace=other&cluster=sit-98", grainUser, body)
	if admin.Code != http.StatusBadRequest {
		t.Fatalf("POST outside the managed namespace = %d, want 400: %s", admin.Code, admin.Body.String())
	}
	if !strings.Contains(admin.Body.String(), "manages only namespace") {
		t.Errorf("the refusal does not name the managed namespace: %s", admin.Body.String())
	}
	other := perform(router, http.MethodPost, "/api/v1/cube/resourcegroups?namespace=other&cluster=sit-98", grainOtherUser, body)
	if other.Code != http.StatusForbidden {
		t.Errorf("POST outside the managed namespace as non-admin = %d, want 403", other.Code)
	}
	pivot := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	if err := pivot.Get(context.Background(), client.ObjectKey{Name: storage}, &corev1.Namespace{}); err == nil {
		t.Error("a forbidden target prepared the grain storage namespace")
	}
}

func TestGrainRejectsEmbeddedModificationApproval(t *testing.T) {
	storage := agentgrain.StorageNamespaceFor(grainUID, grainNS)
	startGrainPlatform(t, []client.Object{grainGroup(storage)}, nil)
	router := newManualRouter()
	groupPath := "/api/v1/cube/resourcegroups/gym/shop-web/sessions?cluster=sit-98"

	// A session create carrying a non-empty embedded policy is refused.
	refused := perform(router, http.MethodPost, groupPath, grainUser,
		[]byte(`{"metadata":{"name":"sess-policy"},"spec":{"mode":"readonly","modificationApproval":{"allowedTools":["request_scale_workload"]}}}`))
	if refused.Code != http.StatusBadRequest {
		t.Fatalf("grain session with approval policy = %d, want 400: %s", refused.Code, refused.Body.String())
	}
	if msg := decodeAPIError(t, refused).Message; !strings.Contains(msg, "modification approval policies") {
		t.Fatalf("grain session policy refusal = %q, want the grain limitation", msg)
	}

	// An explicit empty policy is no policy at all and is normalized to nil.
	empty := perform(router, http.MethodPost, groupPath, grainUser,
		[]byte(`{"metadata":{"name":"sess-empty-policy"},"spec":{"mode":"readonly","modificationApproval":{}}}`))
	if empty.Code != http.StatusAccepted {
		t.Fatalf("grain session with empty approval policy = %d, want 202: %s", empty.Code, empty.Body.String())
	}
	var answer struct {
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, empty, &answer)
	if answer.Session.Spec.ModificationApproval != nil {
		t.Fatalf("grain session answered policy %+v, want nil", answer.Session.Spec.ModificationApproval)
	}
	stored := &appv1.AgentSession{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().
		Get(context.Background(), client.ObjectKey{Namespace: storage, Name: "sess-empty-policy"}, stored); err != nil {
		t.Fatalf("reading the stored grain session: %v", err)
	}
	if stored.Spec.ModificationApproval != nil {
		t.Fatalf("stored grain session policy = %+v, want nil", stored.Spec.ModificationApproval)
	}

	// An AI preset create with an embedded policy is refused with the same
	// explanation.
	aiPath := "/api/v1/cube/resourcegroups/gym/shop-web/ai-sessions?cluster=sit-98"
	ai := perform(router, http.MethodPost, aiPath, grainUser,
		[]byte(`{"name":"ai-policy","preset":"analyze","modificationApproval":{"allowedTools":["request_scale_workload"]}}`))
	if ai.Code != http.StatusBadRequest {
		t.Fatalf("grain AI session with approval policy = %d, want 400: %s", ai.Code, ai.Body.String())
	}
	if msg := decodeAPIError(t, ai).Message; !strings.Contains(msg, "modification approval policies") {
		t.Fatalf("grain AI session policy refusal = %q", msg)
	}

	// Editing a session's embedded policy is unavailable in a grain workspace:
	// the administrator gets an explicit 400 and anybody else the grain 403.
	putPath := "/api/v1/cube/agentsessions/gym/sess-existing/modification-approval?cluster=sit-98"
	body := []byte(`{"spec":{"allowedTools":["request_scale_workload"]}}`)
	admin := perform(router, http.MethodPut, putPath, grainUser, body)
	if admin.Code != http.StatusBadRequest {
		t.Fatalf("grain session policy edit as admin = %d, want 400: %s", admin.Code, admin.Body.String())
	}
	if msg := decodeAPIError(t, admin).Message; !strings.Contains(msg, "namespace-grain") {
		t.Fatalf("grain session policy edit refusal = %q", msg)
	}
	other := perform(router, http.MethodPut, putPath, grainOtherUser, body)
	if other.Code != http.StatusForbidden {
		t.Fatalf("grain session policy edit as non-admin = %d, want 403: %s", other.Code, other.Body.String())
	}
}

func TestNormalClusterLegacyAddressStillWorks(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	router := newManualRouter()

	for _, path := range []string{
		"/api/v1/cube/resourcegroups/" + testNamespace + "/" + testGroupName,
		"/api/v1/cube/resourcegroups/" + testNamespace + "/" + testGroupName + "?cluster=" + testCluster,
	} {
		recorder := perform(router, http.MethodGet, path, testUser, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, recorder.Code, recorder.Body.String())
		}
		var answer appv1.ResourceGroup
		decodeInto(t, recorder, &answer)
		if answer.Namespace != testNamespace || answer.Spec.Cluster != testCluster {
			t.Errorf("GET %s answered %+v", path, answer)
		}
	}
	// The normal group is stored at its member namespace, not in a derived
	// storage namespace.
	stored := &appv1.ResourceGroup{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().
		Get(context.Background(), client.ObjectKey{Namespace: testNamespace, Name: testGroupName}, stored); err != nil {
		t.Fatalf("normal group is not at its legacy pivot path: %v", err)
	}
}
