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
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

const (
	modTestSessionUID = "session-uid-1"
	modTestAnchorName = "env-1"
	modTestAnchorUID  = "anchor-uid-1"
)

// modTestGroupAnchor is the environment anchor the session's resource group
// declares. Its label is the membership: the workload below joins through the
// ownerReference, not through a group label of its own.
func modTestGroupAnchor(labels map[string]string) *appv1.AgentEnvironment {
	return &appv1.AgentEnvironment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      modTestAnchorName,
			Namespace: modTestNamespace,
			UID:       types.UID(modTestAnchorUID),
			Labels:    labels,
		},
		Spec: appv1.AgentEnvironmentSpec{
			EnvironmentID: modTestAnchorName, EnvironmentName: "web", TemplateName: "node-mysql",
		},
	}
}

func modTestAnchorOwner() metav1.OwnerReference {
	return metav1.OwnerReference{
		APIVersion: "app.kubecube.io/v1", Kind: "AgentEnvironment",
		Name: modTestAnchorName, UID: types.UID(modTestAnchorUID),
	}
}

// modTestGroupMemberDeployment is a workload the session's resource group
// declares: it is owned by the environment anchor the group has declared, and
// it carries no group label of its own.
func modTestGroupMemberDeployment(namespace, name string, replicas int32, uid string) *appsv1.Deployment {
	deployment := modTestDeploymentIn(namespace, name, replicas)
	deployment.UID = types.UID(uid)
	deployment.OwnerReferences = []metav1.OwnerReference{modTestAnchorOwner()}
	return deployment
}

func modTestGroupMemberDaemonSet(namespace, name, uid string) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: namespace, UID: types.UID(uid), ResourceVersion: modTestTargetRV,
			OwnerReferences: []metav1.OwnerReference{modTestAnchorOwner()},
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "agent", Image: "example/agent:1"}}},
			},
		},
	}
}

func modTestDefaultApprovedMember(name, uid string, tools ...appv1.ToolName) appv1.ModificationDefaultApproval {
	return appv1.ModificationDefaultApproval{
		Cluster: testCluster, Namespace: modTestNamespace, Kind: "Deployment", Name: name, UID: uid, Tools: tools,
	}
}

// modTestSessionApproval is the embedded policy a session carries. There is no
// standalone session policy object in the new model: the policy is stored on
// the AgentSession and its reference is the session itself.
func modTestSessionApproval(members ...appv1.ModificationDefaultApproval) *appv1.SessionModificationApproval {
	return &appv1.SessionModificationApproval{DefaultApprovedMembers: members}
}

func modTestSessionRef() appv1.ObjectRef {
	return appv1.ObjectRef{Namespace: modTestNamespace, Name: "sess-1", UID: modTestSessionUID}
}

// modTestApprovalBody encodes the PUT .../modification-approval body.
func modTestApprovalBody(t *testing.T, approval *appv1.SessionModificationApproval) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Spec *appv1.SessionModificationApproval `json:"spec"`
	}{Spec: approval})
	if err != nil {
		t.Fatalf("marshaling approval request: %v", err)
	}
	return body
}

// modTestCreateSessionBody encodes a human session create body. includeApproval
// distinguishes an explicit value (even {}) from an omitted one.
func modTestCreateSessionBody(t *testing.T, name string, approval *appv1.SessionModificationApproval, includeApproval, recreate bool) []byte {
	t.Helper()
	spec := map[string]interface{}{"mode": string(appv1.SessionModeSandbox)}
	if includeApproval {
		spec["modificationApproval"] = approval
	}
	request := map[string]interface{}{
		"metadata": map[string]string{"name": name},
		"spec":     spec,
	}
	if recreate {
		request["recreate"] = true
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshaling create session request: %v", err)
	}
	return body
}

func modTestSessionCreatePath() string {
	return "/api/v1/cube/resourcegroups/" + modTestNamespace + "/" + testGroupName + "/sessions"
}

func modTestSessionApprovalPath(name string) string {
	return "/api/v1/cube/agentsessions/" + modTestNamespace + "/" + name + "/modification-approval"
}

func modTestStoredSession(t *testing.T, name string) *appv1.AgentSession {
	t.Helper()
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	session := &appv1.AgentSession{}
	if err := cli.Direct().Get(context.Background(), clientKey(modTestNamespace, name), session); err != nil {
		t.Fatalf("reading stored session %s/%s: %v", modTestNamespace, name, err)
	}
	return session
}

func modTestSessionMissing(t *testing.T, name string) bool {
	t.Helper()
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	err = cli.Direct().Get(context.Background(), clientKey(modTestNamespace, name), &appv1.AgentSession{})
	if apierrors.IsNotFound(err) {
		return true
	}
	if err != nil {
		t.Fatalf("reading session %s/%s: %v", modTestNamespace, name, err)
	}
	return false
}

// modTestTerminalSession is a session in a phase an explicit recreate replaces.
func modTestTerminalSession(phase appv1.SessionPhase, approval *appv1.SessionModificationApproval) *appv1.AgentSession {
	session := modTestSession()
	session.Spec.ModificationApproval = approval
	session.Status.Phase = phase
	return session
}

// setSessionApproval updates the stored session and the in-memory object the
// agent middleware carries, mirroring an owner's PUT against the live object.
func setSessionApproval(t *testing.T, session *appv1.AgentSession, approval *appv1.SessionModificationApproval) {
	t.Helper()
	session.Spec.ModificationApproval = approval
	cli, err := pivot()
	if err != nil {
		t.Fatalf("pivot: %v", err)
	}
	stored := &appv1.AgentSession{}
	if err := cli.Direct().Get(context.Background(), clientKey(session.Namespace, session.Name), stored); err != nil {
		t.Fatalf("reading seeded session: %v", err)
	}
	stored.Spec.ModificationApproval = approval
	if err := cli.Direct().Update(context.Background(), stored); err != nil {
		t.Fatalf("updating seeded session policy: %v", err)
	}
}

func TestCreateSessionWithEmbeddedModificationApproval(t *testing.T) {
	recorder, _ := modTestPlatformWithTarget(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
	_ = recorder
	withAuthorize(t, allowAll)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	router := newManualRouter()
	path := modTestSessionCreatePath()

	// The member leaves its cluster and UID to be resolved from the live
	// declared object; the stored session must carry both.
	approval := &appv1.SessionModificationApproval{
		DecisionTimeout: &metav1.Duration{Duration: 10 * time.Minute},
		AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}},
	}
	created := perform(router, http.MethodPost, path, testUser,
		modTestCreateSessionBody(t, "sess-policy", approval, true, false))
	if created.Code != http.StatusAccepted {
		t.Fatalf("POST session with embedded policy = %d, want 202: %s", created.Code, created.Body.String())
	}
	var answer struct {
		Session appv1.AgentSession `json:"session"`
	}
	decodeInto(t, created, &answer)
	session := answer.Session
	if session.Name != "sess-policy" || session.Namespace != modTestNamespace || session.Spec.Owner.User != testUser {
		t.Fatalf("created session = %s/%s owner %q, want %s/sess-policy owned by %s",
			session.Namespace, session.Name, session.Spec.Owner.User, modTestNamespace, testUser)
	}
	if session.Spec.GroupRef.UID != testGroupUID {
		t.Fatalf("created session group = %q, want %q", session.Spec.GroupRef.UID, testGroupUID)
	}
	stored := modTestStoredSession(t, "sess-policy")
	for label, got := range map[string]*appv1.AgentSession{"answer": &answer.Session, "stored": stored} {
		policy := got.Spec.ModificationApproval
		if policy == nil {
			t.Fatalf("%s session carries no embedded policy", label)
		}
		if policy.DecisionTimeout == nil || policy.DecisionTimeout.Duration != 10*time.Minute {
			t.Fatalf("%s policy timeout = %v, want 10m", label, policy.DecisionTimeout)
		}
		if len(policy.AllowedTools) != 1 || policy.AllowedTools[0] != appv1.ToolRequestScaleWorkload {
			t.Fatalf("%s policy allowedTools = %+v", label, policy.AllowedTools)
		}
		if len(policy.DefaultApprovedMembers) != 1 {
			t.Fatalf("%s policy members = %+v, want one", label, policy.DefaultApprovedMembers)
		}
		member := policy.DefaultApprovedMembers[0]
		if member.Cluster != testCluster || member.UID != modTestTargetUID ||
			member.Namespace != modTestNamespace || member.Kind != "Deployment" || member.Name != "web" {
			t.Fatalf("%s policy member = %+v, want the live cluster and UID filled in", label, member)
		}
		if len(member.Tools) != 1 || member.Tools[0] != appv1.ToolRequestScaleWorkload {
			t.Fatalf("%s policy member tools = %+v", label, member.Tools)
		}
	}

	// An omitted policy stores nil.
	omitted := perform(router, http.MethodPost, path, testUser,
		modTestCreateSessionBody(t, "sess-omitted", nil, false, false))
	if omitted.Code != http.StatusAccepted {
		t.Fatalf("POST session without policy = %d, want 202: %s", omitted.Code, omitted.Body.String())
	}
	if stored := modTestStoredSession(t, "sess-omitted"); stored.Spec.ModificationApproval != nil {
		t.Fatalf("omitted policy stored %+v, want nil", stored.Spec.ModificationApproval)
	}

	// An explicit empty value is normalized to nil rather than stored as an
	// empty policy that pretends to be configured.
	empty := perform(router, http.MethodPost, path, testUser,
		modTestCreateSessionBody(t, "sess-empty", &appv1.SessionModificationApproval{}, true, false))
	if empty.Code != http.StatusAccepted {
		t.Fatalf("POST session with empty policy = %d, want 202: %s", empty.Code, empty.Body.String())
	}
	if stored := modTestStoredSession(t, "sess-empty"); stored.Spec.ModificationApproval != nil {
		t.Fatalf("empty policy stored %+v, want nil", stored.Spec.ModificationApproval)
	}
}

func TestCreateSessionEmbeddedApprovalValidatesLiveFacts(t *testing.T) {
	declaredTarget := func() *appsv1.Deployment {
		return modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID)
	}
	approval := func(member appv1.ModificationDefaultApproval) *appv1.SessionModificationApproval {
		return &appv1.SessionModificationApproval{
			AllowedTools:           member.Tools,
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{member},
		}
	}
	validMember := func() appv1.ModificationDefaultApproval {
		return appv1.ModificationDefaultApproval{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}
	}

	cases := []struct {
		name      string
		target    func() *appsv1.Deployment
		approval  func() *appv1.SessionModificationApproval
		allowRBAC bool
		wantCode  int
		wantMsg   string
	}{
		{
			name: "member without the group declaration",
			target: func() *appsv1.Deployment {
				deployment := modTestDeploymentIn(modTestNamespace, "web", 2)
				deployment.Labels = nil
				return deployment
			},
			approval:  func() *appv1.SessionModificationApproval { return approval(validMember()) },
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not a declared member",
		},
		{
			name: "member in another group",
			target: func() *appsv1.Deployment {
				deployment := modTestDeploymentIn(modTestNamespace, "web", 2)
				deployment.Labels = map[string]string{resourcegroup.Label: "other-group"}
				return deployment
			},
			approval:  func() *appv1.SessionModificationApproval { return approval(validMember()) },
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not a declared member",
		},
		{
			name:   "member not found in the member cluster",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				return approval(modTestDefaultApprovedMember("ghost", "", appv1.ToolRequestScaleWorkload))
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "was not found",
		},
		{
			name:   "member names another cluster",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				member := validMember()
				member.Cluster = "member-b"
				member.UID = modTestTargetUID
				return approval(member)
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "but the session's group is in",
		},
		{
			name:   "member UID was replaced",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				return approval(modTestDefaultApprovedMember("web", "old-uid", appv1.ToolRequestScaleWorkload))
			},
			allowRBAC: true,
			wantCode:  http.StatusConflict,
			wantMsg:   "UID mismatch",
		},
		{
			name:      "owner lacks live RBAC for the granted tool",
			target:    declaredTarget,
			approval:  func() *appv1.SessionModificationApproval { return approval(validMember()) },
			allowRBAC: false,
			wantCode:  http.StatusForbidden,
			wantMsg:   "live RBAC",
		},
		{
			name:   "reject action with default-approved members",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				policy := approval(validMember())
				policy.DefaultAction = appv1.ModificationPolicyDefaultActionReject
				return policy
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "cannot also list default-approved members",
		},
		{
			name:   "member tool outside allowed tools",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				member := validMember()
				policy := approval(member)
				policy.AllowedTools = []appv1.ToolName{appv1.ToolRequestRestartWorkload}
				return policy
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not in the policy's allowed tools",
		},
		{
			name:   "non-request allowed tool",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				policy := approval(validMember())
				policy.AllowedTools = []appv1.ToolName{appv1.ToolResourceApply}
				return policy
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not a request-only modification tool",
		},
		{
			name:   "daemonset scale grant",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				return &appv1.SessionModificationApproval{
					DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
						Cluster: testCluster, Namespace: modTestNamespace, Kind: "DaemonSet", Name: "agent",
						Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
					}},
				}
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "cannot target a DaemonSet",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, tc.target(), nil, nil)
			withAuthorize(t, allowAll)
			withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
				return tc.allowRBAC && user == testUser && verb == "patch" &&
					resource == "deployments" && namespace == modTestNamespace
			})
			router := newManualRouter()
			created := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
				modTestCreateSessionBody(t, "sess-refused", tc.approval(), true, false))
			if created.Code != tc.wantCode {
				t.Fatalf("POST session = %d, want %d: %s", created.Code, tc.wantCode, created.Body.String())
			}
			if msg := decodeAPIError(t, created).Message; !strings.Contains(msg, tc.wantMsg) {
				t.Fatalf("refusal message = %q, want %q", msg, tc.wantMsg)
			}
			if !modTestSessionMissing(t, "sess-refused") {
				t.Fatal("a refused session creation stored a session")
			}
		})
	}
}

func TestUpdateSessionModificationApproval(t *testing.T) {
	existingRequest := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "mr-existing", Namespace: modTestNamespace},
		Spec: appv1.ModificationRequestSpec{
			SessionRef: modTestSessionRef(),
			GroupRef: appv1.GroupRef{
				Name: testGroupName, UID: testGroupUID, Cluster: testCluster, Namespace: modTestNamespace,
			},
			Target: appv1.ModificationTarget{
				Cluster: testCluster, APIVersion: "apps/v1", Kind: "Deployment",
				Namespace: modTestNamespace, Name: "web", UID: modTestTargetUID, ResourceVersion: modTestTargetRV,
			},
		},
		Status: appv1.ModificationRequestStatus{
			Phase:    appv1.ModificationRequestPhasePendingUser,
			Owner:    testUser,
			Policies: []appv1.ObjectRef{{Namespace: "kubecube-system", Name: "map-platform-old", UID: "old-policy-uid"}},
		},
	}
	_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID),
		[]client.Object{existingRequest}, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && (verb == "patch" || verb == "delete") &&
			resource == "deployments" && namespace == modTestNamespace
	})

	captured := &capturedModificationAudit{}
	router := newManualAuditRouter(captured)
	path := modTestSessionApprovalPath("sess-1")

	valid := &appv1.SessionModificationApproval{
		DecisionTimeout: &metav1.Duration{Duration: 10 * time.Minute},
		AllowedTools:    []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
		}},
	}

	// A non-owner (even a tenant or platform administrator) cannot configure
	// the session's policy; the refusal is audited.
	for _, other := range []string{"bob", "carol"} {
		refused := perform(router, http.MethodPut, path, other, modTestApprovalBody(t, valid))
		if refused.Code != http.StatusForbidden {
			t.Fatalf("%s PUT session policy = %d, want 403: %s", other, refused.Code, refused.Body.String())
		}
		if msg := decodeAPIError(t, refused).Message; !strings.Contains(msg, "only the session owner") {
			t.Fatalf("%s non-owner refusal = %q", other, msg)
		}
		if got := modTestStoredSession(t, "sess-1").Spec.ModificationApproval; got != nil {
			t.Fatalf("%s refused update stored a policy: %+v", other, got)
		}
		if captured.eventName != auditutils.UpdateAgentSessionModificationApproval.EventName {
			t.Fatalf("%s refused non-owner event = %q", other, captured.eventName)
		}
		refusedPayload := decodeSessionPolicyAudit(t, captured.eventBody)
		if refusedPayload.Event != "update" || refusedPayload.Actor != other || refusedPayload.Outcome != "refused" ||
			refusedPayload.SessionNamespace != modTestNamespace || refusedPayload.SessionName != "sess-1" ||
			refusedPayload.SessionUID != modTestSessionUID || refusedPayload.Owner != testUser ||
			refusedPayload.Spec == nil || refusedPayload.Reason == "" {
			t.Fatalf("%s refused non-owner payload = %+v", other, refusedPayload)
		}
		if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
			t.Fatalf("%s refused non-owner chain = %+v", other, captured.chain)
		}
	}

	// The owner configures a policy; the member UID and cluster are filled in
	// from the live declared object, and the answer carries the session.
	created := perform(router, http.MethodPut, path, testUser, modTestApprovalBody(t, valid))
	if created.Code != http.StatusOK {
		t.Fatalf("alice PUT session policy = %d: %s", created.Code, created.Body.String())
	}
	var createdAnswer struct {
		Session *appv1.AgentSession `json:"session"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdAnswer); err != nil {
		t.Fatalf("decoding answer %q: %v", created.Body.String(), err)
	}
	if createdAnswer.Session == nil || createdAnswer.Session.Name != "sess-1" {
		t.Fatalf("PUT answer = %+v, want the updated session under \"session\"", createdAnswer)
	}
	stored := modTestStoredSession(t, "sess-1")
	for label, policy := range map[string]*appv1.SessionModificationApproval{
		"answer": createdAnswer.Session.Spec.ModificationApproval,
		"stored": stored.Spec.ModificationApproval,
	} {
		if policy == nil {
			t.Fatalf("%s session policy is nil", label)
		}
		if len(policy.DefaultApprovedMembers) != 1 {
			t.Fatalf("%s policy members = %+v", label, policy.DefaultApprovedMembers)
		}
		member := policy.DefaultApprovedMembers[0]
		if member.Cluster != testCluster || member.UID != modTestTargetUID || member.Namespace != modTestNamespace ||
			member.Kind != "Deployment" || member.Name != "web" || len(member.Tools) != 2 {
			t.Fatalf("%s policy member = %+v, want the live identity filled in", label, member)
		}
	}
	if captured.eventName != auditutils.CreateAgentSessionModificationApproval.EventName {
		t.Fatalf("first set event = %q", captured.eventName)
	}
	createdPayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if createdPayload.Event != "create" || createdPayload.Actor != testUser || createdPayload.Outcome != "ok" ||
		createdPayload.SessionNamespace != modTestNamespace || createdPayload.SessionName != "sess-1" ||
		createdPayload.SessionUID != modTestSessionUID || createdPayload.Owner != testUser ||
		createdPayload.Spec == nil || createdPayload.Spec.DecisionTimeout == nil ||
		createdPayload.Spec.DecisionTimeout.Duration != 10*time.Minute ||
		len(createdPayload.Spec.DefaultApprovedMembers) != 1 ||
		createdPayload.Spec.DefaultApprovedMembers[0].UID != modTestTargetUID {
		t.Fatalf("session policy create payload = %+v", createdPayload)
	}
	if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
		t.Fatalf("session policy create chain = %+v", captured.chain)
	}

	// Existing requests keep the policy they resolved; the session update
	// never rewrites them.
	request := getModification(t, modTestNamespace, "mr-existing")
	if request.Status.Phase != appv1.ModificationRequestPhasePendingUser ||
		len(request.Status.Policies) != 1 || request.Status.Policies[0].Name != "map-platform-old" ||
		request.Spec.SessionRef != modTestSessionRef() {
		t.Fatalf("existing request changed during session policy update: %+v", request)
	}

	// Updating the restrictions is recorded as an update.
	updated := valid.DeepCopy()
	updated.DecisionTimeout = &metav1.Duration{Duration: 5 * time.Minute}
	updated.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	updated.DefaultApprovedMembers[0].Tools = []appv1.ToolName{appv1.ToolRequestScaleWorkload}
	updateRecorder := perform(router, http.MethodPut, path, testUser, modTestApprovalBody(t, updated))
	if updateRecorder.Code != http.StatusOK {
		t.Fatalf("alice update session policy = %d: %s", updateRecorder.Code, updateRecorder.Body.String())
	}
	stored = modTestStoredSession(t, "sess-1")
	if stored.Spec.ModificationApproval == nil || stored.Spec.ModificationApproval.DecisionTimeout == nil ||
		stored.Spec.ModificationApproval.DecisionTimeout.Duration != 5*time.Minute ||
		len(stored.Spec.ModificationApproval.AllowedTools) != 1 ||
		len(stored.Spec.ModificationApproval.DefaultApprovedMembers[0].Tools) != 1 {
		t.Fatalf("stored updated policy = %+v", stored.Spec.ModificationApproval)
	}
	if captured.eventName != auditutils.UpdateAgentSessionModificationApproval.EventName {
		t.Fatalf("update event = %q", captured.eventName)
	}
	updatePayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if updatePayload.Event != "update" || updatePayload.Actor != testUser || updatePayload.Outcome != "ok" ||
		updatePayload.Spec == nil || updatePayload.Spec.DecisionTimeout == nil ||
		updatePayload.Spec.DecisionTimeout.Duration != 5*time.Minute {
		t.Fatalf("session policy update payload = %+v", updatePayload)
	}

	// A live fact that stopped matching is refused and leaves the stored policy
	// untouched.
	stale := updated.DeepCopy()
	stale.DefaultApprovedMembers[0].UID = "old-uid"
	staleRecorder := perform(router, http.MethodPut, path, testUser, modTestApprovalBody(t, stale))
	if staleRecorder.Code != http.StatusConflict {
		t.Fatalf("stale member UID update = %d, want 409: %s", staleRecorder.Code, staleRecorder.Body.String())
	}
	if msg := decodeAPIError(t, staleRecorder).Message; !strings.Contains(msg, "UID mismatch") {
		t.Fatalf("stale update message = %q", msg)
	}
	if stored := modTestStoredSession(t, "sess-1"); stored.Spec.ModificationApproval == nil ||
		stored.Spec.ModificationApproval.DecisionTimeout.Duration != 5*time.Minute ||
		stored.Spec.ModificationApproval.DefaultApprovedMembers[0].Tools[0] != appv1.ToolRequestScaleWorkload {
		t.Fatalf("refused update changed the stored policy: %+v", stored.Spec.ModificationApproval)
	}
	if captured.eventName != auditutils.UpdateAgentSessionModificationApproval.EventName {
		t.Fatalf("refused update event = %q", captured.eventName)
	}
	stalePayload := decodeSessionPolicyAudit(t, captured.eventBody)
	if stalePayload.Event != "update" || stalePayload.Actor != testUser || stalePayload.Outcome != "refused" ||
		stalePayload.Spec == nil || stalePayload.Reason == "" {
		t.Fatalf("refused update payload = %+v", stalePayload)
	}
	if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
		t.Fatalf("refused update chain = %+v", captured.chain)
	}

	// Clearing the policy: an empty spec object, a null spec and an absent spec
	// all mean the session has no policy; each emits the delete event.
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"empty spec object", []byte(`{"spec":{}}`)},
		{"null spec", []byte(`{"spec":null}`)},
		{"absent spec", []byte(`{}`)},
		{"default-only spec", []byte(`{"spec":{"defaultAction":"Manual"}}`)},
	} {
		t.Run("clear with "+tc.name, func(t *testing.T) {
			// Put a policy back first so the clear is observable.
			seed := perform(router, http.MethodPut, path, testUser, modTestApprovalBody(t, updated))
			if seed.Code != http.StatusOK {
				t.Fatalf("seed policy = %d: %s", seed.Code, seed.Body.String())
			}
			cleared := perform(router, http.MethodPut, path, testUser, tc.body)
			if cleared.Code != http.StatusOK {
				t.Fatalf("clear = %d, want 200: %s", cleared.Code, cleared.Body.String())
			}
			var answer struct {
				Session appv1.AgentSession `json:"session"`
			}
			decodeInto(t, cleared, &answer)
			if answer.Session.Spec.ModificationApproval != nil {
				t.Fatalf("cleared answer carried policy %+v", answer.Session.Spec.ModificationApproval)
			}
			if stored := modTestStoredSession(t, "sess-1"); stored.Spec.ModificationApproval != nil {
				t.Fatalf("cleared session stored policy %+v", stored.Spec.ModificationApproval)
			}
			if captured.eventName != auditutils.DeleteAgentSessionModificationApproval.EventName {
				t.Fatalf("clear event = %q", captured.eventName)
			}
			clearedPayload := decodeSessionPolicyAudit(t, captured.eventBody)
			if clearedPayload.Event != "delete" || clearedPayload.Actor != testUser || clearedPayload.Outcome != "ok" ||
				clearedPayload.SessionName != "sess-1" || clearedPayload.Owner != testUser || clearedPayload.Spec != nil {
				t.Fatalf("clear payload = %+v", clearedPayload)
			}
			if captured.chain.Decision != "allow" || captured.chain.Result != "ok" {
				t.Fatalf("clear chain = %+v", captured.chain)
			}
		})
	}

	// A malformed body is refused before any audit event is recorded; an
	// unknown field is a refusal rather than a silently dropped restriction.
	captured.eventName = ""
	unreadable := perform(router, http.MethodPut, path, testUser, []byte(`{"spec":{"allowedTools":["request_scale_workload"],"owner":"alice"}}`))
	if unreadable.Code != http.StatusBadRequest {
		t.Fatalf("unknown policy field = %d, want 400: %s", unreadable.Code, unreadable.Body.String())
	}
	if captured.eventName != "" {
		t.Fatalf("an unknown policy field emitted audit event %q", captured.eventName)
	}
	emptyBody := perform(router, http.MethodPut, path, testUser, nil)
	if emptyBody.Code != http.StatusBadRequest {
		t.Fatalf("empty body = %d, want 400: %s", emptyBody.Code, emptyBody.Body.String())
	}
	if captured.eventName != "" {
		t.Fatalf("an empty body emitted audit event %q", captured.eventName)
	}
}

func TestUpdateSessionModificationApprovalLiveValidation(t *testing.T) {
	declaredTarget := func() *appsv1.Deployment {
		return modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID)
	}
	validMember := func() appv1.ModificationDefaultApproval {
		return appv1.ModificationDefaultApproval{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}
	}
	cases := []struct {
		name      string
		target    func() *appsv1.Deployment
		approval  func() *appv1.SessionModificationApproval
		allowRBAC bool
		wantCode  int
		wantMsg   string
	}{
		{
			name: "member not declared",
			target: func() *appsv1.Deployment {
				deployment := modTestDeploymentIn(modTestNamespace, "web", 2)
				deployment.Labels = nil
				return deployment
			},
			approval: func() *appv1.SessionModificationApproval {
				return modTestSessionApproval(validMember())
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not a declared member",
		},
		{
			name:   "member not found",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				return modTestSessionApproval(modTestDefaultApprovedMember("ghost", "", appv1.ToolRequestScaleWorkload))
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "was not found",
		},
		{
			name:   "member names another cluster",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				member := validMember()
				member.Cluster = "member-b"
				member.UID = modTestTargetUID
				return modTestSessionApproval(member)
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "but the session's group is in",
		},
		{
			name:   "member UID was replaced",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				return modTestSessionApproval(modTestDefaultApprovedMember("web", "old-uid", appv1.ToolRequestScaleWorkload))
			},
			allowRBAC: true,
			wantCode:  http.StatusConflict,
			wantMsg:   "UID mismatch",
		},
		{
			name:   "owner lacks live RBAC",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				return modTestSessionApproval(validMember())
			},
			allowRBAC: false,
			wantCode:  http.StatusForbidden,
			wantMsg:   "live RBAC",
		},
		{
			name:   "reject action with members",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				policy := modTestSessionApproval(validMember())
				policy.DefaultAction = appv1.ModificationPolicyDefaultActionReject
				return policy
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "cannot also list default-approved members",
		},
		{
			name:   "member tool outside allowed tools",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				policy := modTestSessionApproval(validMember())
				policy.AllowedTools = []appv1.ToolName{appv1.ToolRequestRestartWorkload}
				return policy
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not in the policy's allowed tools",
		},
		{
			name:   "non-request allowed tool",
			target: declaredTarget,
			approval: func() *appv1.SessionModificationApproval {
				policy := modTestSessionApproval(validMember())
				policy.AllowedTools = []appv1.ToolName{appv1.ToolResourceApply}
				return policy
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not a request-only modification tool",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, tc.target(), nil, nil)
			withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
				return tc.allowRBAC && user == testUser && verb == "patch" &&
					resource == "deployments" && namespace == modTestNamespace
			})
			captured := &capturedModificationAudit{}
			router := newManualAuditRouter(captured)
			got := perform(router, http.MethodPut, modTestSessionApprovalPath("sess-1"), testUser,
				modTestApprovalBody(t, tc.approval()))
			if got.Code != tc.wantCode {
				t.Fatalf("PUT session policy = %d, want %d: %s", got.Code, tc.wantCode, got.Body.String())
			}
			if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, tc.wantMsg) {
				t.Fatalf("refusal message = %q, want %q", msg, tc.wantMsg)
			}
			if stored := modTestStoredSession(t, "sess-1"); stored.Spec.ModificationApproval != nil {
				t.Fatalf("refused update stored a policy: %+v", stored.Spec.ModificationApproval)
			}
			if captured.eventName != auditutils.UpdateAgentSessionModificationApproval.EventName {
				t.Fatalf("refused update event = %q", captured.eventName)
			}
			payload := decodeSessionPolicyAudit(t, captured.eventBody)
			if payload.Event != "update" || payload.Actor != testUser || payload.Outcome != "refused" ||
				payload.SessionName != "sess-1" || payload.Owner != testUser || payload.Reason == "" {
				t.Fatalf("refused update payload = %+v", payload)
			}
			if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
				t.Fatalf("refused update chain = %+v", captured.chain)
			}
		})
	}
}

func TestRecreateSessionInheritsEmbeddedModificationApproval(t *testing.T) {
	for _, phase := range []appv1.SessionPhase{appv1.SessionPhaseRevoked, appv1.SessionPhaseExpired} {
		t.Run(string(phase), func(t *testing.T) {
			approval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
			oldSession := modTestTerminalSession(phase, approval)
			_, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
				modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), oldSession, nil, nil)
			withAuthorize(t, allowAll)
			withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
				return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
			})
			router := newManualRouter()

			created := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
				modTestCreateSessionBody(t, "sess-1", nil, false, true))
			if created.Code != http.StatusAccepted {
				t.Fatalf("recreate terminal session = %d, want 202: %s", created.Code, created.Body.String())
			}
			var answer struct {
				Session appv1.AgentSession `json:"session"`
			}
			decodeInto(t, created, &answer)
			if answer.Session.Name != "sess-1" || answer.Session.Spec.Owner.User != testUser {
				t.Fatalf("recreated answer = %s owner %q", answer.Session.Name, answer.Session.Spec.Owner.User)
			}
			if answer.Session.Spec.ModificationApproval == nil {
				t.Fatal("the recreated session did not inherit the terminal session's embedded policy")
			}
			member := answer.Session.Spec.ModificationApproval.DefaultApprovedMembers
			if len(member) != 1 || member[0].UID != modTestTargetUID || member[0].Cluster != testCluster {
				t.Fatalf("inherited policy members = %+v, want the original grant", member)
			}
			stored := modTestStoredSession(t, "sess-1")
			if stored.UID == session.UID {
				t.Fatalf("recreated session kept the old UID %q", session.UID)
			}
			if stored.Spec.ModificationApproval == nil || len(stored.Spec.ModificationApproval.DefaultApprovedMembers) != 1 ||
				stored.Spec.ModificationApproval.DefaultApprovedMembers[0].UID != modTestTargetUID {
				t.Fatalf("stored recreated policy = %+v", stored.Spec.ModificationApproval)
			}
			if stored.Status.Phase == phase {
				t.Fatalf("stored session still reports the old terminal phase %q", stored.Status.Phase)
			}
		})
	}

	t.Run("explicit policy replaces the inherited policy", func(t *testing.T) {
		oldApproval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
		oldSession := modTestTerminalSession(appv1.SessionPhaseRevoked, oldApproval)
		_, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), oldSession, nil, nil)
		withAuthorize(t, allowAll)
		withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
			return user == testUser && verb == "delete" && resource == "deployments" && namespace == modTestNamespace
		})
		router := newManualRouter()

		replacement := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestDeleteWorkload))
		replacement.AllowedTools = []appv1.ToolName{appv1.ToolRequestDeleteWorkload}
		created := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
			modTestCreateSessionBody(t, "sess-1", replacement, true, true))
		if created.Code != http.StatusAccepted {
			t.Fatalf("recreate with replacement policy = %d, want 202: %s", created.Code, created.Body.String())
		}
		var answer struct {
			Session appv1.AgentSession `json:"session"`
		}
		decodeInto(t, created, &answer)
		policy := answer.Session.Spec.ModificationApproval
		if policy == nil || len(policy.DefaultApprovedMembers) != 1 ||
			len(policy.DefaultApprovedMembers[0].Tools) != 1 ||
			policy.DefaultApprovedMembers[0].Tools[0] != appv1.ToolRequestDeleteWorkload {
			t.Fatalf("recreated policy = %+v, want the explicit replacement, not the inherited policy", policy)
		}
		if len(policy.AllowedTools) != 1 || policy.AllowedTools[0] != appv1.ToolRequestDeleteWorkload {
			t.Fatalf("recreated allowed tools = %+v, want only delete", policy.AllowedTools)
		}
		stored := modTestStoredSession(t, "sess-1")
		if stored.UID == session.UID {
			t.Fatalf("recreate kept the old UID %q", session.UID)
		}
		if stored.Spec.ModificationApproval == nil ||
			len(stored.Spec.ModificationApproval.DefaultApprovedMembers[0].Tools) != 1 ||
			stored.Spec.ModificationApproval.DefaultApprovedMembers[0].Tools[0] != appv1.ToolRequestDeleteWorkload {
			t.Fatalf("stored replacement policy = %+v", stored.Spec.ModificationApproval)
		}
	})

	t.Run("explicit empty clears the inherited policy", func(t *testing.T) {
		approval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
		oldSession := modTestTerminalSession(appv1.SessionPhaseRevoked, approval)
		_, session := modTestPlatformWithSession(t, appv1.EnvironmentDev,
			modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), oldSession, nil, nil)
		withAuthorize(t, allowAll)
		withModificationRBAC(t, func(user, verb, resource, namespace string) bool { return true })
		router := newManualRouter()

		created := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
			modTestCreateSessionBody(t, "sess-1", &appv1.SessionModificationApproval{}, true, true))
		if created.Code != http.StatusAccepted {
			t.Fatalf("recreate with explicit empty policy = %d, want 202: %s", created.Code, created.Body.String())
		}
		var answer struct {
			Session appv1.AgentSession `json:"session"`
		}
		decodeInto(t, created, &answer)
		if answer.Session.Spec.ModificationApproval != nil {
			t.Fatalf("explicit empty policy inherited %+v", answer.Session.Spec.ModificationApproval)
		}
		stored := modTestStoredSession(t, "sess-1")
		if stored.UID == session.UID {
			t.Fatalf("recreate kept the old UID %q", session.UID)
		}
		if stored.Spec.ModificationApproval != nil {
			t.Fatalf("explicit empty policy stored %+v", stored.Spec.ModificationApproval)
		}
	})
}

func TestRecreateSessionRefusals(t *testing.T) {
	cases := []struct {
		name          string
		mutateOld     func(*appv1.AgentSession)
		recreate      bool
		wantCode      int
		wantMsg       string
		wantAudit     bool
		wantReason    string
		wantPrevUID   string
		wantPrevPhase appv1.SessionPhase
	}{
		{
			name:          "active session",
			mutateOld:     func(s *appv1.AgentSession) { s.Status.Phase = appv1.SessionPhaseReady },
			recreate:      true,
			wantCode:      http.StatusConflict,
			wantMsg:       "only a terminal session",
			wantAudit:     true,
			wantReason:    "only a terminal session",
			wantPrevUID:   modTestSessionUID,
			wantPrevPhase: appv1.SessionPhaseReady,
		},
		{
			name: "non-owner",
			mutateOld: func(s *appv1.AgentSession) {
				s.Status.Phase = appv1.SessionPhaseRevoked
				s.Spec.Owner.User = "bob"
			},
			recreate:      true,
			wantCode:      http.StatusForbidden,
			wantMsg:       "only the owner of the terminal session may rebuild it",
			wantAudit:     true,
			wantReason:    "only the owner of the terminal session may rebuild it",
			wantPrevUID:   modTestSessionUID,
			wantPrevPhase: appv1.SessionPhaseRevoked,
		},
		{
			name: "foreign group",
			mutateOld: func(s *appv1.AgentSession) {
				s.Status.Phase = appv1.SessionPhaseRevoked
				s.Spec.GroupRef.UID = "other-group-uid"
			},
			recreate:      true,
			wantCode:      http.StatusConflict,
			wantMsg:       "belongs to another group",
			wantAudit:     true,
			wantReason:    "the same-name session belongs to another group",
			wantPrevUID:   modTestSessionUID,
			wantPrevPhase: appv1.SessionPhaseRevoked,
		},
		{
			name: "non-recreate with an existing terminal name",
			mutateOld: func(s *appv1.AgentSession) {
				s.Status.Phase = appv1.SessionPhaseRevoked
			},
			recreate:      false,
			wantCode:      http.StatusConflict,
			wantMsg:       "already exists; revoke it and use rebuild to replace a terminal session",
			wantAudit:     false,
			wantPrevUID:   modTestSessionUID,
			wantPrevPhase: appv1.SessionPhaseRevoked,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			approval := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
			oldSession := modTestTerminalSession(appv1.SessionPhaseRevoked, approval)
			tc.mutateOld(oldSession)
			_, _ = modTestPlatformWithSession(t, appv1.EnvironmentDev,
				modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), oldSession, nil, nil)
			withAuthorize(t, allowAll)
			withModificationRBAC(t, func(user, verb, resource, namespace string) bool { return true })
			captured := &capturedModificationAudit{}
			router := newManualAuditRouter(captured)

			got := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
				modTestCreateSessionBody(t, "sess-1", nil, false, tc.recreate))
			if got.Code != tc.wantCode {
				t.Fatalf("POST recreate = %d, want %d: %s", got.Code, tc.wantCode, got.Body.String())
			}
			if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, tc.wantMsg) {
				t.Fatalf("refusal message = %q, want %q", msg, tc.wantMsg)
			}
			stored := modTestStoredSession(t, "sess-1")
			if stored.UID != modTestSessionUID {
				t.Fatalf("refused recreate replaced the old session (UID %q)", stored.UID)
			}
			if stored.Status.Phase != tc.wantPrevPhase || stored.Spec.ModificationApproval == nil {
				t.Fatalf("refused recreate changed the old session: phase=%q policy=%+v",
					stored.Status.Phase, stored.Spec.ModificationApproval)
			}
			if tc.wantAudit {
				if captured.eventName != auditutils.RebuildAgentSession.EventName {
					t.Fatalf("refused rebuild event = %q", captured.eventName)
				}
				payload := decodeSessionRebuildAudit(t, captured.eventBody)
				if payload.Event != "rebuild" || payload.Actor != testUser || payload.Outcome != "refused" ||
					payload.SessionNamespace != modTestNamespace || payload.SessionName != "sess-1" ||
					payload.PreviousUID != tc.wantPrevUID || payload.PreviousPhase != string(tc.wantPrevPhase) ||
					!strings.Contains(payload.Reason, tc.wantReason) {
					t.Fatalf("refused rebuild payload = %+v", payload)
				}
				if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
					t.Fatalf("refused rebuild chain = %+v", captured.chain)
				}
			} else if captured.eventName != "" {
				t.Fatalf("non-recreate refusal emitted audit event %q", captured.eventName)
			}
		})
	}
}

func TestRecreateSessionWithoutTerminalOldCreatesNormally(t *testing.T) {
	unrelated := modTestSession()
	unrelated.Name = "other-session"
	_, _ = modTestPlatformWithSession(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), unrelated, nil, nil)
	withAuthorize(t, allowAll)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && verb == "patch" && resource == "deployments" && namespace == modTestNamespace
	})
	captured := &capturedModificationAudit{}
	router := newManualAuditRouter(captured)

	// A recreate with no same-name session is an ordinary create; an explicit
	// policy is validated and audited as a session-policy create, not a rebuild.
	approval := &appv1.SessionModificationApproval{
		AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}},
	}
	created := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
		modTestCreateSessionBody(t, "sess-new", approval, true, true))
	if created.Code != http.StatusAccepted {
		t.Fatalf("recreate with no old session = %d, want 202: %s", created.Code, created.Body.String())
	}
	stored := modTestStoredSession(t, "sess-new")
	if stored.Spec.ModificationApproval == nil || len(stored.Spec.ModificationApproval.DefaultApprovedMembers) != 1 ||
		stored.Spec.ModificationApproval.DefaultApprovedMembers[0].UID != modTestTargetUID {
		t.Fatalf("new session policy = %+v", stored.Spec.ModificationApproval)
	}
	if captured.eventName != auditutils.CreateAgentSessionModificationApproval.EventName {
		t.Fatalf("recreate with no old session event = %q, want session-policy create", captured.eventName)
	}
	payload := decodeSessionPolicyAudit(t, captured.eventBody)
	if payload.Event != "create" || payload.Actor != testUser || payload.Outcome != "ok" ||
		payload.SessionName != "sess-new" || payload.Spec == nil {
		t.Fatalf("recreate with no old session payload = %+v", payload)
	}
	if kept := modTestStoredSession(t, "other-session"); kept.UID != modTestSessionUID {
		t.Fatalf("the unrelated session was disturbed: UID %q", kept.UID)
	}

	// Without an explicit policy there is nothing to audit.
	captured.eventName = ""
	plain := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser,
		modTestCreateSessionBody(t, "sess-plain", nil, false, true))
	if plain.Code != http.StatusAccepted {
		t.Fatalf("plain recreate with no old session = %d, want 202: %s", plain.Code, plain.Body.String())
	}
	if stored := modTestStoredSession(t, "sess-plain"); stored.Spec.ModificationApproval != nil {
		t.Fatalf("plain session stored policy %+v", stored.Spec.ModificationApproval)
	}
	if captured.eventName != "" {
		t.Fatalf("plain create emitted audit event %q", captured.eventName)
	}
}

func TestRecreateSessionValidatesInheritedPolicyLive(t *testing.T) {
	declaredTarget := func() *appsv1.Deployment {
		return modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID)
	}
	oldApproval := func() *appv1.SessionModificationApproval {
		return modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
	}
	cases := []struct {
		name        string
		target      func() *appsv1.Deployment
		oldApproval func() *appv1.SessionModificationApproval
		request     func(*testing.T) []byte
		allowRBAC   bool
		wantCode    int
		wantMsg     string
		wantSpec    bool
	}{
		{
			name: "inherited member lost its group declaration",
			target: func() *appsv1.Deployment {
				deployment := modTestDeploymentIn(modTestNamespace, "web", 2)
				deployment.Labels = nil
				return deployment
			},
			oldApproval: oldApproval,
			request: func(t *testing.T) []byte {
				return modTestCreateSessionBody(t, "sess-1", nil, false, true)
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "not a declared member",
			wantSpec:  true,
		},
		{
			name:        "inherited grant lost owner RBAC",
			target:      declaredTarget,
			oldApproval: oldApproval,
			request: func(t *testing.T) []byte {
				return modTestCreateSessionBody(t, "sess-1", nil, false, true)
			},
			allowRBAC: false,
			wantCode:  http.StatusForbidden,
			wantMsg:   "live RBAC",
			wantSpec:  true,
		},
		{
			name: "inherited member was replaced",
			target: func() *appsv1.Deployment {
				return modTestGroupMemberDeployment(modTestNamespace, "web", 2, "new-uid")
			},
			oldApproval: func() *appv1.SessionModificationApproval {
				return modTestSessionApproval(modTestDefaultApprovedMember("web", "old-uid", appv1.ToolRequestScaleWorkload))
			},
			request: func(t *testing.T) []byte {
				return modTestCreateSessionBody(t, "sess-1", nil, false, true)
			},
			allowRBAC: true,
			wantCode:  http.StatusConflict,
			wantMsg:   "UID mismatch",
			wantSpec:  true,
		},
		{
			name:        "explicit policy with reject and members",
			target:      declaredTarget,
			oldApproval: oldApproval,
			request: func(t *testing.T) []byte {
				invalid := modTestSessionApproval(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
				invalid.DefaultAction = appv1.ModificationPolicyDefaultActionReject
				return modTestCreateSessionBody(t, "sess-1", invalid, true, true)
			},
			allowRBAC: true,
			wantCode:  http.StatusBadRequest,
			wantMsg:   "cannot also list default-approved members",
			wantSpec:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldSession := modTestTerminalSession(appv1.SessionPhaseRevoked, tc.oldApproval())
			_, _ = modTestPlatformWithSession(t, appv1.EnvironmentDev, tc.target(), oldSession, nil, nil)
			withAuthorize(t, allowAll)
			withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
				return tc.allowRBAC && user == testUser && verb == "patch" &&
					resource == "deployments" && namespace == modTestNamespace
			})
			captured := &capturedModificationAudit{}
			router := newManualAuditRouter(captured)

			got := perform(router, http.MethodPost, modTestSessionCreatePath(), testUser, tc.request(t))
			if got.Code != tc.wantCode {
				t.Fatalf("recreate = %d, want %d: %s", got.Code, tc.wantCode, got.Body.String())
			}
			if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, tc.wantMsg) {
				t.Fatalf("refusal message = %q, want %q", msg, tc.wantMsg)
			}
			// The old terminal session stays in place when the replacement is
			// refused; nothing was deleted or created.
			stored := modTestStoredSession(t, "sess-1")
			if stored.UID != modTestSessionUID || stored.Status.Phase != appv1.SessionPhaseRevoked {
				t.Fatalf("refused recreate changed the old session: UID %q phase %q", stored.UID, stored.Status.Phase)
			}
			if captured.eventName != auditutils.RebuildAgentSession.EventName {
				t.Fatalf("refused rebuild event = %q", captured.eventName)
			}
			payload := decodeSessionRebuildAudit(t, captured.eventBody)
			if payload.Event != "rebuild" || payload.Actor != testUser || payload.Outcome != "refused" ||
				payload.PreviousUID != modTestSessionUID || payload.PreviousPhase != string(appv1.SessionPhaseRevoked) ||
				payload.Reason == "" || (payload.Spec != nil) != tc.wantSpec {
				t.Fatalf("refused rebuild payload = %+v", payload)
			}
			if captured.chain.Decision != "deny" || captured.chain.Result != "refused" {
				t.Fatalf("refused rebuild chain = %+v", captured.chain)
			}
		})
	}
}
