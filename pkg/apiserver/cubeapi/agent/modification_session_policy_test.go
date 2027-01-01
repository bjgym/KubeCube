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

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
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

func modTestCreateSessionBody(t *testing.T, name string, approval *appv1.SessionApproval, includeApproval, recreate bool) []byte {
	t.Helper()
	spec := map[string]interface{}{"sandbox": map[string]bool{"enabled": false}, "groupRef": appv1.GroupRef{Name: testGroupName, Namespace: modTestNamespace, Cluster: testCluster, UID: testGroupUID}}
	if includeApproval {
		spec["approval"] = approval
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
	return "/api/v1/cube/agentsessions"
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

// modTestTerminalSession is a session in a phase an explicit recreate replaces.
func modTestTerminalSession(phase appv1.SessionPhase, approval *appv1.SessionApproval) *appv1.AgentSession {
	session := modTestSession()
	session.Spec.Approval = approval
	session.Status.Phase = phase
	return session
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
			approval := modTestResourceApproval(appv1.ApprovalActionAuto, "web", modTestTargetUID, appv1.ApprovalOperationScale)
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
			if stored.Status.Phase != tc.wantPrevPhase || stored.Spec.Approval == nil {
				t.Fatalf("refused recreate changed the old session: phase=%q policy=%+v",
					stored.Status.Phase, stored.Spec.Approval)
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
