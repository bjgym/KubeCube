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

package mcp

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

func environmentTestSession() *appv1.AgentSession {
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "session", UID: types.UID("session-uid")},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "alice"},
			Scope: &appv1.SessionScope{
				Kind: appv1.SessionScopeKindResourceGroup,
				Ref:  appv1.ScopeRef{Name: "web", UID: "group-uid", Cluster: "cluster-a", Namespace: "ns"},
			},
			Selection: &appv1.SessionSelection{
				Mode: appv1.SessionSelectionModeExplicit,
				Resources: []appv1.TargetObject{{
					APIVersion: "app.kubecube.io/v1",
					Kind:       "AgentEnvironment",
					Name:       "env-1",
					Namespace:  "ns",
					UID:        "anchor-1",
				}},
			},
			Capabilities:            []appv1.SessionCapability{appv1.SessionCapabilityEnvironment},
			EnvironmentCapabilities: []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityFileRead},
			Tools:                   []appv1.ToolName{appv1.ToolAgentEnvironment},
		},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, ExpiresAt: &expires},
	}
}

func environmentTestGroup() *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns", UID: types.UID("group-uid")},
		Spec:       appv1.ResourceGroupSpec{Cluster: "cluster-a"},
	}
}

func environmentTestTargets() []EnvironmentTarget {
	return []EnvironmentTarget{
		{
			AnchorUID: "anchor-1", Namespace: "ns", Name: "env-1",
			EnvironmentID: "env-1", EnvironmentName: "Env-01", TemplateName: "python",
			GroupMember: true,
		},
		{
			AnchorUID: "anchor-2", Namespace: "ns", Name: "env-2",
			EnvironmentID: "env-2", EnvironmentName: "Env-02", TemplateName: "python",
			GroupMember: true,
		},
	}
}

func TestEnvironmentSelectionListsOnlyAvailableTargets(t *testing.T) {
	session := environmentTestSession()
	extra := session.Spec.Selection.Resources[0]
	extra.Name = "env-2"
	extra.UID = "anchor-2"
	session.Spec.Selection.Resources = append(session.Spec.Selection.Resources, extra)
	targets := append(environmentTestTargets(), EnvironmentTarget{GroupMember: true, Name: "other", EnvironmentID: "outside", AnchorUID: "anchor-3", Namespace: "ns"})
	d, err := DecideEnvironmentCall(session, environmentTestGroup(), EnvToolFileRead, "", targets, time.Now())
	if err != nil || d.Allowed || !strings.Contains(d.Reason, "env_id=env-1") || !strings.Contains(d.Reason, "env_id=env-2") || strings.Contains(d.Reason, "outside") {
		t.Fatalf("unexpected choices: %+v %v", d, err)
	}
}

func TestEnvironmentActionSchemas(t *testing.T) {
	for _, tool := range EnvironmentTools() {
		switch tool.Name {
		case EnvToolBrowserClick:
			if len(tool.InputSchema["oneOf"].([]any)) != 2 {
				t.Fatal("missing selector or coordinate alternatives")
			}
		case EnvToolMiddlewareMount:
			if len(tool.InputSchema["oneOf"].([]any)) != 5 || len(tool.InputSchema["examples"].([]any)) != 5 {
				t.Fatal("incomplete mount actions")
			}
		case EnvToolReset, EnvToolDelete, EnvToolExpose:
			if tool.InputSchema["properties"].(map[string]any)["preview"] == nil {
				t.Fatalf("missing preview on %s", tool.Name)
			}
		case EnvToolFileRead:
			if !strings.Contains(tool.Description, "4 MiB") {
				t.Fatal("stale response limit")
			}
		}
	}
}

func TestDecideEnvironmentCallUsesTheSessionSelection(t *testing.T) {
	now := time.Now()
	decision, err := DecideEnvironmentCall(environmentTestSession(), environmentTestGroup(), EnvToolFileRead, "", environmentTestTargets(), now)
	if err != nil {
		t.Fatalf("DecideEnvironmentCall: %v", err)
	}
	if !decision.Allowed || decision.Target.EnvironmentID != "env-1" {
		t.Fatalf("decision = %+v, want the selected env-1", decision)
	}

	decision, err = DecideEnvironmentCall(environmentTestSession(), environmentTestGroup(), EnvToolFileRead, "env-2", environmentTestTargets(), now)
	if err != nil {
		t.Fatalf("DecideEnvironmentCall: %v", err)
	}
	if decision.Allowed {
		t.Fatal("an environment outside the explicit selection was allowed")
	}
}

func TestDecideEnvironmentCallStopsWhenTheAnchorIsUnbound(t *testing.T) {
	targets := environmentTestTargets()
	targets[0].GroupMember = false
	decision, err := DecideEnvironmentCall(environmentTestSession(), environmentTestGroup(), EnvToolDescribe, "", targets, time.Now())
	if err != nil {
		t.Fatalf("DecideEnvironmentCall: %v", err)
	}
	if decision.Allowed {
		t.Fatal("an environment anchor that is no longer bound was allowed")
	}
}

func TestDecideEnvironmentCallEnforcesTemplateAndCapabilityCeilings(t *testing.T) {
	targets := environmentTestTargets()
	targets[0].TemplateName = "java"
	group := environmentTestGroup()
	group.Spec.TemplatePolicy.AllowedEnvironmentTemplates = []string{"python"}
	decision, err := DecideEnvironmentCall(environmentTestSession(), group, EnvToolFileRead, "", targets, time.Now())
	if err != nil {
		t.Fatalf("DecideEnvironmentCall: %v", err)
	}
	if decision.Allowed {
		t.Fatal("an environment whose template the group disallows was allowed")
	}

	group = environmentTestGroup()
	group.Spec.EnvironmentPolicy.AllowedCapabilities = []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityStatus}
	decision, err = DecideEnvironmentCall(environmentTestSession(), group, EnvToolFileRead, "", environmentTestTargets(), time.Now())
	if err != nil {
		t.Fatalf("DecideEnvironmentCall: %v", err)
	}
	if decision.Allowed {
		t.Fatal("an environment capability the group disallows was allowed")
	}
}

func TestDecideEnvironmentCallRefusesLegacySessions(t *testing.T) {
	session := environmentTestSession()
	session.Spec.Scope = nil
	session.Spec.Selection = nil
	session.Spec.Capabilities = nil
	session.Spec.EnvironmentCapabilities = nil
	decision, err := DecideEnvironmentCall(session, environmentTestGroup(), EnvToolDescribe, "", environmentTestTargets(), time.Now())
	if err != nil {
		t.Fatalf("DecideEnvironmentCall: %v", err)
	}
	if decision.Allowed {
		t.Fatal("a legacy session was silently upgraded to the environment surface")
	}
}

// A group ceiling that demands a person or a change request is a state the
// call and the preview both name. It is not an executable decision: the
// handler forwards nothing while the outcome is not Allowed, so an unapproved
// side effect never runs, and the reason says which flow would release it.
func TestEnvironmentOperationLimitReportsTheFlowItDemands(t *testing.T) {
	limits := []struct {
		name    string
		action  appv1.ApprovalAction
		outcome scope.Outcome
	}{
		{"deny", appv1.ApprovalActionDeny, scope.OutcomeDenied},
		{"manual", appv1.ApprovalActionManual, scope.OutcomeApprovalRequired},
		{"change", appv1.ApprovalActionChangeRequest, scope.OutcomeApprovalRequired},
		{"auto", appv1.ApprovalActionAuto, scope.OutcomeAllowed},
	}

	for _, tt := range limits {
		t.Run(tt.name, func(t *testing.T) {
			group := environmentTestGroup()
			group.Spec.OperationLimits = []appv1.OperationLimit{{
				Operation: appv1.ApprovalOperationFileRead,
				Action:    tt.action,
			}}
			decision, err := DecideEnvironmentCall(environmentTestSession(), group, EnvToolFileRead, "", environmentTestTargets(), time.Now())
			if err != nil {
				t.Fatalf("DecideEnvironmentCall: %v", err)
			}

			if decision.Outcome != tt.outcome {
				t.Fatalf("outcome = %q, want %q", decision.Outcome, tt.outcome)
			}
			if want := tt.outcome == scope.OutcomeAllowed; decision.Executable() != want {
				t.Fatalf("Executable() = %v for %q, want %v", decision.Executable(), tt.outcome, want)
			}
			if tt.outcome != scope.OutcomeAllowed {
				if decision.Allowed {
					t.Fatalf("a %q decision reported Allowed, so a side effect could run unapproved", tt.outcome)
				}
				if decision.Reason == "" {
					t.Errorf("a %q decision carried no reason for the caller to quote", tt.outcome)
				}
			}
			if tt.outcome == scope.OutcomeDenied && decision.Target.EnvironmentID != "" {
				t.Errorf("a refusal named the environment it refuses, which reads as a partial allow: %+v", decision.Target)
			}
		})
	}
}

// A tool the group's ceiling forbids, or sends through a change request with
// no flow on this surface, is not offered. Manual still has the approval flow,
// so its tools stay discoverable for the caller to enter it.
func TestEnvironmentToolsForSessionHidesWhatTheCeilingWithholds(t *testing.T) {
	for _, action := range []appv1.ApprovalAction{appv1.ApprovalActionDeny} {
		group := environmentTestGroup()
		group.Spec.OperationLimits = []appv1.OperationLimit{{
			Operation: appv1.ApprovalOperationFileRead,
			Action:    action,
		}}
		for _, tool := range EnvironmentToolsForSession(environmentTestSession(), group) {
			if tool.Name == EnvToolFileRead {
				t.Errorf("file_read was discovered under the %s ceiling", action)
			}
		}
	}

	for _, action := range []appv1.ApprovalAction{appv1.ApprovalActionAuto, appv1.ApprovalActionManual, appv1.ApprovalActionChangeRequest} {
		group := environmentTestGroup()
		group.Spec.OperationLimits = []appv1.OperationLimit{{
			Operation: appv1.ApprovalOperationFileRead,
			Action:    action,
		}}
		offered := false
		for _, tool := range EnvironmentToolsForSession(environmentTestSession(), group) {
			if tool.Name == EnvToolFileRead {
				offered = true
			}
		}
		if !offered {
			t.Errorf("file_read was hidden under a %s ceiling", action)
		}
	}
}

// The environment family is one catalogue, so its write tools cannot be filed
// as reads: a read filed as a read is callable by a session that may only
// read, while a write filed as one is exactly the overreach this vocabulary
// exists to prevent. The classification is derived, so a later edit cannot
// silently put a write back under read.
func TestEnvironmentWriteToolsAreNotFiledAsReads(t *testing.T) {
	writes := map[string]bool{
		EnvToolReset: true, EnvToolDelete: true, EnvToolExpose: true,
		EnvToolShellExec: true, EnvToolProcessStart: true, EnvToolProcessStop: true,
		EnvToolFileWrite: true, EnvToolBrowserNavigate: true, EnvToolBrowserClick: true,
		EnvToolBrowserType: true, EnvToolBrowserEval: true,
		// Starting download tracking configures the browser's download directory.
		EnvToolBrowserSwitch: true, EnvToolBrowserDownloads: true, EnvToolBrowserCancelDownload: true, EnvToolBrowserUpload: true,
		EnvToolMiddlewareQuery: true, EnvToolMiddlewareReset: true, EnvToolMiddlewareMount: true,
	}
	reads := map[string]bool{
		EnvToolDescribe: true, EnvToolEndpoints: true, EnvToolProcessList: true,
		EnvToolServiceLogs: true, EnvToolFileList: true, EnvToolFileRead: true,
		EnvToolBrowserSnapshot: true, EnvToolBrowserScreenshot: true,
		EnvToolBrowserTargets: true,
		EnvToolBrowserConsole: true, EnvToolBrowserNetwork: true, EnvToolMiddlewareStatus: true,
	}

	tiers := make(map[string]Tier)
	for _, tool := range EnvironmentTools() {
		tiers[tool.Name] = tool.Tier
	}
	if len(tiers) != len(EnvironmentToolNames()) {
		t.Fatalf("the catalogue advertises %d environment tools, the family names %d", len(tiers), len(EnvironmentToolNames()))
	}
	for name := range writes {
		if tiers[name] != TierEnvironmentWrite {
			t.Errorf("%s is tier %q, want %q: it runs a side effect inside the environment", name, tiers[name], TierEnvironmentWrite)
		}
	}
	for name := range reads {
		if tiers[name] != TierRead {
			t.Errorf("%s is tier %q, want %q: it only observes the environment", name, tiers[name], TierRead)
		}
		if EnvironmentToolWritesState(name) {
			t.Errorf("%s is reported as a state write by the exported gate", name)
		}
	}
	for name := range writes {
		if !EnvironmentToolWritesState(name) {
			t.Errorf("%s is not reported as a state write by the exported gate", name)
		}
	}

	// The complete catalogue has to carry the same classification, because
	// tools/list and tools/call read that one table.
	for _, tool := range Catalogue() {
		if want, ok := tiers[tool.Name]; ok && tool.Tier != want {
			t.Errorf("the merged catalogue files %s as %q, the environment family as %q", tool.Name, tool.Tier, want)
		}
	}
}

func TestEnvironmentBrowserToolsFollowSessionAndApproval(t *testing.T) {
	targets := environmentTestTargets()
	for _, name := range []string{EnvToolBrowserTargets, EnvToolBrowserSwitch, EnvToolBrowserDownloads, EnvToolBrowserCancelDownload, EnvToolBrowserUpload} {
		t.Run(name, func(t *testing.T) {
			session, group := environmentTestSession(), environmentTestGroup()
			call := func(want scope.Outcome) {
				t.Helper()
				d, err := DecideEnvironmentCall(session, group, name, "env-1", targets, time.Now())
				if err != nil || d.Outcome != want || d.Capability != appv1.EnvironmentCapabilityBrowser || d.Executable() != want.Executable() {
					t.Fatalf("decision = %+v, %v, want browser capability and outcome %s", d, err, want)
				}
			}
			call(scope.OutcomeDenied)
			session.Spec.EnvironmentCapabilities = []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityBrowser}
			call(scope.OutcomeAllowed)
			session.Spec.Tools = []appv1.ToolName{appv1.ToolFileRead}
			call(scope.OutcomeDenied)
			session.Spec.Tools = []appv1.ToolName{appv1.ToolName(name)}
			if tools := EnvironmentToolsForSession(session, group); len(tools) != 1 || tools[0].Name != name {
				t.Fatalf("explicit tool grant did not restrict discovery to %q", name)
			}
			call(scope.OutcomeAllowed)
			group.Spec.OperationLimits = []appv1.OperationLimit{{Operation: appv1.ApprovalOperationBrowser, Action: appv1.ApprovalActionManual}}
			call(scope.OutcomeApprovalRequired)
			if tools := EnvironmentToolsForSession(session, group); len(tools) != 1 || tools[0].Name != name {
				t.Fatal("a browser tool stayed hidden when its Manual approval flow was available")
			}
		})
	}
}

func TestEnvironmentToolsForSessionFollowsCapabilities(t *testing.T) {
	tools := EnvironmentToolsForSession(environmentTestSession(), environmentTestGroup())
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.Name] = true
	}
	if !names[EnvToolFileRead] {
		t.Error("file_read is missing from a session granted file_read")
	}
	if names[EnvToolShellExec] {
		t.Error("shell_exec was offered to a session that was not granted shell")
	}
}

func TestEnvironmentGrantRequiresItsOwnSecret(t *testing.T) {
	now := time.Now()
	claims := EnvironmentGrantClaims{
		IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix(),
		SessionUID: "session-uid", Owner: "alice", GroupUID: "group-uid",
		EnvironmentID: "env-1", Tool: EnvToolDescribe, Capability: string(appv1.EnvironmentCapabilityStatus),
		SessionPhase: string(appv1.SessionPhaseReady), SessionExpiresAt: now.Add(time.Hour).Unix(),
		Capabilities: []string{string(appv1.EnvironmentCapabilityStatus)},
	}
	token, err := SignEnvironmentGrant("independent-environment-secret", claims)
	if err != nil {
		t.Fatalf("SignEnvironmentGrant: %v", err)
	}
	if _, err := VerifyEnvironmentGrant("independent-environment-secret", token, now); err != nil {
		t.Fatalf("VerifyEnvironmentGrant: %v", err)
	}
	if _, err := VerifyEnvironmentGrant("resource-session-secret", token, now); err == nil {
		t.Fatal("the environment grant verified under the resource-session secret")
	}
}
