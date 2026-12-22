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

	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	userv1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// TestModificationPolicyCRUD covers the administrator guardrail API after
// session policies moved onto the AgentSession: only tenant, project and
// platform scopes exist, the retired session fields are rejected, and the list
// filters to the scopes a caller administers.
func TestModificationPolicyCRUD(t *testing.T) {
	projectAdmin := modTestUser("projadmin", false, userv1.ScopeBinding{
		ScopeType: userv1.ProjectScope, ScopeName: "p1", Role: constants.ProjectAdmin,
	})
	_, _ = modTestPlatform(t, appv1.EnvironmentDev, []client.Object{projectAdmin}, nil)
	human := newManualRouter()
	policyPath := "/api/v1/cube/modificationapprovalpolicies"

	listPolicies := func(user string) []appv1.ModificationApprovalPolicy {
		t.Helper()
		listed := perform(human, http.MethodGet, policyPath, user, nil)
		if listed.Code != http.StatusOK {
			t.Fatalf("%s list policies = %d: %s", user, listed.Code, listed.Body.String())
		}
		var result struct {
			Total int                                `json:"total"`
			Items []appv1.ModificationApprovalPolicy `json:"items"`
		}
		if err := json.Unmarshal(listed.Body.Bytes(), &result); err != nil {
			t.Fatalf("decoding %s policy list: %v", user, err)
		}
		if result.Total != len(result.Items) {
			t.Fatalf("%s policy list total %d != items %d", user, result.Total, len(result.Items))
		}
		return result.Items
	}

	// A tenant administrator creates the tenant's guardrail; the policy name is
	// derived from scope and key.
	tenantCreated := perform(human, http.MethodPost, policyPath, "bob",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Reject","decisionTimeout":"10m","allowedTools":["request_scale_workload"]}}`))
	if tenantCreated.Code != http.StatusOK {
		t.Fatalf("bob create tenant guardrail = %d: %s", tenantCreated.Code, tenantCreated.Body.String())
	}
	var tenantPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(tenantCreated.Body.Bytes(), &tenantPolicy); err != nil {
		t.Fatalf("decoding created tenant guardrail: %v", err)
	}
	if want := modification.PolicyName(appv1.ModificationPolicyScopeTenant, "t1"); tenantPolicy.Name != want {
		t.Fatalf("tenant guardrail name = %q, want %q", tenantPolicy.Name, want)
	}
	if tenantPolicy.Namespace != "kubecube-system" ||
		tenantPolicy.Spec.Scope != appv1.ModificationPolicyScopeTenant || tenantPolicy.Spec.Tenant != "t1" ||
		tenantPolicy.Spec.DefaultAction != appv1.ModificationPolicyDefaultActionReject ||
		tenantPolicy.Spec.DecisionTimeout == nil || tenantPolicy.Spec.DecisionTimeout.Duration != 10*time.Minute ||
		len(tenantPolicy.Spec.AllowedTools) != 1 || tenantPolicy.Spec.AllowedTools[0] != appv1.ToolRequestScaleWorkload {
		t.Fatalf("created tenant guardrail = %+v", tenantPolicy)
	}
	// The same scope and key cannot be created twice.
	if got := perform(human, http.MethodPost, policyPath, "bob",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual"}}`)); got.Code != http.StatusConflict {
		t.Fatalf("duplicate tenant guardrail = %d, want 409: %s", got.Code, got.Body.String())
	}

	// A project administrator creates the project guardrail, and a platform
	// administrator creates the platform guardrail.
	projectCreated := perform(human, http.MethodPost, policyPath, "projadmin",
		[]byte(`{"spec":{"scope":"project","project":"p1","defaultAction":"Manual"}}`))
	if projectCreated.Code != http.StatusOK {
		t.Fatalf("projadmin create project guardrail = %d: %s", projectCreated.Code, projectCreated.Body.String())
	}
	var projectPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(projectCreated.Body.Bytes(), &projectPolicy); err != nil {
		t.Fatalf("decoding created project guardrail: %v", err)
	}
	if projectPolicy.Name != modification.PolicyName(appv1.ModificationPolicyScopeProject, "p1") ||
		projectPolicy.Spec.Scope != appv1.ModificationPolicyScopeProject || projectPolicy.Spec.Project != "p1" {
		t.Fatalf("created project guardrail = %+v", projectPolicy)
	}
	platformCreated := perform(human, http.MethodPost, policyPath, "carol",
		[]byte(`{"spec":{"scope":"platform","defaultAction":"Reject"}}`))
	if platformCreated.Code != http.StatusOK {
		t.Fatalf("carol create platform guardrail = %d: %s", platformCreated.Code, platformCreated.Body.String())
	}
	var platformPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(platformCreated.Body.Bytes(), &platformPolicy); err != nil {
		t.Fatalf("decoding created platform guardrail: %v", err)
	}
	if platformPolicy.Name != modification.PolicyName(appv1.ModificationPolicyScopePlatform, "") ||
		platformPolicy.Spec.Scope != appv1.ModificationPolicyScopePlatform {
		t.Fatalf("created platform guardrail = %+v", platformPolicy)
	}

	// Creation refuses a scope or identity the caller does not administer, and
	// an ordinary user administers none.
	for _, tc := range []struct {
		user string
		body string
		want int
	}{
		{"alice", `{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual"}}`, http.StatusForbidden},
		{"bob", `{"spec":{"scope":"project","project":"p1","defaultAction":"Manual"}}`, http.StatusForbidden},
		{"bob", `{"spec":{"scope":"platform","defaultAction":"Manual"}}`, http.StatusForbidden},
		{"bob", `{"spec":{"scope":"tenant","tenant":"t2","defaultAction":"Manual"}}`, http.StatusForbidden},
		{"projadmin", `{"spec":{"scope":"project","project":"p2","defaultAction":"Manual"}}`, http.StatusForbidden},
		{"carol", `{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual"}}`, http.StatusForbidden},
	} {
		if got := perform(human, http.MethodPost, policyPath, tc.user, []byte(tc.body)); got.Code != tc.want {
			t.Fatalf("%s create %s = %d, want %d: %s", tc.user, tc.body, got.Code, tc.want, got.Body.String())
		}
	}

	// The API accepts guardrail scopes only. A session-scoped policy is refused
	// with an explicit answer naming the AgentSession; the retired fields are
	// unknown to the guardrail shape.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"session scope", `{"spec":{"scope":"session"}}`},
		{"session scope with identity", `{"spec":{"scope":"session","tenant":"t1"}}`},
		{"session owner field", `{"spec":{"scope":"session","owner":"alice"}}`},
		{"sessionRef field", `{"spec":{"scope":"session","sessionRef":{"namespace":"demo-space1","name":"sess-1","uid":"session-uid-1"}}}`},
		{"defaultApprovedMembers field", `{"spec":{"scope":"platform","defaultApprovedMembers":[{"cluster":"member-a","namespace":"demo-space1","kind":"Deployment","name":"web","uid":"target-uid-1","tools":["request_scale_workload"]}]}}`},
		{"tenant owner field", `{"spec":{"scope":"tenant","tenant":"t1","owner":"alice"}}`},
		{"platform with tenant", `{"spec":{"scope":"platform","tenant":"t1"}}`},
		{"tenant with project", `{"spec":{"scope":"tenant","tenant":"t1","project":"p1"}}`},
		{"bad action", `{"spec":{"scope":"platform","defaultAction":"Approve"}}`},
		{"non-request tool", `{"spec":{"scope":"platform","allowedTools":["resource_apply"]}}`},
		{"timeout too short", `{"spec":{"scope":"platform","decisionTimeout":"30s"}}`},
		{"timeout too long", `{"spec":{"scope":"platform","decisionTimeout":"25h"}}`},
	} {
		t.Run("invalid guardrail "+tc.name, func(t *testing.T) {
			got := perform(human, http.MethodPost, policyPath, "carol", []byte(tc.body))
			if got.Code != http.StatusBadRequest {
				t.Fatalf("create %s = %d, want 400: %s", tc.name, got.Code, got.Body.String())
			}
			if tc.name == "session scope" && !strings.Contains(decodeAPIError(t, got).Message, "configured on the AgentSession") {
				t.Fatalf("session scope message = %q", decodeAPIError(t, got).Message)
			}
		})
	}
	if items := listPolicies("carol"); len(items) != 1 || items[0].Name != platformPolicy.Name {
		t.Fatalf("invalid creates stored a guardrail: %+v", items)
	}

	// Each administrator lists only the scopes they manage.
	for _, tc := range []struct {
		user  string
		count int
		name  string
	}{
		{"alice", 0, ""},
		{"bob", 1, tenantPolicy.Name},
		{"projadmin", 1, projectPolicy.Name},
		{"carol", 1, platformPolicy.Name},
	} {
		items := listPolicies(tc.user)
		if len(items) != tc.count {
			t.Fatalf("%s sees %d guardrails, want %d: %+v", tc.user, len(items), tc.count, items)
		}
		if tc.count == 1 && items[0].Name != tc.name {
			t.Fatalf("%s sees %+v, want %s", tc.user, items, tc.name)
		}
	}

	// A guardrail's restrictions update in place while its name, scope and
	// scope identity stay fixed.
	updated := perform(human, http.MethodPut, policyPath+"/"+tenantPolicy.Name, "bob",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual","decisionTimeout":"5m","allowedTools":["request_scale_workload","request_delete_workload"]}}`))
	if updated.Code != http.StatusOK {
		t.Fatalf("bob update tenant guardrail = %d: %s", updated.Code, updated.Body.String())
	}
	var updatedPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(updated.Body.Bytes(), &updatedPolicy); err != nil {
		t.Fatalf("decoding updated guardrail: %v", err)
	}
	if updatedPolicy.Name != tenantPolicy.Name ||
		updatedPolicy.Spec.DefaultAction != appv1.ModificationPolicyDefaultActionManual ||
		updatedPolicy.Spec.DecisionTimeout == nil || updatedPolicy.Spec.DecisionTimeout.Duration != 5*time.Minute ||
		len(updatedPolicy.Spec.AllowedTools) != 2 {
		t.Fatalf("updated guardrail = %+v", updatedPolicy)
	}
	// Moving the scope or its key is refused.
	for _, body := range []string{
		`{"spec":{"scope":"project","project":"p1","defaultAction":"Manual"}}`,
		`{"spec":{"scope":"tenant","tenant":"t2","defaultAction":"Manual"}}`,
		`{"spec":{"scope":"tenant","tenant":"t1","owner":"alice"}}`,
		`{"spec":{"scope":"session"}}`,
	} {
		if got := perform(human, http.MethodPut, policyPath+"/"+tenantPolicy.Name, "bob", []byte(body)); got.Code != http.StatusBadRequest {
			t.Fatalf("bob update tenant guardrail with %s = %d, want 400: %s", body, got.Code, got.Body.String())
		}
	}
	// Another administrator cannot update or delete it.
	if got := perform(human, http.MethodPut, policyPath+"/"+tenantPolicy.Name, "alice",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Manual"}}`)); got.Code != http.StatusForbidden {
		t.Fatalf("alice update bob's guardrail = %d, want 403: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+tenantPolicy.Name, "alice", nil); got.Code != http.StatusForbidden {
		t.Fatalf("alice delete bob's guardrail = %d, want 403: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+tenantPolicy.Name, "bob", nil); got.Code != http.StatusOK {
		t.Fatalf("bob delete tenant guardrail = %d: %s", got.Code, got.Body.String())
	}
	if items := listPolicies("bob"); len(items) != 0 {
		t.Fatalf("deleted guardrail still listed: %+v", items)
	}

	// Platform and project guardrails delete the same way.
	if got := perform(human, http.MethodDelete, policyPath+"/"+platformPolicy.Name, "carol", nil); got.Code != http.StatusOK {
		t.Fatalf("carol delete platform guardrail = %d: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+projectPolicy.Name, "projadmin", nil); got.Code != http.StatusOK {
		t.Fatalf("projadmin delete project guardrail = %d: %s", got.Code, got.Body.String())
	}
	if items := listPolicies("carol"); len(items) != 0 {
		t.Fatalf("platform guardrail still listed: %+v", items)
	}
}

// TestModificationPolicyCRUDLeavesTheSessionUntouched proves the guardrail
// collection and the session-embedded policy are separate surfaces: creating
// and deleting a guardrail leaves an existing session's embedded policy intact.
func TestModificationPolicyCRUDLeavesTheSessionUntouched(t *testing.T) {
	approval := &appv1.SessionModificationApproval{
		AllowedTools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		DefaultApprovedMembers: []appv1.ModificationDefaultApproval{{
			Cluster: testCluster, Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			UID: modTestTargetUID, Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}},
	}
	_, session := modTestPlatformWithApproval(t, appv1.EnvironmentDev,
		modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), approval, nil, nil)
	human := newManualRouter()
	policyPath := "/api/v1/cube/modificationapprovalpolicies"

	created := perform(human, http.MethodPost, policyPath, "bob",
		[]byte(`{"spec":{"scope":"tenant","tenant":"t1","defaultAction":"Reject"}}`))
	if created.Code != http.StatusOK {
		t.Fatalf("bob create tenant guardrail = %d: %s", created.Code, created.Body.String())
	}
	var guardrail appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(created.Body.Bytes(), &guardrail); err != nil {
		t.Fatalf("decoding guardrail: %v", err)
	}
	stored := modTestStoredSession(t, session.Name)
	if stored.Spec.ModificationApproval == nil || len(stored.Spec.ModificationApproval.DefaultApprovedMembers) != 1 ||
		stored.Spec.ModificationApproval.DefaultApprovedMembers[0].UID != modTestTargetUID {
		t.Fatalf("creating a guardrail changed the session policy: %+v", stored.Spec.ModificationApproval)
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+guardrail.Name, "bob", nil); got.Code != http.StatusOK {
		t.Fatalf("bob delete tenant guardrail = %d: %s", got.Code, got.Body.String())
	}
	stored = modTestStoredSession(t, session.Name)
	if stored.Spec.ModificationApproval == nil || len(stored.Spec.ModificationApproval.DefaultApprovedMembers) != 1 ||
		stored.Spec.ModificationApproval.DefaultApprovedMembers[0].UID != modTestTargetUID {
		t.Fatalf("deleting a guardrail changed the session policy: %+v", stored.Spec.ModificationApproval)
	}
	// The guardrail namespace never held a session policy object.
	var policies appv1.ModificationApprovalPolicyList
	if err := mustPivotClient(t).Direct().List(context.Background(), &policies, client.InNamespace("kubecube-system")); err != nil {
		t.Fatalf("listing guardrails: %v", err)
	}
	if len(policies.Items) != 0 {
		t.Fatalf("guardrail list after delete = %+v", policies.Items)
	}
}
