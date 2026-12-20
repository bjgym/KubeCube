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
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

const (
	modTestSessionUID = "session-uid-1"
	modTestPolicyUID  = "policy-uid-default"
)

func modTestSessionPolicyName() string {
	return modification.PolicyName(appv1.ModificationPolicyScopeSession, modTestSessionUID)
}

func modTestSessionPolicyRef() *appv1.ObjectRef {
	return &appv1.ObjectRef{Namespace: modTestNamespace, Name: "sess-1", UID: modTestSessionUID}
}

// modTestGroupMemberDeployment is a workload the session's resource group
// declares: it carries the group label a session policy's default approval
// requires.
func modTestGroupMemberDeployment(namespace, name string, replicas int32, uid string) *appsv1.Deployment {
	deployment := modTestDeploymentIn(namespace, name, replicas)
	deployment.UID = types.UID(uid)
	deployment.Labels = map[string]string{resourcegroup.Label: testGroupUID}
	return deployment
}

func modTestGroupMemberDaemonSet(namespace, name, uid string) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: namespace, UID: types.UID(uid), ResourceVersion: modTestTargetRV,
			Labels: map[string]string{resourcegroup.Label: testGroupUID},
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

func modTestSessionPolicyFixture(members ...appv1.ModificationDefaultApproval) *appv1.ModificationApprovalPolicy {
	return &appv1.ModificationApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      modTestSessionPolicyName(),
			Namespace: "kubecube-system",
			UID:       types.UID(modTestPolicyUID),
		},
		Spec: appv1.ModificationApprovalPolicySpec{
			Scope:                  appv1.ModificationPolicyScopeSession,
			Owner:                  testUser,
			SessionRef:             modTestSessionPolicyRef(),
			DefaultApprovedMembers: members,
		},
	}
}

func modTestSessionPolicySpec(members ...appv1.ModificationDefaultApproval) appv1.ModificationApprovalPolicySpec {
	return appv1.ModificationApprovalPolicySpec{
		Scope:                  appv1.ModificationPolicyScopeSession,
		Owner:                  testUser,
		SessionRef:             modTestSessionPolicyRef(),
		DefaultApprovedMembers: members,
	}
}

func sessionPolicyBody(t *testing.T, spec appv1.ModificationApprovalPolicySpec) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Spec appv1.ModificationApprovalPolicySpec `json:"spec"`
	}{Spec: spec})
	if err != nil {
		t.Fatalf("marshaling policy request: %v", err)
	}
	return body
}

func getModificationPolicy(t *testing.T, name string) *appv1.ModificationApprovalPolicy {
	t.Helper()
	policy := &appv1.ModificationApprovalPolicy{}
	if err := mustPivotClient(t).Direct().Get(context.Background(), types.NamespacedName{Namespace: "kubecube-system", Name: name}, policy); err != nil {
		t.Fatalf("reading modification approval policy %s: %v", name, err)
	}
	return policy
}

func TestModificationSessionPolicyLifecycle(t *testing.T) {
	_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
	withModificationRBAC(t, func(user, verb, resource, namespace string) bool {
		return user == testUser && (verb == "patch" || verb == "delete") && resource == "deployments" && namespace == modTestNamespace
	})
	human := newManualRouter()
	policyPath := "/api/v1/cube/modificationapprovalpolicies"
	name := modTestSessionPolicyName()
	listPolicies := func(user string) []appv1.ModificationApprovalPolicy {
		t.Helper()
		recorder := perform(human, http.MethodGet, policyPath, user, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s list policies = %d: %s", user, recorder.Code, recorder.Body.String())
		}
		var result struct {
			Total int                                `json:"total"`
			Items []appv1.ModificationApprovalPolicy `json:"items"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
			t.Fatalf("decoding policy list: %v", err)
		}
		if result.Total != len(result.Items) {
			t.Fatalf("policy list total %d != items %d", result.Total, len(result.Items))
		}
		return result.Items
	}

	// The session and owner must be live and consistent before a policy is saved.
	noRef := modTestSessionPolicySpec()
	noRef.SessionRef = nil
	if got := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, noRef)); got.Code != http.StatusBadRequest {
		t.Fatalf("create without sessionRef = %d, want 400: %s", got.Code, got.Body.String())
	}
	missingSession := modTestSessionPolicySpec()
	missingSession.SessionRef = &appv1.ObjectRef{Namespace: modTestNamespace, Name: "missing", UID: modTestSessionUID}
	if got := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, missingSession)); got.Code != http.StatusBadRequest {
		t.Fatalf("create for an unknown session = %d, want 400: %s", got.Code, got.Body.String())
	}
	replacedSession := modTestSessionPolicySpec()
	replacedSession.SessionRef = &appv1.ObjectRef{Namespace: modTestNamespace, Name: "sess-1", UID: "old-session-uid"}
	if got := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, replacedSession)); got.Code != http.StatusConflict {
		t.Fatalf("create for a replaced session = %d, want 409: %s", got.Code, got.Body.String())
	}
	wrongOwner := modTestSessionPolicySpec()
	wrongOwner.Owner = "bob"
	if got := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, wrongOwner)); got.Code != http.StatusForbidden {
		t.Fatalf("create naming another owner = %d, want 403: %s", got.Code, got.Body.String())
	}

	// Bob does not own the session and cannot create its policy even when
	// naming the real session and owner.
	memberSpec := modTestSessionPolicySpec(appv1.ModificationDefaultApproval{
		Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
		Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
	})
	if got := perform(human, http.MethodPost, policyPath, "bob", sessionPolicyBody(t, memberSpec)); got.Code != http.StatusForbidden {
		t.Fatalf("bob create alice's session policy = %d, want 403: %s", got.Code, got.Body.String())
	}
	if items := listPolicies(testUser); len(items) != 0 {
		t.Fatalf("refused creates stored policies: %+v", items)
	}

	// The owner creates a policy whose member leaves cluster and UID to be
	// resolved from the live declared member object.
	spec := memberSpec
	spec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
	spec.DecisionTimeout = &metav1.Duration{Duration: 10 * time.Minute}
	created := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, spec))
	if created.Code != http.StatusOK {
		t.Fatalf("alice create session policy = %d: %s", created.Code, created.Body.String())
	}
	var createdPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(created.Body.Bytes(), &createdPolicy); err != nil {
		t.Fatalf("decoding created policy: %v", err)
	}
	if createdPolicy.Name != name || createdPolicy.Namespace != "kubecube-system" ||
		createdPolicy.Spec.Scope != appv1.ModificationPolicyScopeSession || createdPolicy.Spec.Owner != testUser {
		t.Fatalf("created policy = %+v", createdPolicy)
	}
	if createdPolicy.Spec.SessionRef == nil || createdPolicy.Spec.SessionRef.Namespace != modTestNamespace ||
		createdPolicy.Spec.SessionRef.Name != "sess-1" || createdPolicy.Spec.SessionRef.UID != modTestSessionUID {
		t.Fatalf("created policy sessionRef = %+v", createdPolicy.Spec.SessionRef)
	}
	if len(createdPolicy.Spec.DefaultApprovedMembers) != 1 {
		t.Fatalf("created policy members = %+v", createdPolicy.Spec.DefaultApprovedMembers)
	}
	member := createdPolicy.Spec.DefaultApprovedMembers[0]
	if member.Cluster != testCluster || member.UID != modTestTargetUID || member.Namespace != modTestNamespace ||
		member.Kind != "Deployment" || member.Name != "web" || len(member.Tools) != 1 ||
		member.Tools[0] != appv1.ToolRequestScaleWorkload {
		t.Fatalf("created policy member = %+v, want live cluster and UID filled in", member)
	}
	stored := getModificationPolicy(t, name)
	if len(stored.Spec.DefaultApprovedMembers) != 1 ||
		stored.Spec.DefaultApprovedMembers[0].UID != modTestTargetUID ||
		stored.Spec.DefaultApprovedMembers[0].Cluster != testCluster {
		t.Fatalf("stored policy = %+v, want the filled member pins", stored.Spec)
	}

	// Only the owner sees the session policy.
	if items := listPolicies(testUser); len(items) != 1 || items[0].Name != name {
		t.Fatalf("alice policy list = %+v, want only her session policy", items)
	}
	for _, other := range []string{"bob", "carol", "erin"} {
		if items := listPolicies(other); len(items) != 0 {
			t.Fatalf("%s sees policies they do not manage: %+v", other, items)
		}
	}

	// The owner updates the restrictions in place.
	updatedSpec := modTestSessionPolicySpec(appv1.ModificationDefaultApproval{
		Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
		Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload},
	})
	updatedSpec.AllowedTools = []appv1.ToolName{appv1.ToolRequestScaleWorkload, appv1.ToolRequestDeleteWorkload}
	updatedSpec.DecisionTimeout = &metav1.Duration{Duration: 5 * time.Minute}
	updated := perform(human, http.MethodPut, policyPath+"/"+name, testUser, sessionPolicyBody(t, updatedSpec))
	if updated.Code != http.StatusOK {
		t.Fatalf("alice update session policy = %d: %s", updated.Code, updated.Body.String())
	}
	var updatedPolicy appv1.ModificationApprovalPolicy
	if err := json.Unmarshal(updated.Body.Bytes(), &updatedPolicy); err != nil {
		t.Fatalf("decoding updated policy: %v", err)
	}
	if updatedPolicy.Spec.DecisionTimeout == nil || updatedPolicy.Spec.DecisionTimeout.Duration != 5*time.Minute ||
		len(updatedPolicy.Spec.AllowedTools) != 2 ||
		len(updatedPolicy.Spec.DefaultApprovedMembers) != 1 ||
		updatedPolicy.Spec.DefaultApprovedMembers[0].UID != modTestTargetUID ||
		len(updatedPolicy.Spec.DefaultApprovedMembers[0].Tools) != 2 {
		t.Fatalf("updated policy = %+v", updatedPolicy.Spec)
	}

	// Session reference and owner identity stay immutable.
	changedRefSpec := updatedSpec
	changedRefSpec.SessionRef = &appv1.ObjectRef{Namespace: modTestNamespace, Name: "sess-2", UID: modTestSessionUID}
	if got := perform(human, http.MethodPut, policyPath+"/"+name, testUser, sessionPolicyBody(t, changedRefSpec)); got.Code != http.StatusBadRequest {
		t.Fatalf("update changing sessionRef = %d, want 400: %s", got.Code, got.Body.String())
	}
	changedOwnerSpec := updatedSpec
	changedOwnerSpec.Owner = "bob"
	if got := perform(human, http.MethodPut, policyPath+"/"+name, testUser, sessionPolicyBody(t, changedOwnerSpec)); got.Code != http.StatusForbidden {
		t.Fatalf("update changing owner = %d, want 403: %s", got.Code, got.Body.String())
	}

	// Another user cannot update or delete it.
	if got := perform(human, http.MethodPut, policyPath+"/"+name, "bob", sessionPolicyBody(t, updatedSpec)); got.Code != http.StatusForbidden {
		t.Fatalf("bob update alice's policy = %d, want 403: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+name, "bob", nil); got.Code != http.StatusForbidden {
		t.Fatalf("bob delete alice's policy = %d, want 403: %s", got.Code, got.Body.String())
	}
	if got := perform(human, http.MethodDelete, policyPath+"/"+name, testUser, nil); got.Code != http.StatusOK {
		t.Fatalf("alice delete her policy = %d: %s", got.Code, got.Body.String())
	}
	if items := listPolicies(testUser); len(items) != 0 {
		t.Fatalf("deleted policy still listed: %+v", items)
	}
}

func TestModificationSessionPolicyRejectsInvalidDefaultApprovals(t *testing.T) {
	policyPath := "/api/v1/cube/modificationapprovalpolicies"

	t.Run("member without a live object", func(t *testing.T) {
		_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		spec := modTestSessionPolicySpec(appv1.ModificationDefaultApproval{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "ghost",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		})
		got := perform(newManualRouter(), http.MethodPost, policyPath, testUser, sessionPolicyBody(t, spec))
		if got.Code != http.StatusBadRequest {
			t.Fatalf("member missing from the member cluster = %d, want 400: %s", got.Code, got.Body.String())
		}
	})

	for _, tc := range []struct {
		name   string
		labels map[string]string
	}{
		{"member without a group label", nil},
		{"member in another group", map[string]string{resourcegroup.Label: "other-group"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := modTestDeploymentIn(modTestNamespace, "web", 2)
			target.Labels = tc.labels
			_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, target, nil, nil)
			withModificationRBAC(t, func(string, string, string, string) bool { return true })
			spec := modTestSessionPolicySpec(appv1.ModificationDefaultApproval{
				Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
				Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
			})
			got := perform(newManualRouter(), http.MethodPost, policyPath, testUser, sessionPolicyBody(t, spec))
			if got.Code != http.StatusBadRequest {
				t.Fatalf("undeclared group member = %d, want 400: %s", got.Code, got.Body.String())
			}
			if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, "not a declared member") {
				t.Fatalf("undeclared group member message = %q, want the group membership refusal", msg)
			}
		})
	}

	t.Run("member UID was replaced", func(t *testing.T) {
		_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, modTestGroupMemberDeployment(modTestNamespace, "web", 2, "new-uid"), nil, nil)
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		spec := modTestSessionPolicySpec(appv1.ModificationDefaultApproval{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web", UID: "old-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		})
		got := perform(newManualRouter(), http.MethodPost, policyPath, testUser, sessionPolicyBody(t, spec))
		if got.Code != http.StatusConflict {
			t.Fatalf("stale member UID = %d, want 409: %s", got.Code, got.Body.String())
		}
		if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, "UID mismatch") {
			t.Fatalf("stale member UID message = %q, want the UID mismatch refusal", msg)
		}
	})

	t.Run("owner lacks live RBAC for a granted tool", func(t *testing.T) {
		_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
		withModificationRBAC(t, func(string, string, string, string) bool { return false })
		spec := modTestSessionPolicySpec(appv1.ModificationDefaultApproval{
			Namespace: modTestNamespace, Kind: "Deployment", Name: "web",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		})
		got := perform(newManualRouter(), http.MethodPost, policyPath, testUser, sessionPolicyBody(t, spec))
		if got.Code != http.StatusForbidden {
			t.Fatalf("grant without owner RBAC = %d, want 403: %s", got.Code, got.Body.String())
		}
		if msg := decodeAPIError(t, got).Message; !strings.Contains(msg, "live RBAC") {
			t.Fatalf("owner RBAC refusal message = %q", msg)
		}
	})

	t.Run("member kind cannot run the tool", func(t *testing.T) {
		agent := modTestGroupMemberDaemonSet(modTestNamespace, "agent", "agent-uid")
		_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, []client.Object{agent})
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		spec := modTestSessionPolicySpec(appv1.ModificationDefaultApproval{
			Namespace: modTestNamespace, Kind: "DaemonSet", Name: "agent", UID: "agent-uid",
			Tools: []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		})
		got := perform(newManualRouter(), http.MethodPost, policyPath, testUser, sessionPolicyBody(t, spec))
		if got.Code != http.StatusBadRequest {
			t.Fatalf("DaemonSet scale grant = %d, want 400: %s", got.Code, got.Body.String())
		}
	})

	t.Run("policy validation rejects bad member grants", func(t *testing.T) {
		_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		human := newManualRouter()

		toolOutsideAllowed := modTestSessionPolicySpec(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
		toolOutsideAllowed.AllowedTools = []appv1.ToolName{appv1.ToolRequestRestartWorkload}
		if got := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, toolOutsideAllowed)); got.Code != http.StatusBadRequest {
			t.Fatalf("member tool outside allowedTools = %d, want 400: %s", got.Code, got.Body.String())
		}

		duplicated := modTestSessionPolicySpec(
			modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload),
			modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestDeleteWorkload),
		)
		if got := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, duplicated)); got.Code != http.StatusBadRequest {
			t.Fatalf("duplicate default-approved member = %d, want 400: %s", got.Code, got.Body.String())
		}

		rejecting := modTestSessionPolicySpec(modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload))
		rejecting.DefaultAction = appv1.ModificationPolicyDefaultActionReject
		if got := perform(human, http.MethodPost, policyPath, testUser, sessionPolicyBody(t, rejecting)); got.Code != http.StatusBadRequest {
			t.Fatalf("rejecting policy with default-approved members = %d, want 400: %s", got.Code, got.Body.String())
		}
		stored := &appv1.ModificationApprovalPolicy{}
		err := mustPivotClient(t).Direct().Get(context.Background(), types.NamespacedName{Namespace: "kubecube-system", Name: modTestSessionPolicyName()}, stored)
		if !apierrors.IsNotFound(err) {
			t.Fatalf("rejected policies stored a policy: err=%v policy=%+v", err, stored)
		}
	})

	t.Run("admin scopes cannot default-approve", func(t *testing.T) {
		_, _ = modTestPlatformWithTarget(t, appv1.EnvironmentDev, modTestGroupMemberDeployment(modTestNamespace, "web", 2, modTestTargetUID), nil, nil)
		withModificationRBAC(t, func(string, string, string, string) bool { return true })
		human := newManualRouter()
		member := modTestDefaultApprovedMember("web", modTestTargetUID, appv1.ToolRequestScaleWorkload)

		tenantSpec := appv1.ModificationApprovalPolicySpec{
			Scope: appv1.ModificationPolicyScopeTenant, Tenant: modTestTenant,
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{member},
		}
		if got := perform(human, http.MethodPost, policyPath, "bob", sessionPolicyBody(t, tenantSpec)); got.Code != http.StatusBadRequest {
			t.Fatalf("tenant policy with default-approved members = %d, want 400: %s", got.Code, got.Body.String())
		}
		platformSpec := appv1.ModificationApprovalPolicySpec{
			Scope:                  appv1.ModificationPolicyScopePlatform,
			DefaultApprovedMembers: []appv1.ModificationDefaultApproval{member},
		}
		if got := perform(human, http.MethodPost, policyPath, "carol", sessionPolicyBody(t, platformSpec)); got.Code != http.StatusBadRequest {
			t.Fatalf("platform policy with default-approved members = %d, want 400: %s", got.Code, got.Body.String())
		}

		// Administrator guardrail policies without standing grants still work.
		tenantGuardrail := appv1.ModificationApprovalPolicySpec{
			Scope: appv1.ModificationPolicyScopeTenant, Tenant: modTestTenant,
			DefaultAction: appv1.ModificationPolicyDefaultActionManual,
			AllowedTools:  []appv1.ToolName{appv1.ToolRequestScaleWorkload},
		}
		if got := perform(human, http.MethodPost, policyPath, "bob", sessionPolicyBody(t, tenantGuardrail)); got.Code != http.StatusOK {
			t.Fatalf("tenant guardrail policy = %d: %s", got.Code, got.Body.String())
		}
		platformGuardrail := appv1.ModificationApprovalPolicySpec{
			Scope:         appv1.ModificationPolicyScopePlatform,
			DefaultAction: appv1.ModificationPolicyDefaultActionReject,
		}
		if got := perform(human, http.MethodPost, policyPath, "carol", sessionPolicyBody(t, platformGuardrail)); got.Code != http.StatusOK {
			t.Fatalf("platform guardrail policy = %d: %s", got.Code, got.Body.String())
		}
	})
}
