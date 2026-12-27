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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func scopedSession(kind appv1.SessionScopeKind) *appv1.AgentSession {
	ref := appv1.ScopeRef{Name: "web", UID: "scope-uid"}
	if kind == appv1.SessionScopeKindResourceGroup {
		ref.Cluster = "member-a"
		ref.Namespace = "dev"
	}
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess", Namespace: "dev"},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "alice"},
			Scope: &appv1.SessionScope{Kind: kind, Ref: ref},
		},
	}
}

// The explicit selection is an intentional empty set when it lists no
// resource, and an empty set must be refused rather than read as All.
func TestExplicitSelectionWithNoResourceIsRefused(t *testing.T) {
	session := scopedSession(appv1.SessionScopeKindResourceGroup)
	session.Spec.Selection = &appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit}

	if err := ValidateAgentSession(context.Background(), nil, session); err == nil {
		t.Fatal("an explicit selection with no resource was accepted")
	}
	session.Spec.Selection.Resources = []appv1.TargetObject{{UID: "uid-1", Kind: "Deployment", Name: "web"}}
	if err := ValidateAgentSession(context.Background(), nil, session); err != nil {
		t.Fatalf("an explicit selection naming an object was refused: %v", err)
	}
}

// Every one of the three scope kinds is bound to its object UID; editing the
// UID is a different scope, not a change to the same session.
func TestAllThreeScopeUIDsAreImmutable(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{
		appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject, appv1.SessionScopeKindResourceGroup,
	} {
		old := scopedSession(kind)
		current := scopedSession(kind)
		current.Spec.Scope.Ref.UID = "another-scope-uid"
		if err := ValidateAgentSessionUpdate(context.Background(), nil, old, current); err == nil {
			t.Errorf("%s scope UID was allowed to change", kind)
		}
	}

	// A legacy session may gain an explicit scope for the same group: that is
	// the compatibility migration, not a scope change.
	legacy := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Owner:    appv1.SessionOwner{User: "alice"},
		GroupRef: appv1.GroupRef{Name: "web", UID: "scope-uid", Cluster: "member-a", Namespace: "dev"},
	}}
	migrated := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{
		Owner:    appv1.SessionOwner{User: "alice"},
		GroupRef: appv1.GroupRef{Name: "web", UID: "scope-uid", Cluster: "member-a", Namespace: "dev"},
		Scope:    &appv1.SessionScope{Kind: appv1.SessionScopeKindResourceGroup, Ref: appv1.ScopeRef{Name: "web", UID: "scope-uid", Cluster: "member-a", Namespace: "dev"}},
	}}
	if err := ValidateAgentSessionUpdate(context.Background(), nil, legacy, migrated); err != nil {
		t.Fatalf("migrating a legacy group session to the same explicit scope was refused: %v", err)
	}
}

func TestPermanentSessionAdmission(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject, appv1.SessionScopeKindResourceGroup} {
		session := scopedSession(kind)
		session.Spec.TTL = duration(0)
		if err := ValidateAgentSession(ctx, nil, session); err != nil {
			t.Errorf("permanent %s session rejected: %v", kind, err)
		}
		session.Spec.TTL = duration(-time.Second)
		if err := ValidateAgentSession(ctx, nil, session); err == nil {
			t.Errorf("%s session accepted a negative TTL", kind)
		}
	}
	session := scopedSession(appv1.SessionScopeKindResourceGroup)
	session.Spec.TTL = duration(0)
	session.Spec.Sandbox.TTL = duration(0)
	if err := ValidateAgentSession(ctx, nil, session); err == nil {
		t.Error("permanent sandbox TTL was accepted")
	}
}

// The session TTL and the sandbox TTL are two lifetimes. Either may be the
// shorter one, and the group's maximum bounds each of them independently.
func TestSessionAndSandboxTTLsAreBoundedIndependently(t *testing.T) {
	group := &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "dev", UID: types.UID("scope-uid")},
		Spec: appv1.ResourceGroupSpec{
			Cluster: "member-a",
			Agent:   appv1.AgentPolicy{MaxSessionTTL: duration(3 * time.Hour)},
		},
	}
	session := scopedSession(appv1.SessionScopeKindResourceGroup)
	session.Spec.TTL = duration(4 * time.Hour)
	session.Spec.Sandbox.TTL = duration(time.Hour)
	cli := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(group).Build()

	if err := ValidateAgentSession(context.Background(), cli, session); err == nil {
		t.Fatal("a session TTL longer than the group allows was accepted")
	}
	session.Spec.TTL = duration(0)
	if err := ValidateAgentSession(context.Background(), cli, session); err == nil {
		t.Fatal("a permanent session bypassed the group cap")
	}
	session.Spec.TTL = duration(2 * time.Hour)
	session.Spec.Sandbox.TTL = duration(4 * time.Hour)
	if err := ValidateAgentSession(context.Background(), cli, session); err == nil {
		t.Fatal("a sandbox TTL longer than the group allows was accepted")
	}
	session.Spec.Sandbox.TTL = duration(time.Hour)
	if err := ValidateAgentSession(context.Background(), cli, session); err != nil {
		t.Fatalf("a session with independent, in-bounds TTLs was refused: %v", err)
	}
}

func TestMalformedSessionCapabilitiesAndApprovalRulesAreRefused(t *testing.T) {
	valid := scopedSession(appv1.SessionScopeKindResourceGroup)
	valid.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
	valid.Spec.Approval = &appv1.SessionApproval{
		DefaultAction: appv1.ApprovalActionAuto,
		KindRules: []appv1.KindApprovalRule{{
			Kind: "Deployment", Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationScale}, Action: appv1.ApprovalActionAuto,
		}},
		ResourceRules: []appv1.ResourceApprovalRule{{
			UID: "payment-uid", Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationScale}, Action: appv1.ApprovalActionManual,
		}},
	}
	if err := ValidateAgentSession(context.Background(), nil, valid); err != nil {
		t.Fatalf("a valid capability and approval shape was refused: %v", err)
	}

	unknownCapability := scopedSession(appv1.SessionScopeKindResourceGroup)
	unknownCapability.Spec.Capabilities = []appv1.SessionCapability{"shell"}
	if err := ValidateAgentSession(context.Background(), nil, unknownCapability); err == nil {
		t.Error("an environment capability in the session family list was accepted")
	}

	conflict := scopedSession(appv1.SessionScopeKindResourceGroup)
	conflict.Spec.Approval = &appv1.SessionApproval{
		KindRules: []appv1.KindApprovalRule{
			{Kind: "Deployment", Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationScale}, Action: appv1.ApprovalActionAuto},
			{Kind: "Deployment", Operations: []appv1.ApprovalOperation{appv1.ApprovalOperationScale}, Action: appv1.ApprovalActionManual},
		},
	}
	if err := ValidateAgentSession(context.Background(), nil, conflict); err == nil {
		t.Error("two conflicting approval rules at the same specificity were accepted")
	}

	noOperation := scopedSession(appv1.SessionScopeKindResourceGroup)
	noOperation.Spec.Approval = &appv1.SessionApproval{
		ResourceRules: []appv1.ResourceApprovalRule{{UID: "uid-1", Operations: []appv1.ApprovalOperation{""}, Action: appv1.ApprovalActionAuto}},
	}
	if err := ValidateAgentSession(context.Background(), nil, noOperation); err == nil {
		t.Error("an approval rule naming an empty operation was accepted")
	}
}

// Tenant and project sessions are for reading and requesting access; they
// cannot ask for a sandbox through either the capability or the flag.
func TestTenantAndProjectSessionsCannotAskForASandbox(t *testing.T) {
	for _, kind := range []appv1.SessionScopeKind{appv1.SessionScopeKindTenant, appv1.SessionScopeKindProject} {
		withCapability := scopedSession(kind)
		withCapability.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilitySandbox}
		if err := ValidateAgentSession(context.Background(), nil, withCapability); err == nil {
			t.Errorf("%s session with the sandbox capability was accepted", kind)
		}
		withFlag := scopedSession(kind)
		enabled := true
		withFlag.Spec.Sandbox.Enabled = &enabled
		if err := ValidateAgentSession(context.Background(), nil, withFlag); err == nil {
			t.Errorf("%s session with sandbox.enabled=true was accepted", kind)
		}
	}
}

// A namespace-grain workspace stays readonly even through the new fields:
// sandbox.enabled may not widen an old workspace.
func TestGrainWorkspaceStaysReadonly(t *testing.T) {
	session := scopedSession(appv1.SessionScopeKindResourceGroup)
	session.Annotations = map[string]string{constants.AgentMemberNamespaceAnnotation: "gym"}
	session.Spec.Mode = appv1.SessionModeReadOnly
	enabled := true
	session.Spec.Sandbox.Enabled = &enabled
	if err := ValidateAgentSession(context.Background(), nil, session); err == nil {
		t.Fatal("a grain session with sandbox.enabled=true was accepted")
	}
	enabled = false
	session.Spec.Sandbox.Enabled = &enabled
	if err := ValidateAgentSession(context.Background(), nil, session); err != nil {
		t.Fatalf("a grain readonly session with sandbox.enabled=false was refused: %v", err)
	}
}

func TestResourceGroupEnvironmentAndHelmPoliciesAreValidated(t *testing.T) {
	valid := &appv1.ResourceGroup{Spec: appv1.ResourceGroupSpec{
		Cluster: "member-a",
		EnvironmentPolicy: appv1.EnvironmentPolicy{
			AllowedCapabilities: []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityStatus, appv1.EnvironmentCapabilityFileRead},
			DeniedCapabilities:  []appv1.EnvironmentCapability{appv1.EnvironmentCapabilityDelete},
		},
		OperationLimits: []appv1.OperationLimit{
			{Operation: appv1.ApprovalOperationScale, Action: appv1.ApprovalActionAuto},
			{Operation: appv1.ApprovalOperationSetImage, Action: appv1.ApprovalActionManual},
		},
		HelmBindings: []appv1.HelmReleaseBinding{{
			Cluster: "member-a", Namespace: "demo", Name: "web", Revision: 2,
			Resources: []appv1.TargetObject{{UID: "uid-1", Kind: "Deployment", Name: "web"}},
		}},
	}}
	if err := ValidateResourceGroup(context.Background(), nil, valid, ""); err != nil {
		t.Fatalf("a valid environment/operation/Helm policy was refused: %v", err)
	}

	conflict := valid.DeepCopy()
	conflict.Spec.EnvironmentPolicy.DeniedCapabilities = append(conflict.Spec.EnvironmentPolicy.DeniedCapabilities, appv1.EnvironmentCapabilityStatus)
	if err := ValidateResourceGroup(context.Background(), nil, conflict, ""); err == nil {
		t.Error("an environment capability both allowed and denied was accepted")
	}

	duplicate := valid.DeepCopy()
	duplicate.Spec.OperationLimits = append(duplicate.Spec.OperationLimits, appv1.OperationLimit{
		Operation: appv1.ApprovalOperationScale, Action: appv1.ApprovalActionDeny,
	})
	if err := ValidateResourceGroup(context.Background(), nil, duplicate, ""); err == nil {
		t.Error("a duplicate operation limit was accepted")
	}

	unnamedHelm := valid.DeepCopy()
	unnamedHelm.Spec.HelmBindings[0].Name = ""
	if err := ValidateResourceGroup(context.Background(), nil, unnamedHelm, ""); err == nil {
		t.Error("a Helm binding without a release name was accepted")
	}
}

func TestChangeApprovalPolicyIsASingletonWithBoundedCounts(t *testing.T) {
	valid := &appv1.ChangeApprovalPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: appv1.ChangeApprovalPolicyName, Namespace: "kubecube-system"},
		Spec: appv1.ChangeApprovalPolicySpec{RequiredApprovers: map[appv1.Environment]int{
			appv1.EnvironmentDev: 0, appv1.EnvironmentStaging: 1, appv1.EnvironmentProd: 3,
		}},
	}
	if err := ValidateChangeApprovalPolicy(valid); err != nil {
		t.Fatalf("a valid policy was refused: %v", err)
	}
	tooMany := valid.DeepCopy()
	tooMany.Spec.RequiredApprovers[appv1.EnvironmentProd] = appv1.MaxChangeApprovers + 1
	if err := ValidateChangeApprovalPolicy(tooMany); err == nil {
		t.Error("a policy asking for more than the maximum approvers was accepted")
	}
	otherName := valid.DeepCopy()
	otherName.Name = "second"
	if err := ValidateChangeApprovalPolicy(otherName); err == nil {
		t.Error("a second policy name was accepted")
	}
	unknownEnvironment := valid.DeepCopy()
	unknownEnvironment.Spec.RequiredApprovers["qa"] = 1
	if err := ValidateChangeApprovalPolicy(unknownEnvironment); err == nil {
		t.Error("a policy naming an unknown environment was accepted")
	}

	// A second object, even under another namespace, is refused by the
	// singleton admission read.
	cli := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(valid).Build()
	second := valid.DeepCopy()
	second.Namespace = "another-system-namespace"
	if err := ValidateChangeApprovalPolicySingleton(context.Background(), cli, second); err == nil {
		t.Error("a second change approval policy object was accepted")
	}
	if err := ValidateChangeApprovalPolicySingleton(context.Background(), cli, valid); err != nil {
		t.Fatalf("the singleton policy's own update was refused: %v", err)
	}
}

func TestMultiSourceChangeEvidenceIsValidated(t *testing.T) {
	helm := &appv1.ChangeRequest{Spec: appv1.ChangeRequestSpec{
		SessionRef:  appv1.ObjectRef{UID: "session-uid"},
		Source:      appv1.ChangeSourceHelm,
		Environment: appv1.EnvironmentProd,
		Summary:     "upgrade web",
		Targets: []appv1.ChangeTarget{{
			Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "web",
		}},
		Evidence: appv1.Evidence{
			Source: appv1.ChangeSourceHelm,
			Digest: "sha256:render",
			Checks: []appv1.EvidenceCheck{{Name: "render", Result: appv1.EvidencePassed}},
			Helm: &appv1.HelmEvidence{
				Release: &appv1.HelmReleaseBinding{Cluster: "member-a", Namespace: "demo", Name: "web", Revision: 2},
				Digest:  "sha256:render",
			},
		},
	}}
	if err := ValidateChangeRequest(helm); err != nil {
		t.Fatalf("a complete Helm change was refused: %v", err)
	}

	noTargets := helm.DeepCopy()
	noTargets.Spec.Targets = nil
	if err := ValidateChangeRequest(noTargets); err == nil {
		t.Error("a Helm change with no target set was accepted")
	}

	noEnvironment := helm.DeepCopy()
	noEnvironment.Spec.Environment = ""
	if err := ValidateChangeRequest(noEnvironment); err == nil {
		t.Error("a non-sandbox change with no group and no environment was accepted")
	}

	badDigest := helm.DeepCopy()
	badDigest.Spec.Evidence.Helm.Digest = "sha256:other"
	if err := ValidateChangeRequest(badDigest); err == nil {
		t.Error("Helm evidence whose digest disagrees with the evidence digest was accepted")
	}

	legacy := &appv1.ChangeRequest{Spec: appv1.ChangeRequestSpec{
		GroupRef:   appv1.GroupRef{UID: "group-uid"},
		SessionRef: appv1.ObjectRef{UID: "session-uid"},
		Summary:    "upgrade web",
		ChangeSet:  appv1.ChangeSet{Namespace: "sandbox", ConfigMapRef: "change-0001", Digest: "sha256:abc"},
		Evidence: appv1.Evidence{
			Digest: "sha256:abc", DryRun: appv1.EvidencePassed, Policy: appv1.EvidencePassed,
			SmokeTest: appv1.EvidencePassed,
		},
	}}
	if err := ValidateChangeRequest(legacy); err != nil {
		t.Fatalf("a legacy sandbox change was refused: %v", err)
	}

	wrongSnapshot := helm.DeepCopy()
	wrongSnapshot.Status.ApprovalSnapshot = &appv1.ApprovalSnapshot{
		Kind: appv1.ApprovalSnapshotKindModificationRequest, CapturedAt: metav1.Now(),
	}
	if err := ValidateChangeRequest(wrongSnapshot); err == nil {
		t.Error("a modification-request snapshot was accepted on a change request")
	}
}
