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

package permission

import (
	"context"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

func scopedSession(kind appv1.SessionScopeKind, name, uid, cluster, namespace string, selection *appv1.SessionSelection, capabilities []appv1.SessionCapability, tools ...appv1.ToolName) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "scoped-session",
			Namespace: "pivot",
			UID:       "scoped-session-uid",
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "alice"},
			Scope: &appv1.SessionScope{
				Kind: kind,
				Ref:  appv1.ScopeRef{Name: name, UID: uid, Cluster: cluster, Namespace: namespace},
			},
			Selection:    selection,
			Capabilities: capabilities,
			Tools:        tools,
			Mode:         appv1.SessionModeReadOnly,
		},
	}
}

func sessionRefGrant(name, sessionNS, sessionName, sessionUID string, operations []appv1.PermissionOperation, target appv1.PermissionTarget, namespaces ...string) appv1.AgentPermission {
	return appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "pivot", UID: types.UID(name + "-uid")},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    "member-a",
			SessionRef: &appv1.ObjectRef{Namespace: sessionNS, Name: sessionName, UID: sessionUID},
			Namespaces: namespaces,
			Target:     target,
			Operations: operations,
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}
}

// Acceptance 01: a tenant session sees the namespaces the tenant owns and no
// other tenant's, even when an authorization was written for both.
func TestAcceptance01TenantBoundary(t *testing.T) {
	ctx := context.Background()
	session := scopedSession(appv1.SessionScopeKindTenant, "tenant-a", "tenant-uid", "", "",
		nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes})
	grant := sessionRefGrant("tenant-read", session.Namespace, session.Name, string(session.UID),
		[]appv1.PermissionOperation{appv1.OperationGet},
		appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
		"proj-a", "proj-b")

	loader := Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return []appv1.AgentPermission{grant}, nil
		},
		Scope: func(context.Context, *appv1.AgentSession, scope.Session) (ScopeResolution, error) {
			return ScopeResolution{Namespaces: []string{"proj-a"}}, nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("proj-a", "web", deploymentGVR, nil, nil)); !decision.Allowed {
		t.Errorf("a target in the tenant's project = %+v, want it allowed", decision)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("proj-b", "web", deploymentGVR, nil, nil)); decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Errorf("a target in another tenant = %+v, want a boundary refusal", decision)
	}
}

// Acceptance 02: a project session reads an ordinary resource that is not in
// any resource group, through a grant that names the session.
func TestAcceptance02ProjectReadsOutsideGroup(t *testing.T) {
	ctx := context.Background()
	session := scopedSession(appv1.SessionScopeKindProject, "shop", "project-uid", "", "",
		nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes})
	grant := sessionRefGrant("project-read", session.Namespace, session.Name, string(session.UID),
		[]appv1.PermissionOperation{appv1.OperationGet},
		appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}}, "space-a")
	groupBaseline := appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: "pivot"},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  "member-a",
			GroupRef: &appv1.GroupRef{Name: "web", UID: "group-uid", Cluster: "member-a", Namespace: "pivot"},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
	}

	loader := Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return []appv1.AgentPermission{groupBaseline, grant}, nil
		},
		Scope: func(context.Context, *appv1.AgentSession, scope.Session) (ScopeResolution, error) {
			return ScopeResolution{Namespaces: []string{"space-a"}}, nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("space-a", "ordinary", deploymentGVR, nil, nil)); !decision.Allowed {
		t.Errorf("an ordinary resource inside the project = %+v, want it allowed by the session grant", decision)
	}
}

// Acceptance 03: a project session still honours an explicit object deny of
// the resource group the target belongs to.
func TestAcceptance03ProjectHonoursTargetGroupDeny(t *testing.T) {
	ctx := context.Background()
	session := scopedSession(appv1.SessionScopeKindProject, "shop", "project-uid", "", "",
		nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes})
	grant := sessionRefGrant("project-read", session.Namespace, session.Name, string(session.UID),
		[]appv1.PermissionOperation{appv1.OperationGet},
		appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}}, "space-a")
	payment := appv1.TargetObject{Namespace: "space-a", APIVersion: "apps/v1", Kind: "Deployment", Name: "payment"}

	loader := Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return []appv1.AgentPermission{grant}, nil
		},
		Scope: func(context.Context, *appv1.AgentSession, scope.Session) (ScopeResolution, error) {
			return ScopeResolution{Namespaces: []string{"space-a"}}, nil
		},
		TargetProtection: func(context.Context, Target) (TargetProtection, error) {
			return TargetProtection{Kinds: KindPolicy{DeniedObjects: []appv1.TargetObject{payment}}}, nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("space-a", "payment", deploymentGVR, nil, nil)); decision.Allowed {
		t.Errorf("the target group's denied object = %+v, want it refused", decision)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("space-a", "frontend", deploymentGVR, nil, nil)); !decision.Allowed {
		t.Errorf("an allowed object beside the denied one = %+v, want it allowed", decision)
	}
}

func resourceGroupSession(selection *appv1.SessionSelection, capabilities []appv1.SessionCapability) *appv1.AgentSession {
	session := scopedSession(appv1.SessionScopeKindResourceGroup, "web", "group-uid", "member-a", "demo-space1",
		selection, capabilities, appv1.ToolGetResource, appv1.ToolAgentEnvironment)
	session.Spec.GroupRef = appv1.GroupRef{Name: "web", UID: "group-uid", Cluster: "member-a", Namespace: "demo-space1"}
	return session
}

func groupObjects() []*unstructured.Unstructured {
	return []*unstructured.Unstructured{
		environmentAnchor(map[string]string{resourcegroup.Label: "group-uid"}),
	}
}

func groupAuthorizations() []appv1.AgentPermission {
	return []appv1.AgentPermission{{
		ObjectMeta: metav1.ObjectMeta{Name: "baseline-web", Namespace: "pivot", UID: "baseline-uid"},
		Spec: appv1.AgentPermissionSpec{
			Cluster:  "member-a",
			GroupRef: &appv1.GroupRef{Name: "web", UID: "group-uid", Cluster: "member-a", Namespace: "pivot"},
			Effect:   appv1.PermissionEffectAllow,
			Source:   appv1.PermissionSourceBaseline,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}}
}

// Acceptance 04 and 07: a session with an explicit Env-01 selection cannot see
// the group's other environment, and unbinding Env-01 takes it out of the
// session on the next resolution.
func TestAcceptance04And07SelectionAndUnbind(t *testing.T) {
	ctx := context.Background()
	selection := &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeExplicit,
		Resources: []appv1.TargetObject{{
			Namespace: "demo-space1", APIVersion: "app.kubecube.io/v1", Kind: "AgentEnvironment", Name: "env-1", UID: "uid-env",
		}},
	}
	session := resourceGroupSession(selection, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes})
	envGVK := schema.GroupVersionKind{Group: "app.kubecube.io", Version: "v1", Kind: "AgentEnvironment"}

	loader := Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return groupAuthorizations(), nil
		},
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return groupObjects(), nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	selected := target("demo-space1", "env-1", envGVK, nil, nil)
	selected.UID = "uid-env"
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, selected); !decision.Allowed {
		t.Errorf("the selected environment = %+v, want it allowed", decision)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "env-2", envGVK, nil, nil)); decision.Allowed {
		t.Errorf("an environment outside the selection = %+v, want it refused", decision)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "ordinary", deploymentGVR, nil, nil)); decision.Allowed {
		t.Errorf("an ordinary member outside the selection = %+v, want it refused", decision)
	}

	// Unbinding removes the anchor's label; the group membership no longer
	// contains it, so the same session selection reaches nothing.
	loader.Objects = func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
		return []*unstructured.Unstructured{environmentAnchor(nil)}, nil
	}
	resolver, err = loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve after unbind: %v", err)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, selected); decision.Allowed {
		t.Errorf("an unbound environment = %+v, want it refused", decision)
	}
}

// Acceptance 06: a session with the environment capability may use the
// environment tool, may not read Kubernetes resources, and may not use the
// environment outside its selection.
func TestAcceptance06EnvironmentCapabilityAndSelection(t *testing.T) {
	ctx := context.Background()
	selection := &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeExplicit,
		Resources: []appv1.TargetObject{{
			Namespace: "demo-space1", APIVersion: "app.kubecube.io/v1", Kind: "AgentEnvironment", Name: "env-1", UID: "uid-env",
		}},
	}
	session := resourceGroupSession(selection, []appv1.SessionCapability{appv1.SessionCapabilityEnvironment})
	loader := Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return groupAuthorizations(), nil
		},
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return groupObjects(), nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	envGVK := schema.GroupVersionKind{Group: "app.kubecube.io", Version: "v1", Kind: "AgentEnvironment"}
	selected := target("demo-space1", "env-1", envGVK, nil, nil)
	selected.UID = "uid-env"
	if decision := resolver.(Set).DecideTool(ctx, appv1.ToolAgentEnvironment, selected); !decision.Allowed {
		t.Errorf("environment tool = %+v, want it allowed by the environment capability", decision)
	}
	if decision := resolver.(Set).DecideTool(ctx, appv1.ToolGetResource, selected); decision.Allowed {
		t.Errorf("kubernetes read = %+v, want it refused without the kubernetes capability", decision)
	}
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, target("demo-space1", "env-2", envGVK, nil, nil)); decision.Allowed {
		t.Errorf("an unselected environment = %+v, want it refused", decision)
	}
}

// Acceptance 10: a generic apply on an environment-derived resource is refused
// even when an explicit direct grant names it; the environment is changed
// through its own operation, not a generic write.
func TestAcceptance10GenericWriteToEnvironmentChildIsRefused(t *testing.T) {
	ctx := context.Background()
	session := resourceGroupSession(nil, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes})
	objects := []*unstructured.Unstructured{
		environmentAnchor(map[string]string{resourcegroup.Label: "group-uid"}),
		unstructuredOf("apps/v1", "Deployment", "runtime", "uid-runtime", nil, anchorOwner()),
	}
	direct := appv1.AgentPermission{
		ObjectMeta: metav1.ObjectMeta{Name: "direct-runtime", Namespace: "pivot", UID: "direct-uid"},
		Spec: appv1.AgentPermissionSpec{
			Cluster:    "member-a",
			GroupRef:   &appv1.GroupRef{Name: "web", UID: "group-uid", Cluster: "member-a", Namespace: "pivot"},
			Namespaces: []string{"demo-space1"},
			Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}},
			Operations: []appv1.PermissionOperation{appv1.OperationApply, appv1.OperationGet},
			Execution:  appv1.ExecutionDirect,
			Effect:     appv1.PermissionEffectAllow,
			Source:     appv1.PermissionSourceManual,
		},
		Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive},
	}

	loader := Loader{
		Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return append(groupAuthorizations(), direct), nil
		},
		Objects: func(context.Context, *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
			return objects, nil
		},
	}
	resolver, err := loader.Resolve(ctx, session)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	runtime := target("demo-space1", "runtime", deploymentGVR, nil, nil)
	if decision := resolver.Decide(ctx, appv1.ToolGetResource, runtime); !decision.Allowed {
		t.Errorf("reading the environment child = %+v, want it allowed", decision)
	}
	if decision := resolver.DecideOperation(ctx, appv1.OperationApply, runtime); decision.Allowed || !strings.Contains(decision.Reason, "environment") {
		t.Errorf("generic apply on the environment child = %+v, want an environment refusal", decision)
	}
}

// Acceptance 12: losing the owner's own RBAC stops an otherwise granted direct
// operation; the grant is a ceiling, not a substitute for the owner's rights.
func TestAcceptance12OwnerLostRBAC(t *testing.T) {
	ctx := context.Background()
	direct := Grant{
		Name:       "direct",
		Effect:     appv1.PermissionEffectAllow,
		Operations: []appv1.PermissionOperation{appv1.OperationApply},
		Execution:  appv1.ExecutionDirect,
		Scope:      Scope{Namespaces: []string{"demo-space1"}},
	}
	runtime := target("demo-space1", "web", deploymentGVR, nil, nil)

	stillAllowed := Set{Grants: []Grant{direct}, Live: LiveAuthorizerFunc(func(context.Context, appv1.PermissionOperation, Target) (bool, string) {
		return true, ""
	})}
	if decision := stillAllowed.DecideOperation(ctx, appv1.OperationApply, runtime); !decision.Allowed || decision.Outcome != OutcomeAllowed {
		t.Errorf("owner still has RBAC = %+v, want allowed", decision)
	}

	lost := Set{Grants: []Grant{direct}, Live: LiveAuthorizerFunc(func(context.Context, appv1.PermissionOperation, Target) (bool, string) {
		return false, "the owner's RBAC no longer allows apply"
	})}
	if decision := lost.DecideOperation(ctx, appv1.OperationApply, runtime); decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Errorf("owner lost RBAC = %+v, want denied", decision)
	}
}

// The shared facts reader is the wiring point between the API types and the
// decision. It reads an explicit scope, and it keeps an old GroupRef session
// legacy rather than upgrading it.
func TestScopeFactsFromSession(t *testing.T) {
	legacy := loaderSession()
	legacyFacts, err := scope.FactsOf(legacy)
	if err != nil {
		t.Fatalf("facts of a legacy session: %v", err)
	}
	if legacyFacts.Scoped {
		t.Error("a session without a scope was read as scoped")
	}

	scoped := resourceGroupSession(&appv1.SessionSelection{Mode: appv1.SessionSelectionModeExplicit, Resources: []appv1.TargetObject{{
		Namespace: "demo-space1", APIVersion: "apps/v1", Kind: "Deployment", Name: "web",
	}}}, []appv1.SessionCapability{appv1.SessionCapabilityKubernetes})
	facts, err := scope.FactsOf(scoped)
	if err != nil {
		t.Fatalf("facts of a scoped session: %v", err)
	}
	if !facts.Scoped || string(facts.Scope.Kind) != "ResourceGroup" || facts.Scope.Ref.UID != "group-uid" {
		t.Errorf("facts = %+v, want the explicit ResourceGroup scope", facts)
	}
	if err := facts.Valid(); err != nil {
		t.Errorf("facts are not valid: %v", err)
	}
}
