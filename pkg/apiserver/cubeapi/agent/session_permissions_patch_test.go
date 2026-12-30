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
	"strings"
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestSessionPermissionsPatchWriteAndClear(t *testing.T) {
	operations := []appv1.SessionKindPermission{{Kind: "Pod", Operations: []string{"get", "logs"}}}
	addition := appv1.SessionObjectPermission{}
	seed := &appv1.AgentSession{}
	seed.Spec.Permissions = &appv1.SessionPermissions{
		Operations: &operations,
		Additions:  []appv1.SessionObjectPermission{addition},
		Restrictions: []appv1.SessionObjectPermission{{
			Cluster:    "member-a",
			Target:     appv1.TargetObject{Kind: "Pod", Name: "worker", UID: "worker-uid"},
			Operations: []string{"exec"},
		}},
	}

	// A patch that does not mention permissions keeps the whole block, and a
	// patch that mentions only one list keeps its siblings. An old client
	// omitting the block therefore cannot remove a restriction.
	merged, err := applySessionMergePatch(seed, []byte(`{"spec":{"permissions":{"additions":[]}}}`))
	if err != nil {
		t.Fatalf("merge additions clear: %v", err)
	}
	normalizeSessionPermissions(merged.Spec.Permissions)
	if merged.Spec.Permissions == nil || merged.Spec.Permissions.Operations == nil ||
		len(*merged.Spec.Permissions.Operations) != 1 ||
		len(merged.Spec.Permissions.Additions) != 0 || len(merged.Spec.Permissions.Restrictions) != 1 {
		t.Fatalf("clearing additions lost the other rules: %+v", merged.Spec.Permissions)
	}

	// An explicitly empty operations table is a deny-all decision and must
	// survive both the patch and serialization instead of becoming an
	// omitted field.
	denyAll, err := applySessionMergePatch(seed, []byte(`{"spec":{"permissions":{"operations":[]}}}`))
	if err != nil {
		t.Fatalf("merge deny all: %v", err)
	}
	normalizeSessionPermissions(denyAll.Spec.Permissions)
	if denyAll.Spec.Permissions == nil || denyAll.Spec.Permissions.Operations == nil ||
		len(*denyAll.Spec.Permissions.Operations) != 0 {
		t.Fatalf("explicit empty operations was lost: %+v", denyAll.Spec.Permissions)
	}
	encoded, err := json.Marshal(denyAll.Spec.Permissions)
	if err != nil {
		t.Fatalf("marshal deny all: %v", err)
	}
	if !strings.Contains(string(encoded), `"operations":[]`) {
		t.Fatalf("explicit empty operations serialized as %s", encoded)
	}

	// An explicit null block restores the legacy behavior and clears every
	// operation and object rule.
	cleared, err := applySessionMergePatch(seed, []byte(`{"spec":{"permissions":null}}`))
	if err != nil {
		t.Fatalf("merge block clear: %v", err)
	}
	normalizeSessionPermissions(cleared.Spec.Permissions)
	if cleared.Spec.Permissions != nil {
		t.Fatalf("clearing permissions kept %+v", cleared.Spec.Permissions)
	}

	// A patch that does not mention permissions at all preserves it.
	untouched, err := applySessionMergePatch(seed, []byte(`{"spec":{"ttl":"1h"}}`))
	if err != nil {
		t.Fatalf("merge unrelated field: %v", err)
	}
	if untouched.Spec.Permissions == nil || len(untouched.Spec.Permissions.Restrictions) != 1 ||
		untouched.Spec.Permissions.Operations == nil || len(*untouched.Spec.Permissions.Operations) != 1 {
		t.Fatalf("unrelated patch changed permissions: %+v", untouched.Spec.Permissions)
	}
}

func TestSavedPreviewIncludesDisabledOperations(t *testing.T) {
	s := &appv1.AgentSession{}
	s.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityEnvironment}
	s.Spec.Tools = []appv1.ToolName{"shell_exec", "project_list"}
	ops := []appv1.SessionKindPermission{{Group: "agentenv.kubecube.io", Kind: "ProjectRepo", Operations: []string{"list"}}}
	s.Spec.Permissions = &appv1.SessionPermissions{Operations: &ops}
	var view effectivePermissionsView
	for _, request := range [][]appv1.SessionKindPermission{nil, ops} {
		seen := map[string]int{}
		rows, _ := view.permissionRowsWithVersions(s, nil, request)
		for _, row := range rows {
			for _, op := range row.Operations {
				seen[row.Kind+"/"+op]++
			}
		}
		if seen["AgentEnvironment/update"] != 0 {
			t.Fatal("environment update is an approval action, not a runtime tool")
		}
		for _, key := range []string{"ProjectRepo/list", "ProjectRepo/update", "AgentEnvironment/shell_exec", "AgentEnvironment/file_read"} {
			if seen[key] != 1 {
				t.Fatalf("%s: got %d rows", key, seen[key])
			}
		}
	}
}

func TestGroupPreviewDoesNotReinjectRequestedTypes(t *testing.T) {
	ops := []appv1.SessionKindPermission{{Kind: "Pod", Operations: []string{"get"}}}
	s := &appv1.AgentSession{}
	s.Spec.Permissions = &appv1.SessionPermissions{Operations: &ops}
	requested := []appv1.SessionKindPermission{{Kind: "ConfigMap", Operations: []string{"create"}}}
	var view effectivePermissionsView
	rows, _ := view.permissionRowsWithVersions(s, &appv1.ResourceGroup{}, requested)
	seen := map[string]bool{}
	for _, row := range rows {
		for _, op := range row.Operations {
			seen[row.Kind+"/"+op] = true
		}
	}
	if seen["ConfigMap/create"] {
		t.Fatalf("group preview re-injected the requested type: %+v", rows)
	}
	if !seen["Pod/get"] {
		t.Fatalf("group preview dropped the saved authorization: %+v", rows)
	}
}

func TestPreviewDiscoveryMissingIsTruncated(t *testing.T) {
	s := &appv1.AgentSession{}
	s.Spec.Owner.User = "alice"
	s.Spec.Capabilities = []appv1.SessionCapability{appv1.SessionCapabilityKubernetes}
	var view effectivePermissionsView
	view.permissionRowsWithVersions(s, &appv1.ResourceGroup{}, nil)
	if !view.Truncated {
		t.Fatal("missing member discovery did not mark the preview truncated")
	}
}

func TestPreviewRowsCarryExplicitAPIVersion(t *testing.T) {
	s := &appv1.AgentSession{}
	s.Spec.Selection = &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeExplicit,
		Resources: []appv1.TargetObject{{
			Namespace: "space", Name: "web", UID: "web-uid",
			APIVersion: "apps/v1", Kind: "Deployment",
		}},
	}
	var view effectivePermissionsView
	_, versions := view.permissionRowsWithVersions(s, nil, nil)
	if got := versions["apps\x00Deployment"]; got != "apps/v1" {
		t.Fatalf("explicit selection version = %q, want apps/v1", got)
	}
}

func TestPreviewSelectionNarrowsCandidates(t *testing.T) {
	explicit := &appv1.AgentSession{}
	explicit.Spec.Selection = &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeExplicit,
		Resources: []appv1.TargetObject{{
			Namespace: "space", Name: "web", UID: "web-uid",
			APIVersion: "apps/v1", Kind: "Deployment",
		}},
	}
	set, narrowed := previewSelectionKindSet(explicit)
	if !narrowed || len(set) != 1 {
		t.Fatalf("explicit selection did not narrow: %#v", set)
	}
	for gk := range set {
		if gk.Group != "apps" || gk.Kind != "Deployment" {
			t.Fatalf("explicit selection narrowed to %+v", gk)
		}
	}

	dynamic := &appv1.AgentSession{}
	dynamic.Spec.Selection = &appv1.SessionSelection{
		Mode:  appv1.SessionSelectionModeDynamic,
		Kinds: []string{"apps/v1/Deployment"},
	}
	set, narrowed = previewSelectionKindSet(dynamic)
	if !narrowed || len(set) != 1 {
		t.Fatalf("dynamic selection did not narrow: %#v", set)
	}
	for gk := range set {
		if gk.Group != "apps" || gk.Kind != "Deployment" {
			t.Fatalf("dynamic selection narrowed to %+v", gk)
		}
	}

	labelOnly := &appv1.AgentSession{}
	labelOnly.Spec.Selection = &appv1.SessionSelection{
		Mode: appv1.SessionSelectionModeDynamic, MatchLabels: map[string]string{"app": "web"},
	}
	if _, narrowed := previewSelectionKindSet(labelOnly); narrowed {
		t.Fatal("a label-only dynamic selection narrowed by kind")
	}
}

func TestPreviewToolApplicabilityUsesKindsFor(t *testing.T) {
	if previewToolApplicable(appv1.ToolRequestCreateDeployment, "", "ConfigMap", "create", appv1.ApprovalOperationCreate) {
		t.Fatal("request_create_deployment granted ConfigMap/create")
	}
	if !previewToolApplicable(appv1.ToolRequestCreateDeployment, "apps", "Deployment", "create", appv1.ApprovalOperationCreate) {
		t.Fatal("request_create_deployment did not apply to apps/Deployment create")
	}
	if previewToolApplicable(appv1.ToolRequestCreateDeployment, "other.example.io", "Deployment", "create", appv1.ApprovalOperationCreate) {
		t.Fatal("request_create_deployment matched the same kind in another group")
	}
	if previewToolApplicable(appv1.ToolHelmUpgrade, "helm.sh", "HelmRelease", "install", appv1.ApprovalOperationInstall) {
		t.Fatal("helm_upgrade matched a Helm install")
	}
	if !previewToolApplicable(appv1.ToolHelmUpgrade, "helm.sh", "HelmRelease", "upgrade", appv1.ApprovalOperationUpgrade) {
		t.Fatal("helm_upgrade did not apply to a Helm upgrade")
	}
	requestTools := []appv1.ToolName{appv1.ToolRequestCreateDeployment}
	emptyPolicy := modification.PolicyResolution{AllowedTools: map[appv1.ToolName]bool{}}
	if !previewSessionForbidden(requestTools, false, emptyPolicy) {
		t.Fatal("a request tool disallowed by the policy was not forbidden")
	}
	allowedPolicy := modification.PolicyResolution{AllowedTools: map[appv1.ToolName]bool{appv1.ToolRequestCreateDeployment: true}}
	if previewSessionForbidden(requestTools, false, allowedPolicy) {
		t.Fatal("an allowed request tool was marked forbidden")
	}
	if previewSessionForbidden(requestTools, true, emptyPolicy) {
		t.Fatal("a non-request tool path was marked forbidden")
	}
}

func TestPreviewRuleKindMatchesQualifiedAPIVersion(t *testing.T) {
	if !previewRuleKindMatches("apps/v1/Deployment", "Deployment", "apps/v1") {
		t.Fatal("qualified apps/v1/Deployment did not match its own type")
	}
	if previewRuleKindMatches("apps/v1/Deployment", "Deployment", "other.example.io/v1") {
		t.Fatal("qualified apps/v1/Deployment matched another group's same kind")
	}
	if !previewRuleKindMatches("Deployment", "Deployment", "apps/v1") {
		t.Fatal("a bare kind rule no longer matches")
	}
}

type previewTestResolver struct {
	decideOperation func(permission.Target) permission.Decision
}

func (r previewTestResolver) Decide(_ context.Context, _ appv1.ToolName, target permission.Target) permission.Decision {
	return r.decideOperation(target)
}

func (r previewTestResolver) DecideOperation(_ context.Context, _ appv1.PermissionOperation, target permission.Target) permission.Decision {
	return r.decideOperation(target)
}

func TestExplicitPodExecKeepsResolverFlowOutcome(t *testing.T) {
	for _, outcome := range []permission.Outcome{
		permission.OutcomePermissionRequired,
		permission.OutcomeApprovalRequired,
		permission.OutcomeDenied,
		permission.OutcomeChangeRequired,
	} {
		t.Run(string(outcome), func(t *testing.T) {
			view := effectivePermissionsView{}
			resolver := previewTestResolver{decideOperation: func(permission.Target) permission.Decision {
				return permission.Decision{Outcome: outcome, Reason: "from resolver"}
			}}
			row := effectivePermissionPreview{Outcome: "PermissionRequired"}
			target := modification.ApprovalTarget{
				Cluster: "member", Namespace: "space", Name: "pod", UID: "pod-uid",
				APIVersion: "v1", Kind: "Pod",
			}
			pt, _ := view.permissionTargetFor(context.Background(), target, nil)
			if applyPreviewDecision(resolver.DecideOperation(context.Background(), appv1.OperationExec, pt), &row) != (outcome != permission.OutcomeApprovalRequired) {
				t.Fatal("non-allowed pod exec decision did not settle the preview row")
			}
			if row.Outcome != string(outcome) || row.Reason != "from resolver" {
				t.Fatalf("row = %+v, want outcome %s", row, outcome)
			}
		})
	}
}

func TestExplicitPodExecAllowedContinuesToApproval(t *testing.T) {
	view := effectivePermissionsView{}
	resolver := previewTestResolver{decideOperation: func(permission.Target) permission.Decision {
		return permission.Decision{Outcome: permission.OutcomeAllowed, Allowed: true}
	}}
	row := effectivePermissionPreview{Outcome: "PermissionRequired"}
	target := modification.ApprovalTarget{
		Cluster: "member", Namespace: "space", Name: "pod", UID: "pod-uid",
		APIVersion: "v1", Kind: "Pod",
	}
	pt, _ := view.permissionTargetFor(context.Background(), target, nil)
	if applyPreviewDecision(resolver.DecideOperation(context.Background(), appv1.OperationExec, pt), &row) {
		t.Fatalf("allowed pod exec stopped before approval: %+v", row)
	}
}

func TestExplicitPodExecReusesEvaluatedTargetLabels(t *testing.T) {
	gvk := schema.GroupVersionKind{Version: "v1", Kind: "Pod"}
	evaluated := permission.Target{
		Cluster: "member", Namespace: "space", Name: "pod", UID: "pod-uid",
		GVK: gvk, Labels: map[string]string{"app": "web"},
	}
	view := effectivePermissionsView{evaluatedTargets: map[string]permission.Target{
		previewTargetKey(evaluated): evaluated,
	}}
	sawLabels := false
	resolver := previewTestResolver{decideOperation: func(target permission.Target) permission.Decision {
		sawLabels = target.Labels["app"] == "web"
		return permission.Decision{Outcome: permission.OutcomePermissionRequired, Reason: "needs grant"}
	}}
	row := effectivePermissionPreview{Outcome: "PermissionRequired"}
	target := modification.ApprovalTarget{
		Cluster: "member", Namespace: "space", Name: "pod", UID: "pod-uid",
		APIVersion: "v1", Kind: "Pod",
	}
	pt, _ := view.permissionTargetFor(context.Background(), target, nil)
	if !applyPreviewDecision(resolver.DecideOperation(context.Background(), appv1.OperationExec, pt), &row) {
		t.Fatal("pod exec decision was not applied")
	}
	if !sawLabels {
		t.Fatal("preview evaluated a group member without its live labels")
	}
}
