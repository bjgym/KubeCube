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

package modification

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func testDeployment() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":            "web",
			"namespace":       "shop",
			"uid":             "uid-1",
			"resourceVersion": "42",
		},
		"spec": map[string]interface{}{
			"replicas": int64(2),
			"template": map[string]interface{}{
				"metadata": map[string]interface{}{
					"annotations": map[string]interface{}{"existing": "yes"},
				},
				"spec": map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{"name": "sidecar", "image": "busybox:1"},
						map[string]interface{}{"name": "web", "image": "example/web:1"},
					},
				},
			},
		},
	}}
}

func testTarget() appv1.ModificationTarget {
	return appv1.ModificationTarget{
		Cluster: "member-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web",
		UID: "uid-1", ResourceVersion: "42",
	}
}

func replicas(v int32) *int32 { return &v }

func createDeploymentInputs() (appv1.ModificationOperation, appv1.ModificationTarget) {
	target := testTarget()
	target.UID, target.ResourceVersion = "namespace:shop-uid", "absent"
	return appv1.ModificationOperation{
		Tool: appv1.ToolRequestCreateDeployment, Version: "v1", Replicas: replicas(0),
		Container: "web", Image: "registry.k8s.io/pause:3.10",
	}, target
}

func TestCreateDeploymentPin(t *testing.T) {
	op, target := createDeploymentInputs()
	if err := ValidateStored(target, op, "mr-1"); err != nil {
		t.Fatalf("a deployment creation must pin the namespace and absence: %v", err)
	}
	if err := ValidateStored(testTarget(), op, "mr-1"); err == nil {
		t.Fatal("creation must refuse an existing object's identity")
	}
	deleteOp := appv1.ModificationOperation{Tool: appv1.ToolRequestDeleteWorkload, Version: ToolVersion}
	if err := ValidateStored(target, deleteOp, "mr-1"); err == nil {
		t.Fatal("deletion must not accept a creation pin")
	}
	for _, change := range []func(*appv1.ModificationTarget){
		func(t *appv1.ModificationTarget) { t.UID = "namespace:" },
		func(t *appv1.ModificationTarget) { t.UID = "uid-1" },
		func(t *appv1.ModificationTarget) { t.ResourceVersion = "5" },
		func(t *appv1.ModificationTarget) { t.Kind = "StatefulSet" },
		func(t *appv1.ModificationTarget) { t.Name = "../invalid" },
	} {
		bad := target
		change(&bad)
		if _, err := DeploymentForCreate(op, bad); err == nil {
			t.Errorf("creation with invalid target %+v was accepted", bad)
		}
	}
}

func TestCreateDeploymentReviewMaterial(t *testing.T) {
	op, target := createDeploymentInputs()
	desired, err := DeploymentForCreate(op, target)
	if err != nil {
		t.Fatal(err)
	}
	var deployment apps.Deployment
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(desired.Object, &deployment); err != nil {
		t.Fatal(err)
	}
	pod := deployment.Spec.Template.Spec
	if deployment.Name != target.Name || deployment.Namespace != target.Namespace ||
		deployment.UID != "" || deployment.ResourceVersion != "" || deployment.Spec.Replicas == nil ||
		*deployment.Spec.Replicas != 0 || len(deployment.Spec.Selector.MatchLabels) != 1 ||
		!reflect.DeepEqual(deployment.Spec.Selector.MatchLabels, deployment.Spec.Template.Labels) {
		t.Fatalf("unexpected Deployment identity, size or selector: %+v", deployment)
	}
	if len(pod.Containers) != 1 || pod.Containers[0].Name != op.Container || pod.Containers[0].Image != op.Image ||
		pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken ||
		pod.SecurityContext == nil || pod.SecurityContext.RunAsNonRoot == nil || !*pod.SecurityContext.RunAsNonRoot {
		t.Fatalf("unexpected Pod spec: %+v", pod)
	}
	sc := pod.Containers[0].SecurityContext
	if sc == nil || sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation ||
		sc.Capabilities == nil || len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != core.Capability("ALL") {
		t.Fatalf("unexpected security context: %+v", sc)
	}
	preview, err := BuildPreview(op.Tool, op, target, desired, "mr-1")
	if err != nil || len(preview.Changes) != 3 || preview.Changes[0].To != "0" ||
		preview.Changes[1].To != op.Container || preview.Changes[2].To != op.Image {
		t.Fatalf("unexpected creation preview: %+v, %v", preview, err)
	}
	snapshot, err := BuildSnapshot(op.Tool, op, target, desired, "mr-1")
	if err != nil || snapshot.Before != "" || !strings.Contains(snapshot.After, op.Image) ||
		!strings.Contains(snapshot.Diff, "--- /dev/null") || !strings.Contains(snapshot.Diff, "+kind: Deployment") {
		t.Fatalf("unexpected creation snapshot: %+v, %v", snapshot, err)
	}
	desired.Object["spec"].(map[string]interface{})["replicas"] = int64(1)
	if _, err := BuildPreview(op.Tool, op, target, desired, "mr-1"); err == nil {
		t.Fatal("accepted a changed desired object in the preview")
	}
	if _, err := BuildSnapshot(op.Tool, op, target, desired, "mr-1"); err == nil {
		t.Fatal("accepted a changed desired object in the snapshot")
	}
}

func TestCreateDeploymentValidationAndPolicy(t *testing.T) {
	op, target := createDeploymentInputs()
	for _, change := range []func(*appv1.ModificationOperation){
		func(op *appv1.ModificationOperation) { op.Replicas = nil },
		func(op *appv1.ModificationOperation) { op.Replicas = replicas(-1) },
		func(op *appv1.ModificationOperation) { op.Replicas = replicas(MaxReplicas + 1) },
		func(op *appv1.ModificationOperation) { op.Image = "space in name" },
		func(op *appv1.ModificationOperation) { op.Image = "" },
		func(op *appv1.ModificationOperation) { op.Container = "" },
		func(op *appv1.ModificationOperation) { op.Container = "INVALID" },
	} {
		bad := op
		change(&bad)
		if err := ValidateOperation(bad); err == nil {
			t.Errorf("invalid creation operation accepted: %+v", bad)
		}
	}
	if verb, res, sub, err := RBACAction(op.Tool, target.Kind); err != nil || verb != "create" || res != "deployments" || sub != "" {
		t.Errorf("unexpected RBAC action: %q/%q/%q, %v", verb, res, sub, err)
	}
	if operation, ok := ApprovalOperationForTool(op.Tool); !ok || operation != appv1.ApprovalOperationCreate ||
		NormalizeOperation(string(op.Tool)) != string(operation) {
		t.Errorf("unexpected approval operation: %q", operation)
	}
}

func decodePatch(t *testing.T, raw []byte) []map[string]interface{} {
	t.Helper()
	var patch []map[string]interface{}
	if err := json.Unmarshal(raw, &patch); err != nil {
		t.Fatalf("unmarshalling patch: %v", err)
	}
	return patch
}

func TestScalePreviewAndPatch(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)}
	target := testTarget()
	preview, err := BuildPreview(op.Tool, op, target, testDeployment(), "mr-1")
	if err != nil {
		t.Fatalf("BuildPreview: %v", err)
	}
	if len(preview.Changes) != 1 || preview.Changes[0].Field != "spec.replicas" ||
		preview.Changes[0].From != "2" || preview.Changes[0].To != "3" {
		t.Fatalf("preview changes = %+v, want spec.replicas 2 -> 3", preview.Changes)
	}
	if !strings.Contains(preview.Summary, "web") || !strings.Contains(preview.Impact, "新增 1") {
		t.Errorf("preview = %+v, want target and Pod delta", preview)
	}

	patch, err := BuildPatch(op.Tool, op, target, testDeployment(), "mr-1")
	if err != nil {
		t.Fatalf("BuildPatch: %v", err)
	}
	ops := decodePatch(t, patch)
	seenAdd := false
	for _, entry := range ops {
		if entry["op"] == "add" && entry["path"] == "/spec/replicas" && entry["value"] == float64(3) {
			seenAdd = true
		}
	}
	if !seenAdd {
		t.Fatalf("patch = %s, want add /spec/replicas 3", patch)
	}
}

func TestScaleDownPreview(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(0)}
	preview, err := BuildPreview(op.Tool, op, testTarget(), testDeployment(), "mr-1")
	if err != nil {
		t.Fatalf("BuildPreview: %v", err)
	}
	if !strings.Contains(preview.Impact, "减少 2") {
		t.Errorf("impact = %q, want Pod reduction", preview.Impact)
	}
}

func TestImagePreviewAndPatch(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestSetContainerImage, Version: "v1", Container: "web", Image: "example/web:2"}
	preview, err := BuildPreview(op.Tool, op, testTarget(), testDeployment(), "mr-1")
	if err != nil {
		t.Fatalf("BuildPreview: %v", err)
	}
	if len(preview.Changes) != 1 || preview.Changes[0].Field != "spec.template.spec.containers[1].image" ||
		preview.Changes[0].From != "example/web:1" || preview.Changes[0].To != "example/web:2" {
		t.Fatalf("preview changes = %+v", preview.Changes)
	}
	patch, err := BuildPatch(op.Tool, op, testTarget(), testDeployment(), "mr-1")
	if err != nil {
		t.Fatalf("BuildPatch: %v", err)
	}
	ops := decodePatch(t, patch)
	replaced := false
	for _, entry := range ops {
		if entry["op"] == "replace" && entry["path"] == "/spec/template/spec/containers/1/image" && entry["value"] == "example/web:2" {
			replaced = true
		}
	}
	if !replaced {
		t.Fatalf("patch = %s, want replace container[1].image", patch)
	}
	same := appv1.ModificationOperation{Tool: appv1.ToolRequestSetContainerImage, Version: "v1", Container: "web", Image: "example/web:1"}
	if _, err := BuildPreview(same.Tool, same, testTarget(), testDeployment(), "mr-1"); err == nil {
		t.Fatal("expected no-op validation error")
	}
}

func TestImageMissingContainerRefused(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestSetContainerImage, Version: "v1", Container: "missing", Image: "example/web:2"}
	if _, err := BuildPreview(op.Tool, op, testTarget(), testDeployment(), "mr-1"); err == nil {
		t.Fatal("missing container should be refused")
	}
}

func TestRestartPreviewAndPatch(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestRestartWorkload, Version: "v1"}
	const name = "mr-abc"
	preview, err := BuildPreview(op.Tool, op, testTarget(), testDeployment(), name)
	if err != nil {
		t.Fatalf("BuildPreview: %v", err)
	}
	wantField := "spec.template.metadata.annotations[" + RestartAnnotationKey + "]"
	if len(preview.Changes) != 1 || preview.Changes[0].Field != wantField || preview.Changes[0].To != name {
		t.Fatalf("preview changes = %+v", preview.Changes)
	}
	patch, err := BuildPatch(op.Tool, op, testTarget(), testDeployment(), name)
	if err != nil {
		t.Fatalf("BuildPatch: %v", err)
	}
	ops := decodePatch(t, patch)
	added := false
	for _, entry := range ops {
		if entry["op"] == "add" && entry["path"] == "/spec/template/metadata/annotations/"+escapePointer(RestartAnnotationKey) && entry["value"] == name {
			added = true
		}
	}
	if !added {
		t.Fatalf("patch = %s, want annotation add", patch)
	}
}

func TestRestartPatchHandlesMissingAnnotationsMap(t *testing.T) {
	object := testDeployment()
	object.Object["spec"].(map[string]interface{})["template"].(map[string]interface{})["metadata"] = map[string]interface{}{"labels": map[string]interface{}{"app": "web"}}
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestRestartWorkload, Version: "v1"}
	patch, err := BuildPatch(op.Tool, op, testTarget(), object, "mr-abc")
	if err != nil {
		t.Fatalf("BuildPatch: %v", err)
	}
	ops := decodePatch(t, patch)
	found := false
	for _, entry := range ops {
		if entry["op"] == "add" && entry["path"] == "/spec/template/metadata/annotations" {
			found = true
		}
	}
	if !found {
		t.Fatalf("patch = %s, want add annotations map", patch)
	}
}

func TestDeleteAndPreconditions(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestDeleteWorkload, Version: "v1"}
	preview, err := BuildPreview(op.Tool, op, testTarget(), testDeployment(), "mr-1")
	if err != nil {
		t.Fatalf("BuildPreview: %v", err)
	}
	if len(preview.Changes) != 0 || !strings.Contains(preview.Summary, "删除") {
		t.Fatalf("preview = %+v", preview)
	}
	preconditions, propagation := DeletePreconditions(testTarget())
	if preconditions == nil || preconditions.UID == nil || string(*preconditions.UID) != "uid-1" ||
		preconditions.ResourceVersion == nil || *preconditions.ResourceVersion != "42" {
		t.Fatalf("preconditions = %+v", preconditions)
	}
	if propagation == nil || *propagation != "Background" {
		t.Fatalf("propagation = %v, want Background", propagation)
	}
}

func TestValidationRejectsWrongKindsAndArguments(t *testing.T) {
	cases := []struct {
		name   string
		tool   appv1.ToolName
		target appv1.ModificationTarget
		op     appv1.ModificationOperation
	}{
		{
			name:   "scale daemonset",
			tool:   appv1.ToolRequestScaleWorkload,
			target: appv1.ModificationTarget{APIVersion: "apps/v1", Kind: "DaemonSet", Namespace: "shop", Name: "web"},
			op:     appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)},
		},
		{
			name:   "scale wrong apiVersion",
			tool:   appv1.ToolRequestScaleWorkload,
			target: appv1.ModificationTarget{APIVersion: "v1", Kind: "Deployment", Namespace: "shop", Name: "web"},
			op:     appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)},
		},
		{
			name:   "scale with container",
			tool:   appv1.ToolRequestScaleWorkload,
			target: appv1.ModificationTarget{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web"},
			op:     appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3), Container: "web"},
		},
		{
			name:   "image without image",
			tool:   appv1.ToolRequestSetContainerImage,
			target: appv1.ModificationTarget{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web"},
			op:     appv1.ModificationOperation{Tool: appv1.ToolRequestSetContainerImage, Version: "v1", Container: "web"},
		},
		{
			name:   "delete with arguments",
			tool:   appv1.ToolRequestDeleteWorkload,
			target: appv1.ModificationTarget{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web"},
			op:     appv1.ModificationOperation{Tool: appv1.ToolRequestDeleteWorkload, Version: "v1", Image: "x"},
		},
		{
			name:   "unknown tool",
			tool:   appv1.ToolRequestDeleteWorkload,
			target: appv1.ModificationTarget{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web"},
			op:     appv1.ModificationOperation{Tool: appv1.ToolResourceApply, Version: "v1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateTargetRef(tc.tool, tc.target); err != nil {
				return
			}
			if err := ValidateOperation(tc.op); err == nil {
				t.Fatalf("expected a refusal for %+v", tc.op)
			}
		})
	}
}

func TestPreviewPinsTarget(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)}
	target := testTarget()
	target.ResourceVersion = "old"
	if _, err := BuildPreview(op.Tool, op, target, testDeployment(), "mr-1"); err == nil {
		t.Fatal("stale resourceVersion must be refused")
	}
}

func TestValidateStoredDirectTools(t *testing.T) {
	pod := appv1.ModificationTarget{Cluster: "member-a", APIVersion: "v1", Kind: "Pod", Namespace: "shop", Name: "web", UID: "uid-1", ResourceVersion: "42"}
	env := pod
	env.APIVersion, env.Kind = "app.kubecube.io/v1", "AgentEnvironment"
	for _, tool := range appv1.ToolNames() {
		name := string(tool)
		want := tool == appv1.ToolPodExec || tool == appv1.ToolShellExec || strings.HasPrefix(name, "file_") || strings.HasPrefix(name, "browser_")
		if IsDirectTool(tool) != want {
			t.Fatalf("direct tool classification: %q", tool)
		}
		if !want {
			continue
		}
		target, wrong := env, pod
		if tool == appv1.ToolPodExec {
			target, wrong = pod, env
		}
		op := appv1.ModificationOperation{Tool: tool, Version: ToolVersion}
		if err := ValidateStored(target, op, ""); err != nil {
			t.Errorf("%s: %v", tool, err)
		}
		if ValidateStored(wrong, op, "") == nil {
			t.Errorf("%s accepted %s", tool, wrong.Kind)
		}
	}
	for _, bad := range []appv1.ModificationOperation{
		{Tool: "browser_unknown", Version: ToolVersion},
		{Tool: appv1.ToolShellExec, Version: "v2"},
		{Tool: appv1.ToolShellExec, Version: ToolVersion, Image: "image"},
		{Tool: appv1.ToolShellExec, Version: ToolVersion, Container: "app"},
		{Tool: appv1.ToolShellExec, Version: ToolVersion, Replicas: replicas(1)},
	} {
		if ValidateStored(env, bad, "") == nil {
			t.Errorf("accepted invalid direct operation: %+v", bad)
		}
	}
	op := appv1.ModificationOperation{Tool: appv1.ToolPodExec, Version: ToolVersion}
	for _, field := range []*string{&pod.Cluster, &pod.Name, &pod.Namespace, &pod.ResourceVersion, &pod.UID, &pod.APIVersion} {
		original := *field
		*field = ""
		if ValidateStored(pod, op, "") == nil {
			t.Errorf("accepted incomplete target: %+v", pod)
		}
		*field = original
	}
	pod.UID = CreationNamespacePrefix + "shop"
	if ValidateStored(pod, op, "") == nil {
		t.Error("accepted a creation placeholder")
	}
}
