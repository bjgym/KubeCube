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
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// snapshotFixture is a live Deployment carrying fields the snapshot must strip
// (managedFields, status, server metadata) and fields it must keep (labels,
// annotations and spec).
func snapshotFixture() *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":              "web",
			"namespace":         "shop",
			"uid":               "uid-1",
			"resourceVersion":   "42",
			"creationTimestamp": "2026-12-19T00:00:00Z",
			"generation":        int64(7),
			"managedFields": []interface{}{
				map[string]interface{}{"manager": "kubectl", "operation": "Update"},
			},
			"labels":      map[string]interface{}{"app": "web", "team": "shop"},
			"annotations": map[string]interface{}{"existing": "keep-me"},
			"finalizers":  []interface{}{"example.com/finalizer"},
			"ownerReferences": []interface{}{
				map[string]interface{}{
					"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-old", "uid": "owner-uid",
				},
			},
		},
		"spec": map[string]interface{}{
			"replicas": int64(2),
			"selector": map[string]interface{}{"matchLabels": map[string]interface{}{"app": "web"}},
			"template": map[string]interface{}{
				"metadata": map[string]interface{}{
					"labels":      map[string]interface{}{"app": "web"},
					"annotations": map[string]interface{}{"existing": "keep-me"},
				},
				"spec": map[string]interface{}{
					"containers": []interface{}{
						map[string]interface{}{"name": "sidecar", "image": "busybox:1"},
						map[string]interface{}{
							"name":  "web",
							"image": "example/web:1",
							"env": []interface{}{
								map[string]interface{}{
									"name": "DB",
									"valueFrom": map[string]interface{}{
										"secretKeyRef": map[string]interface{}{"name": "db-creds", "key": "password"},
									},
								},
							},
						},
					},
				},
			},
		},
		"status": map[string]interface{}{"replicas": int64(2), "availableReplicas": int64(2)},
	}}
}

func snapshotTarget(kind string) appv1.ModificationTarget {
	target := testTarget()
	target.Kind = kind
	return target
}

func assertContains(t *testing.T, text, want string) {
	t.Helper()
	if !strings.Contains(text, want) {
		t.Errorf("text does not contain %q:\n%s", want, text)
	}
}

func assertNotContains(t *testing.T, text, unwanted string) {
	t.Helper()
	if strings.Contains(text, unwanted) {
		t.Errorf("text unexpectedly contains %q:\n%s", unwanted, text)
	}
}

// hasDiffLine reports whether a unified diff contains one changed line carrying
// the wanted text.
func hasDiffLine(diff string, sign byte, want string) bool {
	for _, line := range strings.Split(diff, "\n") {
		if len(line) > 1 && line[0] == sign && strings.Contains(line[1:], want) {
			return true
		}
	}
	return false
}

func TestBuildSnapshotScale(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)}
	snapshot, err := BuildSnapshot(op.Tool, op, testTarget(), snapshotFixture(), "mr-1")
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	if snapshot.Truncated {
		t.Fatal("a small target was reported truncated")
	}
	if !strings.HasSuffix(snapshot.Before, "\n") || !strings.HasSuffix(snapshot.After, "\n") {
		t.Fatalf("YAML must end with a newline: before=%q after=%q", snapshot.Before, snapshot.After)
	}

	for _, want := range []string{
		"apiVersion: apps/v1", "kind: Deployment", "name: web", "namespace: shop",
		"app: web", "team: shop", "existing: keep-me", "replicas: 2", "image: example/web:1",
		"secretKeyRef:", "name: db-creds",
	} {
		assertContains(t, snapshot.Before, want)
	}
	for _, unwanted := range []string{
		"managedFields", "status", "creationTimestamp", "resourceVersion",
		"uid:", "generation", "finalizers", "ownerReferences",
	} {
		assertNotContains(t, snapshot.Before, unwanted)
	}
	assertContains(t, snapshot.After, "replicas: 3")
	assertNotContains(t, snapshot.After, "replicas: 2")

	assertContains(t, snapshot.Diff, "--- before.yaml")
	assertContains(t, snapshot.Diff, "+++ after.yaml")
	if !hasDiffLine(snapshot.Diff, '-', "replicas: 2") || !hasDiffLine(snapshot.Diff, '+', "replicas: 3") {
		t.Fatalf("scale diff does not show replicas 2 -> 3:\n%s", snapshot.Diff)
	}
	for _, unchanged := range []string{"kind: Deployment", "image: example/web:1"} {
		if hasDiffLine(snapshot.Diff, '-', unchanged) || hasDiffLine(snapshot.Diff, '+', unchanged) {
			t.Errorf("scale diff needlessly changed %q:\n%s", unchanged, snapshot.Diff)
		}
	}
}

func TestBuildSnapshotScaleStatefulSet(t *testing.T) {
	object := snapshotFixture()
	object.SetKind("StatefulSet")
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)}
	snapshot, err := BuildSnapshot(op.Tool, op, snapshotTarget("StatefulSet"), object, "mr-1")
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	assertContains(t, snapshot.Before, "kind: StatefulSet")
	assertContains(t, snapshot.After, "kind: StatefulSet")
	assertContains(t, snapshot.After, "replicas: 3")
	if !hasDiffLine(snapshot.Diff, '+', "replicas: 3") {
		t.Fatalf("statefulset scale diff = %s", snapshot.Diff)
	}
}

func TestBuildSnapshotSetContainerImage(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestSetContainerImage, Version: "v1", Container: "web", Image: "example/web:2"}
	snapshot, err := BuildSnapshot(op.Tool, op, testTarget(), snapshotFixture(), "mr-1")
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	assertContains(t, snapshot.Before, "image: example/web:1")
	assertContains(t, snapshot.Before, "image: busybox:1")
	assertContains(t, snapshot.After, "image: example/web:2")
	assertContains(t, snapshot.After, "image: busybox:1")
	assertNotContains(t, snapshot.After, "image: example/web:1")

	if !hasDiffLine(snapshot.Diff, '-', "image: example/web:1") || !hasDiffLine(snapshot.Diff, '+', "image: example/web:2") {
		t.Fatalf("image diff does not show old -> new image:\n%s", snapshot.Diff)
	}
	if hasDiffLine(snapshot.Diff, '-', "busybox:1") || hasDiffLine(snapshot.Diff, '+', "busybox:1") {
		t.Errorf("image diff touched the other container:\n%s", snapshot.Diff)
	}
}

func TestBuildSnapshotRestartReflectsPatchAnnotation(t *testing.T) {
	const requestName = "mr-restart-1"
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestRestartWorkload, Version: "v1"}
	snapshot, err := BuildSnapshot(op.Tool, op, testTarget(), snapshotFixture(), requestName)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}

	annotationLine := RestartAnnotationKey + ": " + requestName
	assertContains(t, snapshot.After, annotationLine)
	assertContains(t, snapshot.After, "existing: keep-me")
	assertContains(t, snapshot.After, "app: web")
	assertNotContains(t, snapshot.Before, RestartAnnotationKey)
	if !hasDiffLine(snapshot.Diff, '+', annotationLine) {
		t.Fatalf("restart diff does not add the annotation %q:\n%s", annotationLine, snapshot.Diff)
	}

	// BuildPatch is the write the executor makes; the snapshot must describe
	// the same annotation path and value.
	patch, err := BuildPatch(op.Tool, op, testTarget(), snapshotFixture(), requestName)
	if err != nil {
		t.Fatalf("BuildPatch: %v", err)
	}
	wantPath := "/spec/template/metadata/annotations/" + escapePointer(RestartAnnotationKey)
	found := false
	for _, entry := range decodePatch(t, patch) {
		if entry["op"] == "add" && entry["path"] == wantPath && entry["value"] == requestName {
			found = true
		}
	}
	if !found {
		t.Fatalf("BuildPatch = %s, want add %s=%s", patch, wantPath, requestName)
	}
}

func TestBuildSnapshotRestartWithoutAnnotationsMap(t *testing.T) {
	const requestName = "mr-restart-2"
	object := snapshotFixture()
	spec := object.Object["spec"].(map[string]interface{})
	template := spec["template"].(map[string]interface{})
	metadata := template["metadata"].(map[string]interface{})
	delete(metadata, "annotations")

	op := appv1.ModificationOperation{Tool: appv1.ToolRequestRestartWorkload, Version: "v1"}
	snapshot, err := BuildSnapshot(op.Tool, op, testTarget(), object, requestName)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	annotationLine := RestartAnnotationKey + ": " + requestName
	assertContains(t, snapshot.After, annotationLine)
	assertContains(t, snapshot.After, "labels:")
	assertContains(t, snapshot.After, "app: web")
	if !hasDiffLine(snapshot.Diff, '+', annotationLine) {
		t.Fatalf("restart diff without annotations map:\n%s", snapshot.Diff)
	}
}

func TestBuildSnapshotRestartWithoutTemplateMetadata(t *testing.T) {
	const requestName = "mr-restart-3"
	object := snapshotFixture()
	spec := object.Object["spec"].(map[string]interface{})
	template := spec["template"].(map[string]interface{})
	delete(template, "metadata")

	op := appv1.ModificationOperation{Tool: appv1.ToolRequestRestartWorkload, Version: "v1"}
	snapshot, err := BuildSnapshot(op.Tool, op, testTarget(), object, requestName)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	assertContains(t, snapshot.After, RestartAnnotationKey+": "+requestName)
	if !hasDiffLine(snapshot.Diff, '+', "metadata:") {
		t.Fatalf("restart diff should add pod template metadata:\n%s", snapshot.Diff)
	}
}

func TestBuildSnapshotDeleteShowsRemoval(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestDeleteWorkload, Version: "v1"}
	snapshot, err := BuildSnapshot(op.Tool, op, testTarget(), snapshotFixture(), "mr-1")
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	if snapshot.After != "" {
		t.Fatalf("delete snapshot After = %q, want empty", snapshot.After)
	}
	assertContains(t, snapshot.Before, "kind: Deployment")
	assertContains(t, snapshot.Diff, "+++ /dev/null")
	if !hasDiffLine(snapshot.Diff, '-', "kind: Deployment") || !hasDiffLine(snapshot.Diff, '-', "name: web") {
		t.Fatalf("delete diff does not show the object removal:\n%s", snapshot.Diff)
	}
	for _, line := range strings.Split(snapshot.Diff, "\n") {
		if strings.HasPrefix(line, "+") && line != "+++ /dev/null" {
			t.Errorf("delete diff unexpectedly adds a line: %q", line)
		}
	}
}

func TestBuildSnapshotRefusesSecretTarget(t *testing.T) {
	secret := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]interface{}{"name": "db-creds", "namespace": "shop", "uid": "uid-1", "resourceVersion": "42"},
		"data":       map[string]interface{}{"password": "c2VjcmV0"},
	}}
	target := testTarget()
	target.Kind = "Secret"
	target.APIVersion = "v1"
	for _, tool := range []appv1.ToolName{
		appv1.ToolRequestScaleWorkload, appv1.ToolRequestSetContainerImage,
		appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload,
	} {
		op := appv1.ModificationOperation{Tool: tool, Version: "v1"}
		switch tool {
		case appv1.ToolRequestScaleWorkload:
			op.Replicas = replicas(1)
		case appv1.ToolRequestSetContainerImage:
			op.Container, op.Image = "web", "example/web:2"
		}
		snapshot, err := BuildSnapshot(tool, op, target, secret, "mr-1")
		if err == nil {
			t.Errorf("tool %s rendered a Secret target: %+v", tool, snapshot)
		}
		if snapshot.Before != "" || snapshot.Diff != "" {
			t.Errorf("tool %s returned Secret content: %+v", tool, snapshot)
		}
	}
}

func TestBuildSnapshotOversizedIsTruncated(t *testing.T) {
	object := snapshotFixture()
	metadata := object.Object["metadata"].(map[string]interface{})
	metadata["annotations"] = map[string]interface{}{
		"huge": strings.Repeat("x", MaxSnapshotBytes+1024),
	}
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)}
	snapshot, err := BuildSnapshot(op.Tool, op, testTarget(), object, "mr-1")
	if err != nil {
		t.Fatalf("oversized target must be reported, not fail: %v", err)
	}
	if !snapshot.Truncated {
		t.Fatalf("oversized target was not marked truncated")
	}
	if snapshot.Before != "" || snapshot.After != "" || snapshot.Diff != "" {
		t.Fatalf("truncated snapshot carries partial content: %+v", snapshot)
	}
	encoded, err := snapshot.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if len(encoded) > MaxSnapshotBytes {
		t.Errorf("truncated snapshot encoding is %d bytes, want <= %d", len(encoded), MaxSnapshotBytes)
	}
	assertContains(t, string(encoded), `"truncated":true`)
}

func TestBuildSnapshotRejectsChangedTarget(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)}

	staleUID := testTarget()
	staleUID.UID = "other-uid"
	if _, err := BuildSnapshot(op.Tool, op, staleUID, snapshotFixture(), "mr-1"); err == nil {
		t.Fatal("a target UID mismatch must be refused")
	}

	staleRV := testTarget()
	staleRV.ResourceVersion = "41"
	if _, err := BuildSnapshot(op.Tool, op, staleRV, snapshotFixture(), "mr-1"); err == nil {
		t.Fatal("a target resourceVersion mismatch must be refused")
	}

	wrongObject := snapshotFixture()
	wrongObject.SetName("other")
	if _, err := BuildSnapshot(op.Tool, op, testTarget(), wrongObject, "mr-1"); err == nil {
		t.Fatal("an object under another name must be refused")
	}

	otherTool := appv1.ModificationOperation{Tool: appv1.ToolRequestDeleteWorkload, Version: "v1"}
	if _, err := BuildSnapshot(op.Tool, otherTool, testTarget(), snapshotFixture(), "mr-1"); err == nil {
		t.Fatal("a mismatched tool and operation must be refused")
	}

	if _, err := BuildSnapshot(op.Tool, op, testTarget(), nil, "mr-1"); err == nil {
		t.Fatal("a missing live object must be refused")
	}
}

func TestBuildSnapshotRestartNeedsTemplate(t *testing.T) {
	object := snapshotFixture()
	spec := object.Object["spec"].(map[string]interface{})
	delete(spec, "template")
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestRestartWorkload, Version: "v1"}
	if _, err := BuildSnapshot(op.Tool, op, testTarget(), object, "mr-1"); err == nil {
		t.Fatal("a workload without a pod template must be refused")
	}
}

func TestSnapshotConfigMapNameIsDeterministicAndCapped(t *testing.T) {
	if got := SnapshotConfigMapName("mr-0123456789abcdef"); got != "mr-0123456789abcdef-tech" {
		t.Errorf("SnapshotConfigMapName(short) = %q", got)
	}
	long := strings.Repeat("a", 80)
	first := SnapshotConfigMapName(long)
	second := SnapshotConfigMapName(long)
	if first != second {
		t.Errorf("SnapshotConfigMapName is not deterministic: %q != %q", first, second)
	}
	if len(first) > 63 {
		t.Errorf("SnapshotConfigMapName(long) = %q, %d chars, want <= 63", first, len(first))
	}
	if first == SnapshotConfigMapName(long+"b") {
		t.Error("two different long request names must not share a snapshot name")
	}
	if SnapshotContentKey != "snapshot.json" {
		t.Errorf("SnapshotContentKey = %q, want snapshot.json", SnapshotContentKey)
	}
}

func TestRequestDigestBindsSnapshotRef(t *testing.T) {
	op := appv1.ModificationOperation{Tool: appv1.ToolRequestScaleWorkload, Version: "v1", Replicas: replicas(3)}
	target := testTarget()
	preview, err := BuildPreview(op.Tool, op, target, snapshotFixture(), "mr-1")
	if err != nil {
		t.Fatalf("BuildPreview: %v", err)
	}
	without, err := RequestDigest("mr-1", target, op, preview, nil)
	if err != nil {
		t.Fatalf("RequestDigest without snapshot: %v", err)
	}
	preview.SnapshotRef = &appv1.ObjectRef{Namespace: "shop", Name: "mr-1-tech", UID: "snapshot-uid"}
	with, err := RequestDigest("mr-1", target, op, preview, nil)
	if err != nil {
		t.Fatalf("RequestDigest with snapshot: %v", err)
	}
	if without == with {
		t.Fatal("the request digest does not bind the snapshot reference")
	}
	recomputed, err := RequestDigest("mr-1", target, op, preview, nil)
	if err != nil {
		t.Fatalf("recomputing RequestDigest: %v", err)
	}
	if recomputed != with {
		t.Fatalf("recomputed digest = %q, want %q", recomputed, with)
	}
	preview.SnapshotRef.UID = "other-uid"
	changed, err := RequestDigest("mr-1", target, op, preview, nil)
	if err != nil {
		t.Fatalf("RequestDigest with changed snapshot UID: %v", err)
	}
	if changed == with {
		t.Fatal("the request digest does not bind the snapshot UID")
	}
}
