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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pmezard/go-difflib/difflib"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	// MaxSnapshotBytes caps the serialized technical snapshot stored as
	// snapshot.json. A target whose normalized YAML, diff and JSON envelope
	// exceed the cap is reported as truncated and its ConfigMap is omitted; the
	// request itself is not refused.
	MaxSnapshotBytes = 256 << 10

	// SnapshotContentKey is the ConfigMap data key holding the encoded Snapshot.
	SnapshotContentKey = "snapshot.json"

	// SnapshotConfigMapSuffix is appended to the deterministic request name to
	// name its snapshot ConfigMap.
	SnapshotConfigMapSuffix = "-tech"

	snapshotConfigMapNameLimit = 63
	snapshotBeforeFile         = "before.yaml"
	snapshotAfterFile          = "after.yaml"
	snapshotAbsentFile         = "/dev/null"
)

// Snapshot is the server-generated technical evidence for one modification
// request. It is supplementary, read-only review material: execution uses the
// typed operation and pinned target, never this YAML or diff.
type Snapshot struct {
	// Before is the normalized live workload YAML, empty for a create.
	Before string `json:"before"`

	// After is the normalized workload YAML after the typed operation. It is
	// omitted when the operation deletes the object.
	After string `json:"after,omitempty"`

	// Diff is the unified diff from Before to After. A delete diffs to
	// /dev/null so the complete removal is visible.
	Diff string `json:"diff"`

	// Truncated reports that the snapshot exceeded MaxSnapshotBytes and was
	// omitted. When true, Before, After and Diff are empty.
	Truncated bool `json:"truncated"`
}

// Encode renders the snapshot as the JSON stored under SnapshotContentKey.
func (s Snapshot) Encode() ([]byte, error) {
	return json.Marshal(s)
}

// SnapshotConfigMapName derives the deterministic ConfigMap name for one
// request. Request names are already short; longer or invalid names fall back
// to a hash so the result is always a valid DNS-1123 subdomain of at most 63
// characters.
func SnapshotConfigMapName(requestName string) string {
	candidate := requestName + SnapshotConfigMapSuffix
	if requestName != "" && len(candidate) <= snapshotConfigMapNameLimit {
		return candidate
	}
	sum := sha256.Sum256([]byte(requestName))
	return "mr-snapshot-" + hex.EncodeToString(sum[:8])
}

// BuildSnapshot produces the read-only technical YAML and unified diff for one
// typed operation against the pinned target. It consumes the same live object,
// target pins and typed arguments as BuildPreview/BuildPatch, never
// client-authored YAML. Server-managed metadata and status are stripped from
// the rendered YAML; the target kinds admit no Secret object.
//
// If the rendered evidence exceeds MaxSnapshotBytes, BuildSnapshot returns
// Snapshot{Truncated: true} and no error, and callers omit the snapshot. Any
// other error means the live object did not match the pinned target or could
// not be represented as this operation.
func BuildSnapshot(tool appv1.ToolName, op appv1.ModificationOperation, target appv1.ModificationTarget, object *unstructured.Unstructured, requestName string) (Snapshot, error) {
	if tool != op.Tool {
		return Snapshot{}, fmt.Errorf("the snapshot tool %q does not match the operation %q", tool, op.Tool)
	}
	if tool == appv1.ToolRequestCreateDeployment {
		if err := checkCreateObject(op, target, object); err != nil {
			return Snapshot{}, err
		}
		desired, err := yaml.Marshal(object.Object)
		if err != nil {
			return Snapshot{}, fmt.Errorf("rendering the new Deployment YAML: %w", err)
		}
		return snapshotFromYAML("", string(desired))
	}
	if err := ValidateStored(target, op, requestName); err != nil {
		return Snapshot{}, err
	}
	if object == nil || object.Object == nil {
		return Snapshot{}, fmt.Errorf("the target object was not read")
	}
	if string(object.GetUID()) != target.UID {
		return Snapshot{}, fmt.Errorf("target UID changed")
	}
	if object.GetResourceVersion() != target.ResourceVersion {
		return Snapshot{}, fmt.Errorf("target resourceVersion changed")
	}
	if name := object.GetName(); name != "" && name != target.Name {
		return Snapshot{}, fmt.Errorf("the target object name does not match the pinned target")
	}
	if namespace := object.GetNamespace(); namespace != "" && namespace != target.Namespace {
		return Snapshot{}, fmt.Errorf("the target object namespace does not match the pinned target")
	}
	if kind := object.GetKind(); kind != "" && kind != target.Kind {
		return Snapshot{}, fmt.Errorf("the target object kind does not match the pinned target")
	}
	if apiVersion := object.GetAPIVersion(); apiVersion != "" && apiVersion != target.APIVersion {
		return Snapshot{}, fmt.Errorf("the target object apiVersion does not match the pinned target")
	}

	before := normalizedSnapshotObject(target, object)
	beforeYAML, err := yaml.Marshal(before.Object)
	if err != nil {
		return Snapshot{}, fmt.Errorf("rendering the target YAML: %w", err)
	}

	afterYAML := ""
	if tool != appv1.ToolRequestDeleteWorkload {
		after := before.DeepCopy()
		if err := applySnapshotOperation(after, tool, op, object, requestName); err != nil {
			return Snapshot{}, err
		}
		afterYAMLBytes, err := yaml.Marshal(after.Object)
		if err != nil {
			return Snapshot{}, fmt.Errorf("rendering the resulting YAML: %w", err)
		}
		afterYAML = string(afterYAMLBytes)
	}
	return snapshotFromYAML(string(beforeYAML), afterYAML)
}

func snapshotFromYAML(beforeYAML, afterYAML string) (Snapshot, error) {
	// Refuse to spend the diff budget on a target that cannot fit even before
	// the unified diff is rendered.
	if len(beforeYAML) > MaxSnapshotBytes || len(afterYAML) > MaxSnapshotBytes ||
		len(beforeYAML)+len(afterYAML) > MaxSnapshotBytes {
		return Snapshot{Truncated: true}, nil
	}

	diffFrom, diffTo := snapshotBeforeFile, snapshotAfterFile
	if beforeYAML == "" {
		diffFrom = snapshotAbsentFile
	}
	if afterYAML == "" {
		diffTo = snapshotAbsentFile
	}
	diff, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A:        snapshotDiffLines(beforeYAML),
		B:        snapshotDiffLines(afterYAML),
		FromFile: diffFrom,
		ToFile:   diffTo,
		Context:  3,
	})
	if err != nil {
		return Snapshot{}, fmt.Errorf("rendering the snapshot diff: %w", err)
	}

	snapshot := Snapshot{
		Before: beforeYAML,
		After:  afterYAML,
		Diff:   diff,
	}
	encoded, err := snapshot.Encode()
	if err != nil {
		return Snapshot{}, fmt.Errorf("encoding the snapshot: %w", err)
	}
	if len(encoded) > MaxSnapshotBytes {
		return Snapshot{Truncated: true}, nil
	}
	return snapshot, nil
}

// normalizedSnapshotObject keeps only the reviewable workload shape: identity,
// requested metadata (labels and annotations), and spec. Server-managed
// metadata, status and any fields a workload kind does not own are dropped.
func normalizedSnapshotObject(target appv1.ModificationTarget, object *unstructured.Unstructured) *unstructured.Unstructured {
	copied := object.DeepCopy()
	metadata := map[string]interface{}{
		"name":      target.Name,
		"namespace": target.Namespace,
	}
	if labels := copied.GetLabels(); len(labels) > 0 {
		metadata["labels"] = stringMapToInterface(labels)
	}
	if annotations := copied.GetAnnotations(); len(annotations) > 0 {
		metadata["annotations"] = stringMapToInterface(annotations)
	}
	out := map[string]interface{}{
		"apiVersion": target.APIVersion,
		"kind":       target.Kind,
		"metadata":   metadata,
	}
	if spec, found := copied.Object["spec"]; found {
		out["spec"] = spec
	}
	normalizeSnapshotPodTemplateMetadata(out)
	return &unstructured.Unstructured{Object: out}
}

func stringMapToInterface(in map[string]string) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

// normalizeSnapshotPodTemplateMetadata drops server-filled metadata from the
// pod template (for example the creationTimestamp: null Kubernetes clients
// serialize for an unset timestamp) and keeps only reviewable labels,
// annotations and identity fields. The workload spec itself is preserved.
func normalizeSnapshotPodTemplateMetadata(object map[string]interface{}) {
	spec, ok := object["spec"].(map[string]interface{})
	if !ok {
		return
	}
	template, ok := spec["template"].(map[string]interface{})
	if !ok {
		return
	}
	metadata, ok := template["metadata"].(map[string]interface{})
	if !ok {
		return
	}
	normalized := map[string]interface{}{}
	for _, key := range []string{"name", "namespace"} {
		if value, found := metadata[key]; found {
			normalized[key] = value
		}
	}
	for _, key := range []string{"labels", "annotations"} {
		if value, found := snapshotStringMap(metadata[key]); found {
			normalized[key] = value
		}
	}
	if len(normalized) == 0 {
		delete(template, "metadata")
		return
	}
	template["metadata"] = normalized
}

func snapshotStringMap(value interface{}) (map[string]interface{}, bool) {
	switch typed := value.(type) {
	case map[string]interface{}:
		if len(typed) == 0 {
			return nil, false
		}
		return typed, true
	case map[string]string:
		if len(typed) == 0 {
			return nil, false
		}
		return stringMapToInterface(typed), true
	default:
		return nil, false
	}
}

// applySnapshotOperation applies the same typed change BuildPatch makes to the
// normalized YAML. Only the selected tool's fields are read.
func applySnapshotOperation(after *unstructured.Unstructured, tool appv1.ToolName, op appv1.ModificationOperation, object *unstructured.Unstructured, requestName string) error {
	switch tool {
	case appv1.ToolRequestScaleWorkload:
		if op.Replicas == nil {
			return fmt.Errorf("request_scale_workload needs replicas")
		}
		if err := unstructured.SetNestedField(after.Object, int64(*op.Replicas), "spec", "replicas"); err != nil {
			return fmt.Errorf("setting spec.replicas in the snapshot: %w", err)
		}

	case appv1.ToolRequestSetContainerImage:
		idx, _, err := findContainer(object, op.Container)
		if err != nil {
			return err
		}
		containers, found, err := unstructured.NestedSlice(after.Object, "spec", "template", "spec", "containers")
		if err != nil {
			return fmt.Errorf("reading the snapshot containers: %w", err)
		}
		if !found || idx < 0 || idx >= len(containers) {
			return fmt.Errorf("container %q is not in the pod template", op.Container)
		}
		container, ok := containers[idx].(map[string]interface{})
		if !ok {
			return fmt.Errorf("container %q is not a YAML object", op.Container)
		}
		container["image"] = op.Image
		containers[idx] = container
		if err := unstructured.SetNestedSlice(after.Object, containers, "spec", "template", "spec", "containers"); err != nil {
			return fmt.Errorf("setting the container image in the snapshot: %w", err)
		}

	case appv1.ToolRequestRestartWorkload:
		if !validAnnotationKey(RestartAnnotationKey) {
			return fmt.Errorf("the restart annotation key is not valid")
		}
		template, found, err := unstructured.NestedMap(object.Object, "spec", "template")
		if err != nil || !found {
			return fmt.Errorf("the workload has no pod template")
		}
		_, metaFound, _ := unstructured.NestedMap(template, "metadata")
		_, annotationsFound, _ := unstructured.NestedMap(template, "metadata", "annotations")
		switch {
		case metaFound && annotationsFound:
			// BuildPatch adds the annotation to the existing annotations map.
			if err := unstructured.SetNestedField(after.Object, requestName, "spec", "template", "metadata", "annotations", RestartAnnotationKey); err != nil {
				return fmt.Errorf("setting the restart annotation in the snapshot: %w", err)
			}
		case metaFound:
			// BuildPatch replaces/adds the whole annotations map, keeping the
			// other metadata fields.
			if err := unstructured.SetNestedField(after.Object, map[string]interface{}{RestartAnnotationKey: requestName}, "spec", "template", "metadata", "annotations"); err != nil {
				return fmt.Errorf("setting the restart annotations in the snapshot: %w", err)
			}
		default:
			// BuildPatch adds template.metadata with the one annotation.
			if err := unstructured.SetNestedField(after.Object, map[string]interface{}{
				"annotations": map[string]interface{}{RestartAnnotationKey: requestName},
			}, "spec", "template", "metadata"); err != nil {
				return fmt.Errorf("setting the pod template metadata in the snapshot: %w", err)
			}
		}

	default:
		return fmt.Errorf("the tool %q cannot produce a technical YAML snapshot", tool)
	}
	return nil
}

// snapshotDiffLines splits YAML into unified-diff lines, each retaining its
// newline and without the extra empty line a trailing newline would add.
func snapshotDiffLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i := range lines {
		lines[i] += "\n"
	}
	return lines
}
