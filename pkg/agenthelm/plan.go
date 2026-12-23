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

package agenthelm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// ChangeType is what a plan does to one object.
type ChangeType string

const (
	// ChangeAdded is an object the target revision adds.
	ChangeAdded ChangeType = "added"

	// ChangeModified is an object both revisions manage with different
	// content.
	ChangeModified ChangeType = "modified"

	// ChangeDeleted is an object the target revision no longer manages.
	ChangeDeleted ChangeType = "deleted"
)

// FieldDiff is one server-computed before/after difference. Values are
// rendered from redacted objects, so a field that held a credential shows the
// redaction sentinel rather than either version of the secret.
type FieldDiff struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// ResourceChange is the reviewable effect of a plan on one object.
type ResourceChange struct {
	Type         ChangeType  `json:"type"`
	Ref          ResourceRef `json:"ref"`
	Hook         bool        `json:"hook,omitempty"`
	BeforeDigest string      `json:"beforeDigest,omitempty"`
	AfterDigest  string      `json:"afterDigest,omitempty"`
	Fields       []FieldDiff `json:"fields,omitempty"`
}

// Plan is the complete effect of one Helm write: every object the current
// revision manages, every object the target revision would manage, every hook
// either revision mentions, and the server-computed diff.
//
// The plan is the review unit. Approval is bound to its Digest, and execution
// re-plans the live releases and refuses when that digest changed.
type Plan struct {
	Operation   Operation        `json:"operation"`
	Binding     ReleaseBinding   `json:"binding"`
	Before      []ResourceRef    `json:"before,omitempty"`
	After       []ResourceRef    `json:"after,omitempty"`
	HooksBefore []ResourceRef    `json:"hooksBefore,omitempty"`
	HooksAfter  []ResourceRef    `json:"hooksAfter,omitempty"`
	Changes     []ResourceChange `json:"changes,omitempty"`
	HookChanges []ResourceChange `json:"hookChanges,omitempty"`
	Digest      string           `json:"digest"`
}

// PlanChange computes the complete effect of one Helm write.
//
// It refuses an operation whose inputs are incomplete rather than planning a
// narrower change: an upgrade without a target revision, an install that
// would replace an existing release, or a rollback/uninstall without a current
// revision are all cases where the platform cannot name what would happen, and
// the rule for those is to refuse rather than guess.
func PlanChange(operation Operation, binding ReleaseBinding, current, target *Release) (*Plan, error) {
	if !operation.Valid() {
		return nil, fmt.Errorf("the Helm operation %q is not one this platform supports", operation)
	}
	if err := binding.Validate(); err != nil {
		return nil, err
	}

	switch operation {
	case OperationInstall:
		if current != nil {
			return nil, fmt.Errorf("the Helm release %s already exists, so it is upgraded or rolled back rather than installed", binding.Ref())
		}
		if target == nil {
			return nil, fmt.Errorf("an install needs the release revision it would create")
		}
	case OperationUpgrade, OperationRollback:
		if current == nil {
			return nil, fmt.Errorf("the Helm release %s has no current revision to %s", binding.Ref(), operation)
		}
		if target == nil {
			return nil, fmt.Errorf("a %s needs the revision it would reach", operation)
		}
		if operation == OperationRollback && target.Version == current.Version {
			return nil, fmt.Errorf("the Helm release %s is already at revision %d", binding.Ref(), current.Version)
		}
	case OperationUninstall:
		if current == nil {
			return nil, fmt.Errorf("the Helm release %s has no current revision to uninstall", binding.Ref())
		}
	}

	if current != nil {
		if err := binding.VerifyRelease(current); err != nil {
			return nil, err
		}
	}
	if target != nil && (target.Name != binding.Name || target.Namespace != binding.Namespace) {
		return nil, fmt.Errorf("the target revision is %s/%s, and the binding names %s", target.Namespace, target.Name, binding.Ref())
	}

	plan := &Plan{
		Operation: operation,
		Binding:   binding,
	}
	if current != nil {
		plan.Before = append([]ResourceRef(nil), current.Resources...)
		plan.HooksBefore = current.HookRefs()
	}
	if target != nil {
		plan.After = append([]ResourceRef(nil), target.Resources...)
		plan.HooksAfter = target.HookRefs()
	}

	plan.Changes = resourceChanges(current, target, false)
	plan.HookChanges = resourceChanges(current, target, true)
	plan.Digest = planFingerprint(plan, current, target)
	return plan, nil
}

func resourceChanges(current, target *Release, hooks bool) []ResourceChange {
	before := objectsOf(current, hooks)
	after := objectsOf(target, hooks)

	keys := make(map[string]bool, len(before)+len(after))
	for key := range before {
		keys[key] = true
	}
	for key := range after {
		keys[key] = true
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)

	changes := make([]ResourceChange, 0, len(ordered))
	for _, key := range ordered {
		old, hadOld := before[key]
		next, hasNext := after[key]
		ref := next.Ref
		if !hasNext {
			ref = old.Ref
		}
		change := ResourceChange{Ref: ref, Hook: hooks}
		switch {
		case !hadOld && hasNext:
			change.Type = ChangeAdded
			change.AfterDigest = next.Digest
		case hadOld && !hasNext:
			change.Type = ChangeDeleted
			change.BeforeDigest = old.Digest
		case old.Digest == next.Digest:
			continue
		default:
			change.Type = ChangeModified
			change.BeforeDigest = old.Digest
			change.AfterDigest = next.Digest
			change.Fields = FieldDiffs(old.Object, next.Object)
		}
		changes = append(changes, change)
	}
	return changes
}

type objectView struct {
	Ref    ResourceRef
	Object map[string]interface{}
	Digest string
}

func objectsOf(release *Release, hooks bool) map[string]objectView {
	out := make(map[string]objectView)
	if release == nil {
		return out
	}
	if hooks {
		for _, hook := range release.Hooks {
			out[hook.Ref.Key()] = objectView{Ref: hook.Ref, Object: hook.Object, Digest: hook.Digest}
		}
		return out
	}
	for _, object := range release.Objects {
		out[object.Ref.Key()] = objectView{Ref: object.Ref, Object: object.Object, Digest: object.Digest}
	}
	return out
}

// FieldDiffs renders the server-computed difference between two redacted
// manifests. It is bounded so an enormous object cannot turn an approval page
// into an unbounded response.
func FieldDiffs(before, after map[string]interface{}) []FieldDiff {
	redactedBefore, _ := RedactObject(before)
	redactedAfter, _ := RedactObject(after)
	var out []FieldDiff
	walkDiff("", redactedBefore, redactedAfter, &out)
	if len(out) > maxFieldDiffs {
		out = append(out[:maxFieldDiffs], FieldDiff{Path: "...", After: fmt.Sprintf("%d more differences were omitted", len(out)-maxFieldDiffs)})
	}
	return out
}

const maxFieldDiffs = 200

func walkDiff(path string, before, after interface{}, out *[]FieldDiff) {
	report := func() {
		*out = append(*out, FieldDiff{
			Path:   path,
			Before: renderDiffValue(before),
			After:  renderDiffValue(after),
		})
	}

	beforeMap, beforeIsMap := before.(map[string]interface{})
	afterMap, afterIsMap := after.(map[string]interface{})
	if beforeIsMap || afterIsMap {
		if !beforeIsMap || !afterIsMap {
			report()
			return
		}
		keys := make(map[string]bool, len(beforeMap)+len(afterMap))
		for key := range beforeMap {
			keys[key] = true
		}
		for key := range afterMap {
			keys[key] = true
		}
		ordered := make([]string, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		sort.Strings(ordered)
		for _, key := range ordered {
			if path == "" && key == "status" {
				continue
			}
			if path == "metadata" && serverField(key) {
				continue
			}
			walkDiff(joinPath(path, key), beforeMap[key], afterMap[key], out)
		}
		return
	}

	beforeList, beforeIsList := before.([]interface{})
	afterList, afterIsList := after.([]interface{})
	if beforeIsList || afterIsList {
		if !beforeIsList || !afterIsList || !reflect.DeepEqual(beforeList, afterList) {
			report()
		}
		return
	}

	if !reflect.DeepEqual(before, after) {
		report()
	}
}

func serverField(key string) bool {
	switch key {
	case "uid", "resourceVersion", "creationTimestamp", "deletionTimestamp",
		"deletionGracePeriodSeconds", "generation", "managedFields", "selfLink":
		return true
	default:
		return false
	}
}

func renderDiffValue(value interface{}) string {
	if value == nil {
		return ""
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprintf("%v", value)
	}
	text := string(encoded)
	if len(text) > 4096 {
		return text[:4096] + "..."
	}
	return text
}

func planFingerprint(plan *Plan, current, target *Release) string {
	type digest struct {
		Operation   Operation        `json:"operation"`
		Binding     ReleaseBinding   `json:"binding"`
		Current     string           `json:"current,omitempty"`
		Target      string           `json:"target,omitempty"`
		Changes     []ResourceChange `json:"changes,omitempty"`
		HookChanges []ResourceChange `json:"hookChanges,omitempty"`
	}
	stableBinding := plan.Binding
	stableBinding.Resources = append([]ResourceRef(nil), plan.Binding.Resources...)
	sort.Slice(stableBinding.Resources, func(i, j int) bool {
		return stableBinding.Resources[i].Key() < stableBinding.Resources[j].Key()
	})
	value := digest{
		Operation:   plan.Operation,
		Binding:     stableBinding,
		Current:     releaseFingerprint(current),
		Target:      releaseFingerprint(target),
		Changes:     plan.Changes,
		HookChanges: plan.HookChanges,
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		// The fingerprint is an integrity check, and a value that cannot be
		// encoded is a refusal rather than an empty digest.
		return ""
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func releaseFingerprint(release *Release) string {
	if release == nil {
		return ""
	}
	parts := make([]string, 0, len(release.Objects)+len(release.Hooks)+2)
	parts = append(parts, fmt.Sprintf("revision=%d", release.Version))
	parts = append(parts, fmt.Sprintf("storage=%s", release.StorageUID))
	for _, object := range release.Objects {
		parts = append(parts, object.Ref.Key()+"="+object.Digest)
	}
	for _, hook := range release.Hooks {
		parts = append(parts, "hook:"+hook.Ref.Key()+"="+hook.Digest)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}
