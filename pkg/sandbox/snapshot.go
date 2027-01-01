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

package sandbox

import (
	"context"
	"encoding/json"
	"fmt"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	app "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// Snapshot is written before the request. Status can therefore be initialized
// after a restart even when the source session has already been collected.
type Snapshot struct {
	Name      string
	Namespace string
	Spec      app.ChangeRequestSpec
	Requester string
	Approval  *app.ApprovalSnapshot
	Edits     []Edit
	Versions  []string
}

func IsSealed(c *app.ChangeRequest) bool {
	return c.Spec.Source == app.ChangeSourceSandbox && c.Spec.Evidence.ChangeRef != nil
}

func Seal(ctx context.Context, cli client.Client, c *app.ChangeRequest, edits []Edit, versions []string) error {
	snap := Snapshot{c.Name, c.Namespace, c.Spec, c.Status.Requester, c.Status.ApprovalSnapshot, edits, versions}
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	immutable := true
	obj := &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: env.CubeNamespace(), Name: "sandbox-change-" + c.Name}, Immutable: &immutable, Data: map[string][]byte{"snapshot": data}}
	if err := cli.Create(ctx, obj); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return err
		}
		if err := cli.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			return err
		}
	}
	c.Spec.Evidence.ChangeRef = &app.ObjectRef{Namespace: obj.Namespace, Name: obj.Name, UID: string(obj.UID)}
	// Replays use the original captured timestamp and policy.
	existing := c.DeepCopy()
	existing.Status = app.ChangeRequestStatus{}
	stored, err := ReadSnapshot(ctx, cli, existing)
	if err != nil {
		return err
	}
	c.Status.ApprovalSnapshot = stored.Approval
	return nil
}

func ReadSnapshot(ctx context.Context, cli client.Client, c *app.ChangeRequest) (*Snapshot, error) {
	ref := c.Spec.Evidence.ChangeRef
	if !IsSealed(c) || ref.UID == "" || ref.Namespace != env.CubeNamespace() || ref.Name != "sandbox-change-"+c.Name {
		return nil, fmt.Errorf("invalid snapshot reference")
	}
	obj := &core.Secret{}
	if err := cli.Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, obj); err != nil {
		return nil, err
	}
	var snap Snapshot
	if string(obj.UID) != ref.UID || obj.Immutable == nil || !*obj.Immutable || json.Unmarshal(obj.Data["snapshot"], &snap) != nil || snap.Name != c.Name || snap.Namespace != c.Namespace || snap.Requester == "" || snap.Approval == nil || snap.Approval.Digest != c.Spec.ChangeSet.Digest || snap.Approval.Environment != c.Spec.Environment || snap.Approval.RequiredApprovers != 1 {
		return nil, fmt.Errorf("untrusted sandbox snapshot")
	}
	spec := c.Spec
	spec.Evidence.ChangeRef = nil
	if !canonicalEqual(spec, snap.Spec) || c.Status.Requester != "" && c.Status.Requester != snap.Requester || c.Status.ApprovalSnapshot != nil && !canonicalEqual(c.Status.ApprovalSnapshot, snap.Approval) {
		return nil, fmt.Errorf("request differs from the sealed content")
	}
	if len(snap.Edits) == 0 || len(snap.Edits) != len(spec.Targets) {
		return nil, fmt.Errorf("snapshot targets missing")
	}
	for i, e := range snap.Edits {
		if !canonicalEqual(e.Target, spec.Targets[i]) {
			return nil, fmt.Errorf("snapshot target differs")
		}
	}
	digest, err := Digest(struct {
		Edits    []Edit
		Versions []string
	}{snap.Edits, snap.Versions})
	if err != nil || digest != spec.ChangeSet.Digest || digest != spec.Evidence.Digest {
		return nil, fmt.Errorf("snapshot digest mismatch")
	}
	return &snap, nil
}

func canonicalEqual(a, b interface{}) bool {
	x, err := Digest(a)
	y, e := Digest(b)
	return err == nil && e == nil && x == y
}
