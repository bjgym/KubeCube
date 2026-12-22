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
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
)

// A request created by the API carries the optional immutable snapshot
// reference inside its preview. The webhook must accept that shape and keep
// binding it into the request digest, so a later writer cannot point the
// reference at another ConfigMap while keeping the stored digest.
func TestValidateModificationRequestWithSnapshotRef(t *testing.T) {
	request := validModificationRequest(appv1.EnvironmentProd, 2)
	request.Spec.Preview.SnapshotRef = &appv1.ObjectRef{
		Namespace: request.Namespace,
		Name:      modification.SnapshotConfigMapName(request.Name),
		UID:       "snapshot-uid-1",
	}
	digest, err := modification.RequestDigest(request.Name, request.Spec.Target, request.Spec.Operation, request.Spec.Preview, request.Spec.RequestedTimeout)
	if err != nil {
		t.Fatalf("RequestDigest: %v", err)
	}
	request.Spec.RequestDigest = digest

	if err := ValidateModificationRequest(request); err != nil {
		t.Fatalf("a request with a snapshot reference was refused: %v", err)
	}

	// The API creates the request before writing status; the update that
	// initializes it must accept the same snapshot-bound digest.
	fresh := request.DeepCopy()
	fresh.Status = appv1.ModificationRequestStatus{}
	if err := ValidateModificationRequest(fresh); err != nil {
		t.Fatalf("fresh request with a snapshot reference was refused: %v", err)
	}
	if err := ValidateModificationRequestUpdate(fresh, request.DeepCopy()); err != nil {
		t.Fatalf("initial status update with a snapshot reference was refused: %v", err)
	}

	// Repointing the reference without recomputing the digest is refused.
	repointed := request.DeepCopy()
	repointed.Spec.Preview.SnapshotRef.UID = "snapshot-uid-2"
	if err := ValidateModificationRequest(repointed); err == nil {
		t.Fatal("a rewritten snapshot UID must be refused")
	}

	// A reference must name its ConfigMap and namespace.
	unnamed := request.DeepCopy()
	unnamed.Spec.Preview.SnapshotRef.Namespace = ""
	unnamed.Spec.RequestDigest = digestOf(t, unnamed)
	if err := ValidateModificationRequest(unnamed); err == nil {
		t.Fatal("a snapshot reference without a namespace must be refused")
	}
}

func digestOf(t *testing.T, request *appv1.ModificationRequest) string {
	t.Helper()
	digest, err := modification.RequestDigest(request.Name, request.Spec.Target, request.Spec.Operation, request.Spec.Preview, request.Spec.RequestedTimeout)
	if err != nil {
		t.Fatalf("RequestDigest: %v", err)
	}
	return digest
}
