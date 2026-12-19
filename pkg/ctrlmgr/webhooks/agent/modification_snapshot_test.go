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
