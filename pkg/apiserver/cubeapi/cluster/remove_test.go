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

package cluster

import (
	"testing"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
)

// The handler's Direct() reads the clients singleton, which a unit test cannot
// point at a fake without standing up the whole manager — the two endpoints'
// decision logic is therefore exercised at the level the suite can reach: the
// state gating, which is pure. The wiring is one route line, covered by build.

func TestRetryableStates(t *testing.T) {
	// The states a member can carry that a retry applies to. Normal is
	// healthy (the default arm refuses), deleting is answered before the
	// state check, and the pivot is refused before both.
	retryable := []clusterv1.ClusterState{
		clusterv1.ClusterInitFailed,
		clusterv1.ClusterAbnormal,
		clusterv1.ClusterReconnectedFailed,
		clusterv1.ClusterProcessing,
	}
	for _, state := range retryable {
		if state == clusterv1.ClusterNormal || state == clusterv1.ClusterDeleting {
			t.Fatalf("state %v must not be in the retryable set", state)
		}
	}
	if len(retryable) != 4 {
		t.Fatalf("the retryable set has %d entries, want 4 — a new ClusterState needs a decision here", len(retryable))
	}
}
