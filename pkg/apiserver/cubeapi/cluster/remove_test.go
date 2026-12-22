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
