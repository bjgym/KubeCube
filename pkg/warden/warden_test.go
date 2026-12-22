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

package warden

import (
	"testing"

	"github.com/kubecube-io/kubecube/pkg/warden/utils"
)

// TestNamespaceScopeNeedsNoPivotMaterials pins the namespace-grain warden's
// narrowed dependency set. A namespace-only credential comes with no pivot
// kubeconfig, no JWT secret and no TLS key; the warden must build its reporter
// (heartbeat + capability collection) without any of them and must not start
// the auth proxy or local/sync controllers. A regression here shows up in the
// member as a CrashLoopBackOff against a namespace that was otherwise admitted.
func TestNamespaceScopeNeedsNoPivotMaterials(t *testing.T) {
	oldCluster := utils.Cluster
	t.Cleanup(func() { utils.Cluster = oldCluster })

	cfg := &Config{
		Cluster:                "sit-98",
		InMemberCluster:        true,
		IsWritable:             true,
		AccessScope:            NamespaceScopeValue,
		LocalClusterKubeConfig: "/etc/kubeconfigs/local-kubeconfig",
		PivotCubeHost:          "https://pivot.example:30443",
		PeriodSecond:           3,
		WaitSecond:             7,
		// Deliberately empty: the namespace grain has no pivot kubeconfig,
		// TLS cert/key or JWT secret.
		PivotClusterKubeConfig: "",
		JwtSecret:              "",
		TlsCert:                "",
		TlsKey:                 "",
	}

	w := NewWardenWithOpts(cfg)
	if w.Server != nil {
		t.Error("namespace-grain warden must not start the auth proxy/TLS server")
	}
	if w.LocalCtrl != nil {
		t.Error("namespace-grain warden must not start the local manager")
	}
	if w.SyncCtrl != nil {
		t.Error("namespace-grain warden must not start the tenant sync manager")
	}
	if w.Reporter == nil {
		t.Fatal("namespace-grain warden must still run the reporter")
	}
	if w.Reporter.PivotClient != nil {
		t.Error("namespace-grain warden must not receive a pivot client")
	}
	if !w.Reporter.SkipReadyWait {
		t.Error("namespace-grain reporter must not wait for local components that do not exist")
	}
	if w.Reporter.HeartbeatConfigMapName == "" {
		t.Error("namespace-grain reporter must publish its heartbeat into the managed namespace")
	}
}
