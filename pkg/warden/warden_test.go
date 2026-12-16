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
