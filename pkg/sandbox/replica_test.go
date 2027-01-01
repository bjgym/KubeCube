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
	"encoding/json"
	"strings"
	"testing"

	app "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func exampleReplica(t *testing.T) *u.Unstructured {
	t.Helper()
	obj := &u.Unstructured{}
	if err := json.Unmarshal([]byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"orders","namespace":"prod","uid":"source","resourceVersion":"87","annotations":{"inject":"sensitive"}},"spec":{"replicas":6,"selector":{"matchLabels":{"app":"orders"}},"template":{"metadata":{"labels":{"app":"orders"},"annotations":{"external":"sensitive"}},"spec":{"serviceAccountName":"prod","imagePullSecrets":[{"name":"sensitive"}],"containers":[{"name":"server","image":"registry.test/orders:1","env":[{"name":"PAYMENT_URL","value":"sensitive"},{"name":"TIMEOUT","value":"15"},{"name":"COUNT","valueFrom":{"configMapKeyRef":{"name":"settings","key":"COUNT"}}}]}]}}}}`), obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestReplicaKeepsFormalFieldsSeparate(t *testing.T) {
	source := exampleReplica(t)
	r, deps := PrepareReplica(source, "copy")
	if r.Blocked != "" || len(deps) != 1 || deps[0] != "settings/COUNT" {
		t.Fatalf("unexpected dependency handling: %v %v", r.Blocked, deps)
	}
	if err := CheckBusiness(r.Initial, "copy"); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "sensitive") {
		t.Fatal("original credential entered the baseline")
	}
	if fields(r.Original.Object, "spec")["replicas"] != int64(6) || fields(r.Initial.Object, "spec")["replicas"] != int64(1) {
		t.Fatal("wrong replica count")
	}
	live := r.Initial.DeepCopy()
	if len(diffFields(r, live)) != 0 {
		t.Fatal("isolation became a formal edit")
	}
	spec := fields(fields(fields(live.Object, "spec"), "template"), "spec")
	container := matching(spec, "containers", "server")
	container["image"] = "registry.test/orders:2"
	matching(container, "env", "TIMEOUT")["value"] = "30"
	matching(container, "env", "PAYMENT_URL")["value"] = "http://local.test"
	if got := diffFields(r, live); len(got) != 2 {
		t.Fatalf("unexpected diff: %+v", got)
	}
	container["image"] = "registry.test/orders:1"
	change := diffFields(r, live)
	if len(change) != 1 || change[0].Before != "15" || change[0].After != "30" || change[0].Path != "/spec/template/spec/containers/0/env/1/value" {
		t.Fatalf("wrong formal edit: %+v", change)
	}
}

func TestReplicaRefusesSecretAndStorage(t *testing.T) {
	for _, field := range []string{"secret", "persistentVolumeClaim", "hostPath", "projected", "csi"} {
		obj := exampleReplica(t)
		err := u.SetNestedSlice(obj.Object, []interface{}{map[string]interface{}{"name": "private", field: map[string]interface{}{"name": "private"}}}, "spec", "template", "spec", "volumes")
		if err != nil {
			t.Fatal(err)
		}
		if r, _ := PrepareReplica(obj, "copy"); r.Initial != nil || r.Blocked == "" {
			t.Fatalf("unsafe %s", field)
		}
	}
}

func TestSelectionBindsTargetsAndDependencies(t *testing.T) {
	w := Workspace{Changes: []Edit{{Key: "ConfigMap/a", Target: app.ChangeTarget{UID: "1", ResourceVersion: "5"}, Fields: []Field{{"/data/LIMIT", "1", "2"}}}, {Key: "Deployment/b", Target: app.ChangeTarget{UID: "2", ResourceVersion: "8"}}}, Versions: []string{"a/2", "b/1"}}
	keys := []string{"ConfigMap/a", "Deployment/b"}
	_, digest, err := w.Select(keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, err := w.Select(keys[:1]); err != nil || d == digest {
		t.Fatal("unbound selection")
	}
	if _, _, err := w.Select([]string{"other"}); err == nil {
		t.Fatal("missing edit accepted")
	}
	w.Versions[1] = "b/2"
	if _, d, err := w.Select(keys); err != nil || d == digest {
		t.Fatal("unbound dependency")
	}
	w.Versions[1] = "b/1"
	w.Changes[0].Fields[0].After = "3"
	if _, d, err := w.Select(keys); err != nil || d == digest {
		t.Fatal("unbound value")
	}
}

func TestIsolationNeedsExplicitMember(t *testing.T) {
	t.Setenv("MCP_SANDBOX_ISOLATED_CLUSTERS", "one,two")
	t.Setenv("MCP_SANDBOX_ALLOW_EGRESS", "false")
	if !IsolationAvailable("one") || IsolationAvailable("two-other") {
		t.Fatal("unexpected member eligibility")
	}
	t.Setenv("MCP_SANDBOX_ALLOW_EGRESS", "true")
	if IsolationAvailable("one") {
		t.Fatal("open egress")
	}
}
