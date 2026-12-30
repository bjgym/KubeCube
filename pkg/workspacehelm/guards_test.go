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

package workspacehelm

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/release"
	"k8s.io/client-go/rest"
)

func TestNamespaceTransportAndRestrictedAccess(t *testing.T) {
	transport := scopedTransport{base: "/member/east", namespace: "shop"}
	for _, path := range []string{"/api", "/apis", "/api/v1", "/apis/apps/v1", "/version", "/openapi/v2", "/openapi/v3/apis/apps/v1", "/api/v1/namespaces/shop/secrets", "/apis/apps/v1/namespaces/shop/deployments/demo"} {
		if !transport.allowed("GET", transport.base+path) {
			t.Errorf("expected access to %s", path)
		}
	}
	for _, path := range []string{"/member/east/api/v1/namespaces", "/member/east/api/v1/namespaces/shop", "/member/east/api/v1/secrets", "/member/east/api/v1/namespaces/other/secrets", "/member/east/api/v1/namespaces/shop/../other/secrets", "/member/east/apis/apps/v1/deployments", "/api/v1/namespaces/shop/secrets", "/member/east//api/v1/namespaces/shop/secrets"} {
		if transport.allowed("GET", path) {
			t.Errorf("unexpected access to %s", path)
		}
	}
	transport.readOnly = true
	if transport.allowed("POST", "/member/east/api/v1/namespaces/shop/secrets") {
		t.Fatal("read-only transport allowed a write")
	}
	cfg := &rest.Config{Host: "https://member.invalid"}
	if _, err := New(cfg, "shop"); !errors.Is(err, ErrScope) {
		t.Fatalf("accepted unimpersonated user: %v", err)
	}
	c, err := NewReadOnly(cfg, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Plan(context.Background(), Request{}); !errors.Is(err, ErrScope) {
		t.Fatalf("read-only plan: %v", err)
	}
	if err = c.Execute(context.Background(), Request{}, "digest"); !errors.Is(err, ErrScope) {
		t.Fatalf("read-only execute: %v", err)
	}
	member := cfg
	cfg = UserConfig(member, "alice")
	if member.Impersonate.UserName != "" || cfg.Impersonate.UserName != "alice" {
		t.Fatal("member identity was mutated or user impersonation was lost")
	}
	if _, err = New(cfg, ""); !errors.Is(err, ErrScope) {
		t.Fatal("empty namespace accepted")
	}
}

func TestPlanRejectsUnsafeContent(t *testing.T) {
	c, api := testClient(t)
	ctx := context.Background()
	for _, tt := range []struct{ name, manifest string }{
		{"other namespace", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo, namespace: other}\n"},
		{"cluster resource", "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop}\n"},
		{"storage secret", "apiVersion: v1\nkind: Secret\nmetadata: {name: sh.helm.release.v1.site.v1}\n"},
		{"unknown resource", "apiVersion: v1\nkind: UnknownObject\nmetadata: {name: site}\n"},
		{"cluster hook", "apiVersion: v1\nkind: Namespace\nmetadata: {name: shop, annotations: {helm.sh/hook: pre-install}}\n"},
		{"future cross-namespace hook", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo, namespace: other, annotations: {helm.sh/hook: pre-delete}}\n"},
		{"external owner", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo, labels: {helm.toolkit.fluxcd.io/name: app}}\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ch := demoChart()
			ch.Templates[0].Data = []byte(tt.manifest)
			if _, err := c.Plan(ctx, Request{Action: "install", Name: "site", Chart: ch}); !errors.Is(err, ErrScope) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
	ch := demoChart()
	ch.Files = []*chart.File{{Name: "crds/demo.yaml", Data: []byte("apiVersion: v1")}}
	if _, err := c.Plan(ctx, Request{Action: "install", Name: "site", Chart: ch}); !errors.Is(err, ErrScope) {
		t.Fatalf("CRD accepted: %v", err)
	}
	ch = demoChart()
	ch.Schema = []byte(`{"properties":{"item":{"$ref":"https://example.invalid/schema"}}}`)
	if _, err := c.Plan(ctx, Request{Action: "install", Name: "site", Chart: ch}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("external reference accepted: %v", err)
	}
	api.mu.Lock()
	api.deny = true
	api.mu.Unlock()
	if _, err := c.Plan(ctx, Request{Action: "install", Name: "site", Chart: demoChart()}); !errors.Is(err, ErrAdmission) {
		t.Fatalf("missing server admission: %v", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.secrets) > 0 || api.dry != 1 {
		t.Fatalf("unexpected changes %d, dry runs %d", len(api.secrets), api.dry)
	}
}

func TestDigestPinsHooksSecretsAndActualRender(t *testing.T) {
	c, api := testClient(t)
	ctx := context.Background()
	ch := demoChart()
	hook := &chart.File{Name: "templates/hook.yaml", Data: []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: hook
  annotations:
    helm.sh/hook: pre-install,post-upgrade
    helm.sh/hook-delete-policy: hook-succeeded
data:
  password: {{ .Values.password | quote }}
`)}
	ch.Templates = append(ch.Templates, hook)
	req := Request{Action: "install", Name: "site", Chart: ch}
	p, err := c.prepare(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.plan.Hooks) != 1 || p.plan.Hooks[0].Name != "hook" || strings.Join(p.plan.Hooks[0].Events, ",") != "pre-install" ||
		strings.Join(p.plan.Hooks[0].DeletePolicies, ",") != "hook-succeeded" {
		t.Fatalf("unexpected hooks %+v", p.plan.Hooks)
	}
	req.Values = map[string]interface{}{"password": "private-user"}
	if err = c.Execute(ctx, req, p.plan.Digest); !errors.Is(err, ErrChanged) {
		t.Fatalf("accepted secret drift: %v", err)
	}
	req.Values = nil
	hook.Data = append(hook.Data, []byte("  extra: value\n")...)
	if err = c.Execute(ctx, req, p.plan.Digest); !errors.Is(err, ErrChanged) {
		t.Fatalf("accepted hook drift: %v", err)
	}
	if err = c.Execute(ctx, req, ""); !errors.Is(err, ErrChanged) {
		t.Fatalf("accepted empty approval: %v", err)
	}
	guard := &reviewedDriver{Driver: c.cfg.Releases.Driver, ctx: ctx, client: c, approved: &p}
	tampered := *p.after
	tampered.Manifest += "\n# changed during live render"
	if err = guard.Create("secret", &tampered); !errors.Is(err, ErrChanged) {
		t.Fatalf("accepted post-review render: %v", err)
	}
	tampered = *p.after
	tampered.Hooks = append(tampered.Hooks, &release.Hook{
		Events:   []release.HookEvent{release.HookTest},
		Manifest: "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: test, namespace: other}\n",
	})
	if err = guard.Create("secret", &tampered); !errors.Is(err, ErrChanged) {
		t.Fatalf("stored an out-of-scope test hook: %v", err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.secrets) != 0 {
		t.Fatal("approval mismatch created a release")
	}
}

func TestTestHookNamesDoNotInvalidateApproval(t *testing.T) {
	c, _ := testClient(t)
	ch := demoChart()
	ch.Templates = append(ch.Templates, &chart.File{Name: "templates/tests/check.yaml", Data: []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: check-{{ randAlphaNum 10 | lower }}
  annotations:
    helm.sh/hook: test
`)})
	plan := reviewApply(t, c, Request{Action: "install", Name: "site", Chart: ch}, "add")
	if len(plan.Hooks) != 0 {
		t.Fatal("test hook scheduled for install")
	}
	stored, err := c.load("site", 1)
	if err != nil || len(stored.Hooks) != 1 {
		t.Fatalf("test hook not stored: %v", err)
	}
	for _, events := range [][]release.HookEvent{nil, {release.HookTest, release.HookPreDelete}, {release.HookPreInstall}} {
		stored.Hooks[0].Events = events
		other := *stored
		hook := *stored.Hooks[0]
		hook.Manifest += "\n# changed"
		other.Hooks = []*release.Hook{&hook}
		if sameContent(stored, &other) {
			t.Errorf("ignored hook drift for events %v", events)
		}
	}
}

func TestStorageIdentityAndOwnership(t *testing.T) {
	c, api := testClient(t)
	ctx := context.Background()
	reviewApply(t, c, Request{Action: "install", Name: "site", Chart: demoChart()}, "add")
	req := Request{Action: "uninstall", Name: "site", Revision: 1, UID: "secret-1"}
	plan, err := c.Plan(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	api.owner = "other"
	api.mu.Unlock()
	if err = c.Execute(ctx, req, plan.Digest); !errors.Is(err, ErrScope) {
		t.Fatalf("deleted an object owned by another release: %v", err)
	}
	api.mu.Lock()
	api.owner = ""
	key := agenthelm.StorageObjectName("site", 1)
	secret := api.secrets[key]
	secret.UID = "replaced"
	api.secrets[key] = secret
	api.mu.Unlock()
	if err = c.Execute(ctx, req, plan.Digest); !errors.Is(err, ErrChanged) {
		t.Fatalf("accepted recreated release: %v", err)
	}
	api.mu.Lock()
	secret.UID = "secret-1"
	secret.Labels["helm.kubecube.io/owner"] = "delivery"
	api.secrets[key] = secret
	api.mu.Unlock()
	item, err := c.Get(ctx, "site", 0)
	if err != nil || item.Owner != "delivery" {
		t.Fatalf("owner %q: %v", item.Owner, err)
	}
	if err = c.Execute(ctx, req, plan.Digest); !errors.Is(err, ErrChanged) {
		t.Fatalf("accepted managed release: %v", err)
	}
}

func TestSensitiveValuesAndManifest(t *testing.T) {
	c, _ := testClient(t)
	objects, err := c.objects(`apiVersion: v1
kind: Secret
metadata:
  name: data
  annotations:
    kubectl.kubernetes.io/last-applied-configuration: private-manifest
data:
  plain: private-encoded
stringData:
  plain: private-clear
`, true)
	if err != nil || len(objects) != 1 {
		t.Fatalf("invalid secret fixture: %v", err)
	}
	masked, err := manifest(objects[0])
	if err != nil || strings.Contains(masked, "private-") || !strings.Contains(masked, agenthelm.RedactedValue) {
		t.Fatal("secret manifest not masked")
	}
	list, err := c.objects("apiVersion: v1\nkind: List\nitems:\n- kind: Secret\n  stringData: {plain: private-nested}\n", false)
	if err != nil || len(list) != 1 {
		t.Fatalf("invalid List fixture: %v", err)
	}
	if masked, err = manifest(list[0]); err != nil || strings.Contains(masked, "private-") {
		t.Fatal("embedded Secret not masked")
	}
	old := &release.Release{Chart: demoChart(), Config: map[string]interface{}{
		"env": []interface{}{map[string]interface{}{"name": "DB_PASSWORD", "value": "private-entry"}},
	}}
	input, err := effective(old)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Action: "update", Chart: old.Chart, Values: input}
	if _, err = valuesFor(req, old); !errors.Is(err, ErrInvalid) {
		t.Fatal("no-op update accepted")
	}
	input["color"] = "green"
	result, err := valuesFor(req, old)
	if err != nil || result["env"].([]interface{})[0].(map[string]interface{})["value"] != "private-entry" {
		t.Fatal("did not restore array")
	}
	input["env"].([]interface{})[0].(map[string]interface{})["name"] = "ANOTHER_PASSWORD"
	if _, err = valuesFor(req, old); !errors.Is(err, ErrInvalid) {
		t.Fatal("moved masked value into another field")
	}
}

func TestSelectedSourceAndManualOverrides(t *testing.T) {
	prev := map[string]interface{}{
		"color": "blue", "password": "private-old", "theme": "light",
		"service": map[string]interface{}{"host": "old.example", "token": "private-service"},
	}
	initial := Request{Action: "install", Chart: demoChart(), SourceValues: prev, Values: agenthelm.RedactValues(prev)}
	base, err := valuesFor(initial, nil)
	if err != nil || base["password"] != "private-old" || base["service"].(map[string]interface{})["token"] != "private-service" {
		t.Fatal("install did not resolve trusted source masks")
	}
	base["color"] = "red"
	base["password"] = "private-manual"
	old := &release.Release{Chart: initial.Chart, Config: base}
	next := map[string]interface{}{
		"color": "green", "password": "private-new", "theme": "dark",
		"service": map[string]interface{}{"host": "new.example", "token": "private-new-service"},
	}
	upgrade := Request{Action: "upgrade", Chart: demoChart(), PreviousValues: prev, SourceValues: next, Values: agenthelm.RedactValues(next)}
	delete(upgrade.Values, "color")
	result, err := valuesFor(upgrade, old)
	if err != nil || result["password"] != "private-manual" || result["theme"] != "dark" || result["color"] != "red" ||
		result["service"].(map[string]interface{})["token"] != "private-new-service" {
		t.Fatal("new source did not preserve manual overrides and refresh untouched defaults")
	}
	upgrade.Values["color"] = "green"
	upgrade.Values["password"] = "private-explicit"
	result, err = valuesFor(upgrade, old)
	if err != nil || result["password"] != "private-explicit" || result["color"] != "green" {
		t.Fatal("explicit edits ignored")
	}
}

func TestUpdateRequiresVerifiedDependencies(t *testing.T) {
	c, _ := testClient(t)
	ctx := context.Background()
	ch := demoChart()
	ch.Metadata.Dependencies = []*chart.Dependency{{Name: "child", Version: "1.0.0"}}
	child := demoChart()
	child.Metadata.Name = "child"
	child.Templates = nil
	ch.AddDependency(child)
	reviewApply(t, c, Request{Action: "install", Name: "site", Chart: ch}, "add")
	live, err := c.Get(ctx, "site", 0)
	if err != nil || !live.NeedsChart {
		t.Fatalf("missing child templates not reported: %v", err)
	}
	req := Request{Action: "update", Name: "site", Revision: live.Revision, UID: live.UID, Values: map[string]interface{}{"color": "yellow"}}
	if _, err = c.Plan(ctx, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("omitted dependency accepted: %v", err)
	}
	tampered, err := copyChart(ch)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Templates[0].Data = append(tampered.Templates[0].Data, []byte("# modified")...)
	req.Chart = tampered
	if _, err = c.Plan(ctx, req); !errors.Is(err, ErrChanged) {
		t.Fatalf("different chart accepted: %v", err)
	}
	req.Chart = ch
	reviewApply(t, c, req, "modify")
}
