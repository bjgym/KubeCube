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

package helm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kruntime "k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	hs "github.com/kubecube-io/kubecube/pkg/helmsource"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	wh "github.com/kubecube-io/kubecube/pkg/workspacehelm"
)

type testRuntime struct {
	live              wh.Release
	writes            int
	fail              error
	partial, replaced bool
}

func (m *testRuntime) List(context.Context) ([]wh.Release, error) {
	if m.live.Name == "" {
		return nil, nil
	}
	return []wh.Release{m.live}, nil
}
func (m *testRuntime) Get(_ context.Context, name string, rev int) (wh.Release, error) {
	if m.live.Name != name {
		return wh.Release{}, agenthelm.ErrReleaseNotFound
	}
	r := m.live
	if rev > 0 {
		r.Revision = rev
		r.UID = fmt.Sprintf("secret-%d", rev)
	}
	return r, nil
}
func (m *testRuntime) History(ctx context.Context, _ string) ([]wh.Release, error) {
	return m.List(ctx)
}
func (m *testRuntime) Plan(_ context.Context, r wh.Request) (wh.Plan, error) {
	if r.Action == "install" && (r.Chart == nil || r.Chart.Name() != "orders") {
		return wh.Plan{}, wh.ErrInvalid
	}
	return wh.Plan{Digest: "approved-content", Version: "1.0.0", After: agenthelm.RedactValues(r.Values)}, nil
}
func (m *testRuntime) Execute(_ context.Context, r wh.Request, digest string) error {
	if digest != "approved-content" {
		return wh.ErrChanged
	}
	if m.fail != nil {
		return m.fail
	}
	m.writes++
	if r.Action == "uninstall" {
		m.live = wh.Release{}
		return nil
	}
	*r.CreatedUID = fmt.Sprintf("secret-%d", r.Revision+1)
	m.live = wh.Release{Name: r.Name, Namespace: "shop-test", Status: "deployed", Chart: "orders", Version: "1.0.0", Revision: r.Revision + 1, UID: fmt.Sprintf("secret-%d", r.Revision+1), Manifest: "internal", Values: agenthelm.RedactValues(r.Values)}
	if m.partial {
		m.live.Status = "failed"
		return wh.ErrAction
	}
	if m.replaced {
		m.live.UID = "somebody-else"
	}
	return nil
}

type fixture struct {
	t                 *testing.T
	engine            *gin.Engine
	store             store
	runtime           *testRuntime
	actor, scope, uid string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	scheme := kruntime.NewScheme()
	for _, fn := range []func(*kruntime.Scheme) error{tenantv1.AddToScheme, appv1.AddToScheme, corev1.AddToScheme} {
		if err := fn(scheme); err != nil {
			t.Fatal(err)
		}
	}
	project := &tenantv1.Project{ObjectMeta: metav1.ObjectMeta{Name: "shop", UID: "verified", Labels: map[string]string{constants.TenantLabel: "retail"}}}
	cli := fake.NewClientBuilder().WithScheme(scheme).WithObjects(project).Build()
	gin.SetMode(gin.TestMode)
	f := &fixture{t: t, engine: gin.New(), store: store{cli, "kubecube-system"}, runtime: &testRuntime{}, actor: "admin", scope: "scope", uid: "verified"}
	f.engine.Use(func(c *gin.Context) { c.Set(constants.UserName, f.actor); c.Next() })
	register(f.engine, func(c *gin.Context, admin bool) (*session, error) {
		if admin && f.actor != "admin" {
			return nil, denied()
		}
		s := &session{Context: c, ctx: c.Request.Context(), user: f.actor, store: f.store, runtime: f.runtime, rights: permissions{Admin: f.actor == "admin", Approve: f.actor == "admin" || f.actor == "reviewer", Write: f.actor == "admin" || f.actor == "writer", Values: f.actor != "guest"}}
		if !admin {
			s.cluster, s.namespace, s.scope, s.project, s.projectUID, s.tenant = "east", "shop-test", f.scope, "shop", f.uid, "retail"
		}
		return s, nil
	})
	return f
}
func (f *fixture) request(method, path string, input interface{}, status int) []byte {
	f.t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequest(method, constants.ApiPathRoot+"/helm"+path, bytes.NewReader(body))
	resp := httptest.NewRecorder()
	f.engine.ServeHTTP(resp, req)
	if resp.Code != status {
		f.t.Fatalf("%s %s got %d, want %d: %s", method, path, resp.Code, status, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), "do-not-echo") {
		f.t.Fatalf("private data in %s", path)
	}
	return resp.Body.Bytes()
}
func (f *fixture) post(path string, input interface{}, status string) change {
	f.t.Helper()
	raw := f.request("POST", path, input, 200)
	var c change
	if err := json.Unmarshal(raw, &c); err != nil || c.Status != status || c.ID == "" {
		f.t.Fatalf("expected %s: %s", status, raw)
	}
	return c
}
func (f *fixture) importRepo() hs.Selection {
	f.t.Helper()
	file, err := chartutil.Save(&chart.Chart{Metadata: &chart.Metadata{Name: "orders", Version: "1.0.0", APIVersion: "v2"}, Raw: []*chart.File{{Name: "values.yaml", Data: []byte("replicaCount: 1\npassword: do-not-echo\n")}}}, f.t.TempDir())
	if err != nil {
		f.t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		f.t.Fatal(err)
	}
	input := gin.H{"name": "local", "type": "offline", "enabled": true, "projects": []string{"shop"}, "data": data, "digest": "bad"}
	f.request("PUT", "/admin/repositories/local", input, 400)
	delete(input, "digest")
	f.request("POST", "/admin/repositories/test", input, 200)
	f.request("PUT", "/admin/repositories/local", input, 200)
	f.request("PUT", "/admin/repositories/local", input, 409)
	f.request("POST", "/catalog", hs.Selection{Repo: "local"}, 200)
	raw := f.request("POST", "/resolve", hs.Selection{Repo: "local", Chart: "orders", Version: "1.0.0"}, 200)
	var got struct{ Selection hs.Selection }
	if err = json.Unmarshal(raw, &got); err != nil || !strings.HasPrefix(got.Selection.Digest, "sha256:") {
		f.t.Fatalf("missing artifact: %s", raw)
	}
	return got.Selection
}
func (f *fixture) submit(c change, want string) change {
	f.t.Helper()
	return f.post("/changes/"+c.ID+"/submit", decision{Digest: c.Plan.Digest, Confirm: c.Name}, want)
}
func TestApprovalAndLifecycle(t *testing.T) {
	f := setup(t)
	source := f.importRepo()
	f.request("PUT", "/admin/policy", policy{ProtectedNamespaces: []string{"shop-*"}}, 200)
	install := operation{Action: "install", Name: "orders", Source: &source, Values: map[string]interface{}{"password": "do-not-echo"}}
	p := f.post("/preview", install, "preview")
	key := "/changes/" + p.ID
	f.request("POST", key+"/submit", decision{Digest: "tampered"}, 409)
	f.submit(p, "pending")
	f.request("POST", "/preview", install, 409)
	f.request("POST", key+"/approve", decision{}, 403)
	f.actor = "reviewer"
	f.request("POST", key+"/reject", decision{}, 400)
	f.post(key+"/approve", decision{Comment: "ok"}, "approved")
	f.request("POST", key+"/execute", decision{}, 403)
	if f.runtime.writes != 0 {
		t.Fatal("approval mutated release")
	}
	f.actor = "writer"
	f.post(key+"/execute", decision{}, "succeeded")
	f.request("POST", key+"/execute", decision{}, 409)
	if f.runtime.writes != 1 {
		t.Fatal("repeated execution")
	}
	f.scope = "different-project"
	f.request("GET", key, nil, 404)
	f.scope = "scope"
	f.actor = "guest"
	f.request("GET", "/admin/repositories", nil, 403)
	f.request("POST", "/preview", install, 403)
	if body := string(f.request("GET", "/releases/orders", nil, 200)); strings.Contains(body, "internal") || strings.Contains(body, "values") {
		t.Fatalf("guest received protected fields: %s", body)
	}
	f.actor = "admin"
	f.request("PUT", "/admin/policy", policy{ProtectedNamespaces: []string{}}, 200)
	f.request("PUT", "/admin/repositories/local", gin.H{"name": "local", "type": "offline", "enabled": false, "projects": []string{}}, 200)
	f.request("DELETE", "/admin/repositories/local", nil, 409)
	f.request("POST", "/preview", install, 403)
	p = f.post("/preview", operation{Name: "orders", Action: "update", UID: "secret-1", Revision: 1, Values: map[string]interface{}{"replicaCount": 2}}, "preview")
	f.submit(p, "succeeded")
	p = f.post("/preview", operation{Name: "orders", Action: "rollback", UID: "secret-2", Revision: 2, TargetRevision: 1}, "preview")
	if p.Source == nil || p.Source.Digest != source.Digest {
		t.Fatal("historical source lost")
	}
	f.submit(p, "succeeded")
	p = f.post("/preview", operation{Name: "orders", Action: "uninstall", UID: "secret-3", Revision: 3}, "preview")
	key = "/changes/" + p.ID
	f.request("POST", key+"/submit", decision{Digest: p.Plan.Digest, Confirm: "other"}, 400)
	f.submit(p, "pending")
	f.actor = "reviewer"
	f.post(key+"/approve", decision{}, "approved")
	f.actor = "admin"
	f.post(key+"/execute", decision{}, "succeeded")
	f.request("DELETE", "/admin/repositories/local", nil, 200)
	if f.runtime.live.Name != "" {
		t.Fatal("release not uninstalled")
	}
}
func TestGrantRevocationAndIdentity(t *testing.T) {
	f := setup(t)
	source := f.importRepo()
	f.uid = "recreated"
	f.request("POST", "/resolve", source, 403)
	f.uid = "verified"
	f.request("PUT", "/admin/policy", policy{RequireApproval: true, ProtectedNamespaces: []string{}}, 200)
	f.actor = "writer"
	op := operation{Action: "install", Name: "orders", Source: &source}
	c := f.submit(f.post("/preview", op, "preview"), "pending")
	f.actor = "admin"
	f.post("/changes/"+c.ID+"/reject", decision{Comment: "revise"}, "rejected")
	f.actor = "writer"
	c = f.submit(f.post("/preview", op, "preview"), "pending")
	f.actor = "admin"
	f.post("/changes/"+c.ID+"/approve", decision{}, "approved")
	f.request("PUT", "/admin/repositories/local", gin.H{"name": "local", "type": "offline", "enabled": true, "projects": []string{}}, 200)
	f.post("/changes/"+c.ID+"/execute", decision{}, "stale")
	if f.runtime.writes != 0 {
		t.Fatal("executed without source grant")
	}
}
func TestAdoptionAndDrift(t *testing.T) {
	f := setup(t)
	f.runtime.live = wh.Release{Name: "web", Namespace: "shop-test", Revision: 4, UID: "original", Status: "deployed", Owner: "delivery"}
	body := gin.H{"uid": "original", "revision": 4, "manage": true}
	f.request("POST", "/releases/web/ownership", body, 403)
	f.runtime.live.Owner = ""
	f.request("POST", "/releases/web/ownership", body, 200)
	op := operation{Name: "web", Action: "update", UID: "original", Revision: 4}
	c := f.post("/preview", op, "preview")
	f.runtime.live.UID = "recreated"
	f.submit(c, "stale")
	f.request("POST", "/releases/web/ownership", body, 409)
	if f.runtime.writes != 0 {
		t.Fatal("mutated recreated release")
	}
	f.runtime.live.UID = "original"
	group := &appv1.ResourceGroup{ObjectMeta: metav1.ObjectMeta{Name: "group", Namespace: "shop-test"}, Spec: appv1.ResourceGroupSpec{Cluster: "east", HelmBindings: []appv1.HelmReleaseBinding{{Cluster: "east", Namespace: "shop-test", Name: "web"}}}}
	if err := f.store.Create(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	f.request("POST", "/preview", op, 403)
}
func TestSpaceOwnership(t *testing.T) {
	f := setup(t)
	s := session{ctx: context.Background(), store: f.store, project: "shop", tenant: "retail"}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop-test", Labels: ownership.SpaceLabels("retail", "shop")}}
	if err := s.verifySpace(ns); err != nil || s.projectUID != "verified" {
		t.Fatalf("owned namespace denied: %v", err)
	}
	ns.Labels = ownership.SpaceLabels("other", "shop")
	if s.verifySpace(ns) == nil {
		t.Fatal("wrong tenant accepted")
	}
	ns.Labels = ownership.SandboxLabels("retail", "shop")
	if s.verifySpace(ns) == nil {
		t.Fatal("sandbox accepted")
	}
}
func TestExecutionReadback(t *testing.T) {
	for _, test := range []struct {
		name, status, owner string
		partial, replaced   bool
		failure             error
	}{
		{"failed revision retained", "failed", "workspace", true, false, nil},
		{"concurrent replacement", "failed", "unmanaged", false, true, nil},
		{"content drift", "stale", "", false, false, wh.ErrChanged},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := setup(t)
			source := f.importRepo()
			f.runtime.partial, f.runtime.replaced, f.runtime.fail = test.partial, test.replaced, test.failure
			op := operation{Action: "install", Name: "orders", Source: &source}
			c := f.submit(f.post("/preview", op, "preview"), test.status)
			var saved record
			if _, err := f.store.load(context.Background(), "change", c.ID, &saved); err != nil || saved.Input.Name != "" {
				t.Fatalf("input not cleared: %v", err)
			}
			if test.owner != "" {
				var got releaseView
				if err := json.Unmarshal(f.request("GET", "/releases/orders", nil, 200), &got); err != nil || got.Owner != test.owner {
					t.Fatalf("unexpected owner %q: %v", got.Owner, err)
				}
			}
			var target track
			if _, err := f.store.load(context.Background(), "release", hash(f.scope, "orders"), &target); err != nil || target.Active != "" {
				t.Fatalf("release left locked: %v", err)
			}
		})
	}
}
func TestCredentialRequiresExplicitHost(t *testing.T) {
	f := setup(t)
	s := session{store: f.store, ctx: context.Background()}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "source-creds", Namespace: f.store.ns, Labels: map[string]string{"helm.kubecube.io/credential": "true"}, Annotations: map[string]string{"helm.kubecube.io/host": "git.example.com"}}, Data: map[string][]byte{"password": []byte("do-not-echo")}}
	if err := f.store.Create(s.ctx, secret); err != nil {
		t.Fatal(err)
	}
	repo := hs.Repository{Credential: secret.Name, URL: "https://unrelated.example.com/repo"}
	if _, err := s.auth(repo); err == nil {
		t.Fatal("owner mismatch allowed")
	}
	repo.URL = "https://git.example.com/repo"
	if a, err := s.auth(repo); err != nil || a.Password == "" {
		t.Fatal("expected scoped credential")
	}
}
