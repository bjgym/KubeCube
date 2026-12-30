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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/kube"
	"helm.sh/helm/v3/pkg/kube/fake"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
)

// Exercise the actual Helm action and Secret driver against a small member
// API. The fake kube client skips discovery and waiting for real workloads.
type memberAPI struct {
	t       *testing.T
	mu      sync.Mutex
	secrets map[string]v1.Secret
	next    int
	dry     int
	deny    bool
	owner   string
}

func (m *memberAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	send := func(v interface{}) {
		if err := json.NewEncoder(w).Encode(v); err != nil {
			m.t.Error(err)
		}
	}
	fail := func(code int, reason metav1.StatusReason) {
		w.WriteHeader(code)
		send(metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: "Failure", Reason: reason, Code: int32(code)})
	}
	const prefix = "/api/v1/namespaces/shop/"
	if r.Header.Get("Impersonate-User") != "alice" || !strings.HasPrefix(r.URL.Path, prefix) {
		m.t.Errorf("unexpected identity or namespace %s %s", r.Header.Get("Impersonate-User"), r.URL.Path)
		fail(403, metav1.StatusReasonForbidden)
		return
	}
	resource, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, prefix), "/")
	if resource == "configmaps" {
		if r.Method == http.MethodGet {
			if m.owner == "" {
				fail(404, metav1.StatusReasonNotFound)
			} else {
				send(v1.ConfigMap{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"}, ObjectMeta: metav1.ObjectMeta{
					Namespace: "shop", Name: key, UID: "object-uid",
					Labels:      map[string]string{managedBy: "Helm"},
					Annotations: map[string]string{releaseName: m.owner, releaseNamespace: "shop"},
				}})
			}
			return
		}
		if r.Method == http.MethodDelete {
			var opts metav1.DeleteOptions
			if json.NewDecoder(r.Body).Decode(&opts) != nil || len(opts.DryRun) != 1 || opts.DryRun[0] != "All" {
				m.t.Error("unsafe deletion during dry run")
			}
		} else if r.URL.Query().Get("dryRun") != "All" {
			m.t.Error("unsafe mutation during dry run")
		}
		m.dry++
		if m.deny {
			fail(403, metav1.StatusReasonForbidden)
			return
		}
		if r.Method == http.MethodDelete {
			send(metav1.Status{Status: "Success"})
			return
		}
		if _, err := io.Copy(w, r.Body); err != nil {
			m.t.Error(err)
		}
		return
	}
	if resource != "secrets" {
		m.t.Errorf("unexpected resource %s", resource)
		fail(404, metav1.StatusReasonNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if key == "" {
			selector, err := labels.Parse(r.URL.Query().Get("labelSelector"))
			if err != nil {
				m.t.Error(err)
			}
			list := v1.SecretList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "SecretList"}}
			for _, row := range m.secrets {
				if selector.Matches(labels.Set(row.Labels)) {
					list.Items = append(list.Items, row)
				}
			}
			send(list)
			return
		}
		obj, ok := m.secrets[key]
		if !ok {
			fail(404, metav1.StatusReasonNotFound)
			return
		}
		send(obj)
	case http.MethodPost, http.MethodPut:
		var obj v1.Secret
		if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
			m.t.Errorf("unexpected secret encoding %s %v", r.Header.Get("Content-Type"), err)
			fail(400, metav1.StatusReasonBadRequest)
			return
		}
		obj.Namespace = "shop"
		obj.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}
		if existing, ok := m.secrets[obj.Name]; ok {
			if r.Method == http.MethodPost {
				fail(409, metav1.StatusReasonAlreadyExists)
				return
			}
			obj.UID = existing.UID
		} else {
			m.next++
			obj.UID = types.UID(fmt.Sprintf("secret-%d", m.next))
		}
		m.secrets[obj.Name] = obj
		send(obj)
	case http.MethodDelete:
		delete(m.secrets, key)
		send(metav1.Status{Status: "Success"})
	default:
		m.t.Errorf("unexpected method %s", r.Method)
		fail(400, metav1.StatusReasonBadRequest)
	}
}

func testClient(t *testing.T) (*Client, *memberAPI) {
	t.Helper()
	server := &memberAPI{t: t, secrets: map[string]v1.Secret{}}
	member := httptest.NewServer(server)
	t.Cleanup(member.Close)
	cfg := &rest.Config{Host: member.URL, Impersonate: rest.ImpersonationConfig{UserName: "alice"}, QPS: -1}
	c, err := New(cfg, "shop")
	if err != nil {
		t.Fatal(err)
	}
	c.cfg.Capabilities = chartutil.DefaultCapabilities.Copy()
	c.cfg.KubeClient = &fake.PrintingKubeClient{Out: io.Discard}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{v1.SchemeGroupVersion})
	mapper.Add(v1.SchemeGroupVersion.WithKind("ConfigMap"), meta.RESTScopeNamespace)
	mapper.Add(v1.SchemeGroupVersion.WithKind("Secret"), meta.RESTScopeNamespace)
	mapper.Add(v1.SchemeGroupVersion.WithKind("Namespace"), meta.RESTScopeRoot)
	c.mapper = mapper
	return c, server
}

func demoChart() *chart.Chart {
	return &chart.Chart{
		Metadata: &chart.Metadata{Name: "demo", Version: "1.0.0", APIVersion: "v2"},
		Values:   map[string]interface{}{"password": "private-default", "color": "blue", "theme": "light"},
		Templates: []*chart.File{{Name: "templates/demo.yaml", Data: []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}
  namespace: {{ .Release.Namespace }}
data:
  color: {{ .Values.color | quote }}
  password: {{ .Values.password | quote }}
  theme: {{ .Values.theme | quote }}
`)}},
	}
}

func reviewApply(t *testing.T, c *Client, req Request, verb string) Plan {
	t.Helper()
	ctx := context.Background()
	var created string
	req.CreatedUID = &created
	plan, err := c.Plan(ctx, req)
	if err != nil {
		t.Fatalf("plan %s: %v", req.Action, err)
	}
	if plan.Digest == "" || len(plan.Changes) != 1 || plan.Changes[0].Action != verb ||
		plan.Changes[0].APIVersion != "v1" || plan.Changes[0].Name != "site" || plan.Changes[0].Namespace != "shop" {
		t.Fatalf("wrong %s plan: %+v", req.Action, plan)
	}
	serialized, _ := json.Marshal(plan)
	if strings.Contains(string(serialized), "private-") {
		t.Fatal("credentials in plan")
	}
	if err = c.Execute(ctx, req, plan.Digest); err != nil {
		t.Fatalf("execute %s: %v", req.Action, err)
	}
	if req.Action == "uninstall" {
		if created != "" {
			t.Fatal("uninstall returned a new revision UID")
		}
	} else if expected := fmt.Sprintf("secret-%d", req.Revision+1); created != expected {
		t.Fatalf("unexpected pending Secret UID %q, want %q", created, expected)
	}
	return plan
}

func TestReleaseLifecycle(t *testing.T) {
	c, api := testClient(t)
	ctx := context.Background()
	req := Request{Action: "install", Name: "site", Chart: demoChart(), Values: map[string]interface{}{"password": "private-user"}}
	reviewApply(t, c, req, "add")
	api.mu.Lock()
	api.owner = "site"
	api.mu.Unlock()
	all, err := c.List(ctx)
	if err != nil || len(all) != 1 || all[0].UID != "secret-1" || all[0].Status != "deployed" || all[0].Chart != "demo" {
		t.Fatalf("list %+v: %v", all, err)
	}
	first, err := c.Get(ctx, "site", 0)
	if err != nil || first.Revision != 1 || first.UID != all[0].UID || first.Values["password"] != agenthelm.RedactedValue || len(first.Resources) != 1 {
		t.Fatalf("get %+v: %v", first, err)
	}
	raw, _ := json.Marshal(first)
	if strings.Contains(string(raw), "private-") || !strings.Contains(first.Resources[0].Manifest, agenthelm.RedactedValue) {
		t.Fatal("release, defaults or manifest not redacted")
	}
	first.Values["color"] = "red"
	req = Request{Action: "update", Name: first.Name, Revision: first.Revision, UID: first.UID, Values: first.Values}
	reviewApply(t, c, req, "modify")
	if _, err = c.Plan(ctx, req); !errors.Is(err, ErrChanged) {
		t.Fatalf("accepted stale revision: %v", err)
	}
	actual, err := c.load(first.Name, 0)
	if err != nil || actual.Config["password"] != "private-user" || actual.Config["color"] != "red" || actual.Version != 2 {
		t.Fatalf("incorrect merged config: %v", err)
	}
	next := demoChart()
	next.Metadata.Version = "2.0.0"
	next.Values["theme"] = "dark"
	req = Request{Action: "upgrade", Name: "site", UID: "secret-2", Revision: 2, Chart: next}
	upgraded := reviewApply(t, c, req, "modify")
	if upgraded.After["theme"] != "dark" || upgraded.After["color"] != "red" || upgraded.Version != "2.0.0" {
		t.Fatal("stale chart defaults on upgrade")
	}
	req = Request{Action: "rollback", Name: "site", Revision: 3, UID: "secret-3", TargetRevision: 1}
	rolled := reviewApply(t, c, req, "modify")
	if rolled.After["color"] != "blue" || rolled.Version != "1.0.0" {
		t.Fatal("rollback to wrong chart")
	}
	history, err := c.History(ctx, "site")
	if err != nil || len(history) != 4 || history[0].UID != "secret-4" || history[3].UID != "secret-1" || history[3].Status != "superseded" {
		t.Fatalf("history %+v, error %v", history, err)
	}
	reviewApply(t, c, Request{Action: "uninstall", Name: "site", Revision: 4, UID: "secret-4"}, "delete")
	if _, err = c.Get(ctx, "site", 0); !errors.Is(err, agenthelm.ErrReleaseNotFound) {
		t.Fatalf("unexpected lookup: %v", err)
	}
}

// The normal Helm builder exercises discovery, strict OpenAPI validation,
// namespace defaults, live conflict checks and real object creation. Run it
// against HTTP to catch errors that a printing kube client would hide.
func TestMemberRESTDiscoveryAndApply(t *testing.T) {
	api := &memberAPI{t: t, secrets: map[string]v1.Secret{}}
	writes := 0
	member := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Impersonate-User") != "alice" {
			t.Errorf("missing user on %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		var data string
		switch r.URL.Path {
		case "/version":
			data = `{"major":"1","minor":"26","gitVersion":"v1.26.0"}`
		case "/api":
			data = `{"kind":"APIVersions","versions":["v1"]}`
		case "/apis":
			data = `{"kind":"APIGroupList","groups":[]}`
		case "/api/v1":
			data = `{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"configmaps","namespaced":true,"kind":"ConfigMap","verbs":["get","create"]}]}`
		case "/openapi/v2":
			w.Header().Set("Content-Type", "application/octet-stream")
			data = ""
		case "/openapi/v3":
			data = `{"paths":{"api/v1":{"serverRelativeURL":"/openapi/v3/api/v1"}}}`
		case "/openapi/v3/api/v1":
			data = `{"openapi":"3.0.0","paths":{"/configmaps":{"patch":{"x-kubernetes-group-version-kind":{"group":"","version":"v1","kind":"ConfigMap"},"parameters":[{"name":"fieldValidation","in":"query"}]}}}}`
		default:
			if r.URL.Path == "/api/v1/namespaces/shop/configmaps" && r.Method == "POST" && r.URL.Query().Get("dryRun") == "" {
				api.mu.Lock()
				writes++
				api.owner = "site"
				api.mu.Unlock()
				if _, err := io.Copy(w, r.Body); err != nil {
					t.Error(err)
				}
				return
			}
			api.ServeHTTP(w, r)
			return
		}
		if _, err := io.WriteString(w, data); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(member.Close)
	c, err := New(&rest.Config{Host: member.URL, Impersonate: rest.ImpersonationConfig{UserName: "alice"}, QPS: -1}, "shop")
	if err != nil {
		t.Fatal(err)
	}
	ch := demoChart()
	ch.Templates[0].Data = []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: site}\n")
	reviewApply(t, c, Request{Action: "install", Name: "site", Chart: ch}, "add")
	api.mu.Lock()
	defer api.mu.Unlock()
	if writes != 1 || api.dry != 2 || len(api.secrets) != 1 {
		t.Fatalf("writes %d, dry runs %d, storage %d", writes, api.dry, len(api.secrets))
	}
}

type failedWorkload struct {
	kube.Interface
}

func (failedWorkload) Wait(kube.ResourceList, time.Duration) error {
	return errors.New("workloads did not become ready")
}

func TestPartialFailurePreservesCreatedUID(t *testing.T) {
	c, _ := testClient(t)
	c.cfg.KubeClient = failedWorkload{c.cfg.KubeClient}
	ctx := context.Background()
	var uid string
	req := Request{Action: "install", Name: "site", Chart: demoChart(), CreatedUID: &uid}
	plan, err := c.Plan(ctx, req)
	if err != nil || uid != "" {
		t.Fatalf("preview result %v uid %q", err, uid)
	}
	if err = c.Execute(ctx, req, plan.Digest); !errors.Is(err, ErrAction) {
		t.Fatalf("expected a failed deployment, got %v", err)
	}
	live, err := c.Get(ctx, "site", 0)
	if err != nil || live.Status != "failed" || uid == "" || uid != live.UID {
		t.Fatalf("untracked failed release: %v, %q, %q", err, uid, live.Status)
	}
	if err = c.Execute(ctx, req, plan.Digest); !errors.Is(err, ErrChanged) || uid != "" {
		t.Fatal("retained a stale UID after failed preflight")
	}
}
