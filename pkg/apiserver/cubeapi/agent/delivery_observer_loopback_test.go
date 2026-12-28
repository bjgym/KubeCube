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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/ownership"
)

// Invoked only by deliveryview's opt-in two-process transport test. The
// remote end is a loopback AgentEnv handler backed by its real query store.
func TestDeliveryObserverLoopback(t *testing.T) {
	if os.Getenv("KUBECUBE_OBSERVER_CHILD") != "1" {
		t.Skip("run TestScopedQueries with KUBECUBE_OBSERVER_E2E=1 in the AgentEnv backend")
	}
	var f struct{ URL, Secret, Release, Hidden, Conflict, HiddenEvidence, TargetB, Env, V0, V1 string }
	if json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&f) != nil || !regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]+$`).MatchString(f.URL) || len(f.Secret) != 64 {
		t.Fatal("invalid loopback fixture")
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiry := metav1.NewTime(now.Add(time.Hour))
	session := &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "obs", Namespace: "project", UID: "observer"},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "obs"}, Mode: appv1.SessionModeReadOnly,
			Scope:        &appv1.SessionScope{Kind: appv1.SessionScopeKindProject, Ref: appv1.ScopeRef{Name: "shop", UID: "project-1"}},
			Capabilities: []appv1.SessionCapability{appv1.SessionCapabilityPipeline}},
		Status: appv1.AgentSessionStatus{Phase: appv1.SessionPhaseReady, TokenJTI: "session-jti", ExpiresAt: &expiry}}
	for _, tool := range mcp.DeliveryTools() {
		session.Spec.Tools = append(session.Spec.Tools, appv1.ToolName(tool.Name))
	}
	objects := []client.Object{session, &tenantv1.Project{ObjectMeta: metav1.ObjectMeta{Name: "shop", UID: "project-1"}}}
	var grants []*appv1.AgentPermission
	for _, ns := range []string{"space-a", "private-b"} {
		uid := "uid-" + ns
		group := &appv1.ResourceGroup{ObjectMeta: metav1.ObjectMeta{Name: "orders", Namespace: ns, UID: types.UID(uid)},
			Spec: appv1.ResourceGroupSpec{Cluster: "pivot"}, Status: appv1.ResourceGroupStatus{Phase: appv1.GroupPhaseReady}}
		g := &appv1.AgentPermission{ObjectMeta: metav1.ObjectMeta{Name: "read-" + ns, Namespace: session.Namespace, UID: types.UID("grant-" + ns), Generation: 1},
			Spec: appv1.AgentPermissionSpec{Source: appv1.PermissionSourceManual, Cluster: "pivot", SessionRef: &appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
				Effect: appv1.PermissionEffectAllow, Tools: session.Spec.Tools, Namespaces: []string{ns},
				Target: appv1.PermissionTarget{Objects: []appv1.TargetObject{{APIVersion: "app.kubecube.io/v1", Kind: "ResourceGroup", Namespace: ns, Name: group.Name, UID: uid}}}},
			Status: appv1.AgentPermissionStatus{Phase: appv1.PermissionPhaseActive, ObservedGeneration: 1}}
		grants = append(grants, g)
		objects = append(objects, group, g, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: ownership.SpaceLabels("tenant", "shop")}})
	}
	startPlatform(t, objects, nil)
	cli := mustPivotClient(t).Direct()
	var denied atomic.Bool
	withAuthorize(t, func(_ context.Context, cluster, user string, attr authorizer.Attributes) error {
		if denied.Load() || cluster != "pivot" || user != "obs" || attr.GetVerb() != "get" || attr.GetResource() != "resourcegroups" || attr.GetNamespace() != "space-a" && attr.GetNamespace() != "private-b" {
			return errors.New("not authorized")
		}
		return nil
	})
	const sessionKey = "synthetic-session-key"
	t.Setenv("MCP_TOKEN_SECRET", sessionKey)
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", f.Secret)
	t.Setenv("AGENTENV_MCP_INTERNAL_URL", f.URL+"/mcp/internal/environment")
	router := gin.New()
	AddAgentApisTo(router.Group(agentapi.Prefix, agentmw.AgentAuth(GroupObjects, GroupOfSession)))
	cube := httptest.NewTLSServer(router)
	defer cube.Close()
	entry := httptest.NewTLSServer(&mcp.Server{SessionFrom: (mcp.Verifier{Secret: sessionKey}).Session, Handler: mcp.Platform{BaseURL: cube.URL, Client: cube.Client(), Routes: mcp.RoutesFor()}})
	defer entry.Close()
	claims, err := mcp.SessionClaimsOf(session, session.Status.TokenJTI, now)
	must(err)
	token, err := mcp.SignSession(sessionKey, claims)
	must(err)
	client := entry.Client()
	client.Timeout = 5 * time.Second
	type row = map[string]any
	restricted := false
	request := func(name string, args row, want int) row {
		t.Helper()
		msg := row{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
		if name != "" {
			msg["method"] = "tools/call"
			msg["params"] = row{"name": name, "arguments": args}
		}
		raw, err := json.Marshal(msg)
		must(err)
		req, err := http.NewRequest(http.MethodPost, entry.URL+"/mcp", bytes.NewReader(raw))
		must(err)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		must(err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		must(err)
		if res.StatusCode != want {
			t.Fatalf("%s: HTTP %d, want %d", name, res.StatusCode, want)
		}
		forbidden := []string{"private-value", "kcdelg1", f.Secret, token}
		if restricted {
			forbidden = append(forbidden, "private-b", f.Hidden, f.HiddenEvidence, f.TargetB, "gate_failed")
		}
		for _, s := range forbidden {
			if strings.Contains(string(body), s) {
				t.Fatalf("%s leaked restricted data", name)
			}
		}
		if want != 200 {
			return nil
		}
		var response struct {
			Result row
			Error  *struct{ Code int }
		}
		must(json.Unmarshal(body, &response))
		if response.Error != nil || response.Result["isError"] == true {
			return row{"denied": true}
		}
		if name == "" {
			return response.Result
		}
		var result row
		must(json.Unmarshal([]byte(response.Result["content"].([]any)[0].(row)["text"].(string)), &result))
		return result
	}
	read := func(name string, args row) row {
		t.Helper()
		result := request(name, args, 200)
		if result["denied"] != nil {
			t.Fatalf("valid read refused: %s", name)
		}
		return result
	}
	contains := func(result row, markers ...string) {
		t.Helper()
		data, err := json.Marshal(result)
		must(err)
		for _, m := range markers {
			if !bytes.Contains(data, []byte(m)) {
				t.Fatalf("missing projected field %s", m)
			}
		}
	}
	release := row{"release_id": f.Release}
	evidence := func(id string) row { return row{"release_id": f.Release, "evidence_id": id} }
	tools := read("", nil)["tools"].([]any)
	if len(tools) != 7 {
		t.Fatalf("catalogue length %d", len(tools))
	}
	for _, tool := range tools {
		if !appv1.IsDeliveryTool(appv1.ToolName(tool.(row)["name"].(string))) {
			t.Fatal("unexpected tool")
		}
	}
	full := read("release_get", release)
	if full["partial_view"] != false || full["status"] != "Paused" || len(full["targets"].([]any)) != 2 {
		t.Fatal("missing complete release view")
	}
	if read("release_list", row{"sort": "asc"})["total"] != float64(3) {
		t.Fatal("full list count")
	}
	contains(read("release_checks", release), "missing_evidence", "insufficient_samples", "expired", "historical_l3", "unknown")
	contains(read("release_evidence_get", evidence(f.HiddenEvidence)), f.HiddenEvidence)
	must(cli.Delete(ctx, grants[1]))
	restricted = true
	partial := read("release_get", release)
	if partial["partial_view"] != true || partial["status"] != nil || partial["wave"] != nil || len(partial["targets"].([]any)) != 1 {
		t.Fatal("partial view revealed global state")
	}
	request("release_get", row{"release_id": f.Hidden}, 403)
	request("release_evidence_get", evidence(f.HiddenEvidence), 403)
	request("release_evidence_get", evidence("missing"), 403)
	contains(read("env_verify_summary", row{"env_id": "preview"}), "qa-run", "desired_digest", "unknown")
	contains(read("env_verify_summary", row{"env_id": f.Env}), "web", "generation", "42")
	contains(read("release_diff", release), "config_diff", f.V0, f.V1)
	contains(read("release_checks", release), "insufficient_samples", "expired", "historical_l3", "unknown")
	contains(read("release_evidence_get", evidence(f.Conflict)), "409", "spec.replicas")
	contains(read("release_evidence_get", evidence("qa")), "authenticated_artifact_api", "e2e_evidence")
	page := read("release_list", row{"limit": 1})
	if page["total"] != float64(2) || page["next_cursor"] == nil {
		t.Fatal("scope pagination")
	}
	next := row{"limit": 1, "cursor": page["next_cursor"]}
	if second := read("release_list", next); len(second["items"].([]any)) != 1 || second["next_cursor"] != nil {
		t.Fatal("missing second page")
	}
	if read("release_list", row{"status": "Paused"})["total"] != float64(0) {
		t.Fatal("hidden status filter disclosed release")
	}
	timeline := row{"release_id": f.Release, "limit": 1}
	seen := map[string]bool{}
	for {
		p := read("release_timeline", timeline)
		item := p["items"].([]any)[0].(row)
		id := item["event_id"].(string)
		if seen[id] || item["actor"] == nil {
			t.Fatal("duplicate or unattributed event")
		}
		seen[id] = true
		if p["next_cursor"] == nil {
			if p["total"] != float64(len(seen)) || !seen[f.Conflict] {
				t.Fatal("incomplete timeline")
			}
			break
		}
		timeline["cursor"] = p["next_cursor"]
	}
	for _, name := range []string{"propose_change", "request_permission", "helm_upgrade", "env_reset", "shell_exec", "file_read", "browser_click", "verification_start", "resource_apply", "release_rollback"} {
		if request(name, row{}, 200)["denied"] != true {
			t.Fatalf("allowed foreign tool %s", name)
		}
	}
	if request("release_evidence_get", row{"url": "https://invalid.example"}, 200)["denied"] != true {
		t.Fatal("accepted URL")
	}
	denied.Store(true)
	request("release_get", release, 403)
	denied.Store(false)
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", "different-internal-key")
	if request("release_list", row{}, 200)["denied"] != true {
		t.Fatal("accepted wrong signing key")
	}
	t.Setenv("KUBECUBE_MCP_ENVIRONMENT_SECRET", f.Secret)
	must(cli.Delete(ctx, grants[0]))
	if len(read("", nil)["tools"].([]any)) != 0 {
		t.Fatal("empty session still has tools")
	}
	request("release_list", next, 403)
	request("release_timeline", timeline, 403)
	request("release_evidence_get", evidence("qa"), 403)
	must(cli.Delete(ctx, session))
	request("", nil, 401)
	request("release_list", next, 401)
	request("release_evidence_get", evidence("qa"), 401)
	t.Logf("complete and partial views, %d visible events, scoped evidence and withdrawal verified", len(seen))
}
