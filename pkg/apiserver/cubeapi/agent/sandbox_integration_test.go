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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	admissionv1 "k8s.io/api/admission/v1"
	apps "k8s.io/api/apps/v1"
	batch "k8s.io/api/batch/v1"
	core "k8s.io/api/core/v1"
	network "k8s.io/api/networking/v1"
	rbac "k8s.io/api/rbac/v1"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	app "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/agentsession"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/changerequest"
	webhook "github.com/kubecube-io/kubecube/pkg/ctrlmgr/webhooks/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	clusterclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// This test uses only an explicitly supplied disposable local API server. It has
// no scheduler or kubelet, so the fixture supplies Job controller completion.
func TestReplicaPromotionOnAPIServer(t *testing.T) {
	config := os.Getenv("KC_SANDBOX_TEST_CONFIG")
	if config == "" {
		t.Skip("requires the isolated sandbox API server")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("MCP_SANDBOX_ISOLATED_CLUSTERS", testCluster)
	cfg, err := clientcmd.BuildConfigFromFlags("", config)
	check(err)
	if cfg.Host != "https://127.0.0.1:26443" {
		t.Fatal("expected the isolated test API server")
	}
	cfg.QPS = 200
	cfg.Burst = 400
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cli, err := clusterclient.NewClientFor(ctx, cfg)
	check(err)
	startPlatform(t, nil, nil)
	for _, name := range []string{constants.LocalCluster, testCluster} {
		check(multicluster.Interface().Del(name))
		check(multicluster.Interface().Add(name, &multicluster.InternalCluster{Client: cli, Config: cfg}))
	}
	defer startPlatform(t, nil, nil)
	db := cli.Direct()
	admit := func(kind webhook.Kind, obj client.Object, want bool) {
		t.Helper()
		raw, err := json.Marshal(obj)
		check(err)
		response := webhook.New(kind, db, admission.NewDecoder(db.Scheme())).Handle(ctx, admission.Request{
			AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Create, Namespace: obj.GetNamespace(), Object: runtime.RawExtension{Raw: raw}},
		})
		if response.Allowed != want {
			t.Fatalf("admitting %s: %+v", kind, response.Result)
		}
	}
	create := func(o client.Object) { t.Helper(); check(db.Create(ctx, o)) }
	ns := &core.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "sandbox-integration-", Labels: ownership.SpaceLabels("test-tenant", "test-project")}}
	create(ns)
	defer db.Delete(ctx, ns)
	g := prodGroup()
	g.Namespace = ns.Name
	g.UID = ""
	create(g)
	g.Status.Environment = app.EnvironmentProd
	g.Status.Phase = app.GroupPhaseReady
	g.Status.GroupUID = string(g.UID)
	check(db.Status().Update(ctx, g))
	s := sandboxSession()
	s.UID = ""
	s.Name = ns.Name
	s.Namespace = ns.Name
	s.Spec.GroupRef.Namespace = ns.Name
	s.Spec.GroupRef.UID = string(g.UID)
	scope := canonicalResourceGroupScope(g)
	s.Spec.Scope = &scope
	original := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "orders", Labels: map[string]string{resourcegroup.Label: string(g.UID)}}, Data: map[string]string{"TIMEOUT": "15", "PASSWORD": "excluded", "API_URL": "https://example.invalid"}}
	create(original)
	t.Setenv("MCP_SANDBOX_ALLOWED_REGISTRIES", "registry.test")
	meta := metav1.ObjectMeta{Name: "orders-api", Namespace: ns.Name, Labels: map[string]string{resourcegroup.Label: string(g.UID)}}
	labels := map[string]string{"app": "orders-api"}
	svc := &core.Service{ObjectMeta: meta, Spec: core.ServiceSpec{Selector: labels, Ports: []core.ServicePort{{Port: 8080}}}}
	create(svc)
	deploy := &apps.Deployment{ObjectMeta: meta, Spec: apps.DeploymentSpec{
		Replicas: int32Ptr(4), Selector: &metav1.LabelSelector{MatchLabels: labels},
		Template: core.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: core.PodSpec{
			ServiceAccountName: "production",
			Containers: []core.Container{{Name: "main", Image: "registry.test/orders:v1", Env: []core.EnvVar{
				{Name: "TIMEOUT", ValueFrom: &core.EnvVarSource{ConfigMapKeyRef: &core.ConfigMapKeySelector{LocalObjectReference: core.LocalObjectReference{Name: "orders"}, Key: "TIMEOUT"}}},
				{Name: "PAYMENT_URL", Value: "https://example.invalid"},
			}}},
		}},
	}}
	create(deploy)
	human := newManualRouter()
	const sessionsPath = "/api/v1/cube/agentsessions"
	sessionPath := sessionsPath + "/" + ns.Name + "/" + s.Name + "?cluster=" + testCluster
	ui := func(method, path string, body any, want int) []byte {
		t.Helper()
		rec := perform(human, method, path, testUser, bodyOf(t, body))
		if rec.Code != want {
			t.Fatalf("session %s %s: %d want %d %s", method, path, rec.Code, want, rec.Body.String())
		}
		return rec.Body.Bytes()
	}
	input := map[string]any{"metadata": map[string]string{"name": s.Name}, "spec": s.Spec, "replicaUIDs": []string{string(deploy.UID), string(svc.UID)}}
	preview := ui(http.MethodPost, sessionsPath+"/preview", input, 200)
	if !strings.Contains(string(preview), string(original.UID)) || strings.Contains(string(preview), "excluded") {
		t.Fatalf("unsafe or missing preview: %s", preview)
	}
	ui(http.MethodPost, sessionsPath, input, 202)
	s = &app.AgentSession{}
	check(db.Get(ctx, clientKey(ns.Name, ns.Name), s))
	admit(webhook.KindAgentSession, s, true)
	invalid := s.DeepCopy()
	invalid.Spec.Tools = append(invalid.Spec.Tools, app.ToolResourceApply)
	admit(webhook.KindAgentSession, invalid, false)
	if !strings.Contains(s.Annotations[sandbox.ReplicaSelection], string(deploy.UID)) {
		t.Fatal("selection not persisted")
	}
	controller := &agentsession.Reconciler{Client: db, Sandbox: agentsession.NewSandboxCluster()}
	reconcile := func() {
		t.Helper()
		_, err := controller.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(s)})
		check(err)
	}
	for i := 0; i < 6 && s.Status.Phase != app.SessionPhaseReady; i++ {
		reconcile()
		check(db.Get(ctx, client.ObjectKeyFromObject(s), s))
	}
	if s.Status.Phase != app.SessionPhaseReady || s.Status.ExpiresAt == nil || !s.Status.ExpiresAt.Equal(s.Status.SandboxExpiresAt) {
		t.Fatalf("not ready: %+v", s.Status)
	}
	sn := &core.Namespace{}
	check(db.Get(ctx, client.ObjectKey{Name: s.Status.SandboxNamespace}, sn))
	if sn.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		t.Fatal("isolation missing")
	}
	copyDeploy := &apps.Deployment{}
	check(db.Get(ctx, clientKey(sn.Name, deploy.Name), copyDeploy))
	pod := copyDeploy.Spec.Template.Spec
	if *copyDeploy.Spec.Replicas != 1 || pod.ServiceAccountName == "production" || pod.Containers[0].Env[1].Value != "" || pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Fatal("unsafe workload replica")
	}
	copyService := &core.Service{}
	check(db.Get(ctx, clientKey(sn.Name, svc.Name), copyService))
	if copyService.Spec.ClusterIP == svc.Spec.ClusterIP {
		t.Fatal("production address in copy")
	}
	s.Status.TokenJTI = "local-test-jti"
	check(db.Status().Update(ctx, s))
	replica := &core.ConfigMap{}
	check(db.Get(ctx, clientKey(sn.Name, "orders"), replica))
	if len(replica.Data) != 1 || replica.Data["TIMEOUT"] != "15" {
		t.Fatalf("unsafe replica: %v", replica.Data)
	}
	create(&app.AgentPermission{ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: ns.Name}, Spec: app.AgentPermissionSpec{GroupRef: &s.Spec.GroupRef, Source: app.PermissionSourceBaseline, Cluster: testCluster, Effect: app.PermissionEffectAllow, Tools: []app.ToolName{app.ToolGetResource, app.ToolListResources}, Operations: []app.PermissionOperation{app.OperationGet, app.OperationList}}})
	router := gin.New()
	AddAgentApisTo(router.Group(agentapi.Prefix, agentmw.AgentAuth(GroupObjects, GroupOfSession)))
	secret := strings.Repeat("local-only", 5)
	t.Setenv("MCP_TOKEN_SECRET", secret)
	claims, err := mcp.SessionClaimsOf(s, s.Status.TokenJTI, time.Now())
	check(err)
	token, err := mcp.SignSession(secret, claims)
	check(err)
	send := func(method, path string, body any, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(string(bodyOf(t, body))))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		t.Log(method, path, rec.Code)
		if rec.Code != want {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		return rec.Body.Bytes()
	}
	sourcePath := agentapi.Prefix + "/resources/" + ns.Name + "/ConfigMap/orders?apiVersion=v1"
	send(http.MethodGet, sourcePath, nil, 403)
	patchSelection := func(resources []app.TargetObject) {
		t.Helper()
		ui(http.MethodPatch, sessionPath, map[string]any{"spec": map[string]any{"selection": map[string]any{"mode": "Explicit", "resources": resources}}}, 200)
		check(db.Get(ctx, client.ObjectKeyFromObject(s), s))
	}
	patchSelection([]app.TargetObject{{APIVersion: "v1", Kind: "ConfigMap", Name: original.Name, Namespace: ns.Name, UID: string(original.UID)}})
	content := send(http.MethodGet, sourcePath, nil, 200)
	if strings.Contains(string(content), "excluded") {
		t.Fatal("disclosed sensitive configuration")
	}
	send(http.MethodPost, sourcePath, nil, 403)
	send(http.MethodDelete, sourcePath, nil, 403)
	send(http.MethodPost, agentapi.PermissionRequests(), nil, 403)
	patchSelection([]app.TargetObject{})
	send(http.MethodGet, sourcePath, nil, 403)
	// A same-name replacement must not inherit an explicit external grant.
	patchSelection([]app.TargetObject{{APIVersion: "v1", Kind: "Service", Name: svc.Name, Namespace: ns.Name, UID: string(svc.UID)}})
	svcPath := agentapi.Prefix + "/resources/" + ns.Name + "/Service/" + svc.Name + "?apiVersion=v1"
	send(http.MethodGet, svcPath, nil, 200)
	check(db.Delete(ctx, svc))
	create(&core.Service{ObjectMeta: meta, Spec: core.ServiceSpec{Selector: labels, Ports: []core.ServicePort{{Port: 8080}}}})
	send(http.MethodGet, svcPath, nil, 403)
	patchSelection([]app.TargetObject{})
	ui(http.MethodPatch, sessionPath, map[string]any{"spec": map[string]any{"sandbox": map[string]any{"enabled": false}}}, 409)
	send(http.MethodGet, sourcePath, nil, 403)

	call := func(path string, body any, want int) []byte {
		t.Helper()
		return send(http.MethodPost, path, body, want)
	}
	if !strings.Contains(string(call(agentapi.ValidateChange(), map[string]any{}, 200)), "orders-api") {
		t.Fatal("replica inspection unavailable")
	}
	call(agentapi.ValidateChange(), map[string]any{"pod": "missing", "uid": "absent"}, 409)
	manifest := fmt.Sprintf("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: orders\n  namespace: %s\ndata:\n  TIMEOUT: '30'", sn.Name)
	extra := strings.Replace(manifest, "name: orders", "name: orders-extra", 1)
	temp := strings.Replace(manifest, "name: orders", "name: tmp-orders", 1)
	call(agentapi.ChangeSets(), map[string]any{"manifests": []string{manifest, extra, temp}}, 200)
	tempCM := &core.ConfigMap{}
	check(db.Get(ctx, clientKey(sn.Name, "tmp-orders"), tempCM))
	call(agentapi.ChangeSets(), map[string]any{"remove": "ConfigMap/tmp-orders", "uid": tempCM.UID}, 200)
	if !apierrors.IsNotFound(db.Get(ctx, clientKey(sn.Name, "tmp-orders"), tempCM)) {
		t.Fatal("temporary object not removed")
	}

	reconcile()
	check(db.Get(ctx, client.ObjectKeyFromObject(s), s))
	check(db.Get(ctx, clientKey(sn.Name, "orders"), replica))
	if replica.Data["TIMEOUT"] != "30" {
		t.Fatal("reconcile overwrote experiment")
	}
	copyDeploy.Spec.Template.Spec.Containers[0].Image = "registry.test/orders:v2"
	check(db.Update(ctx, copyDeploy))
	keys := []string{"ConfigMap/orders", "ConfigMap/orders-extra", "Deployment/orders-api"}
	selection := map[string]any{"selection": keys}
	call(agentapi.ValidateChange(), selection, 409)
	call(agentapi.ChangeRequests(), map[string]any{"summary": "unverified", "changeSet": "unverified", "idempotencyKey": "blocked"}, 409)
	call(agentapi.ChangeSets(), map[string]any{"manifests": []string{strings.Replace(manifest, sn.Name, ns.Name, 1)}}, 403)

	consolePath := "/api/v1/cube/agentsessions/" + ns.Name + "/" + s.Name + "/sandbox"
	console := func(method, action string) {
		t.Helper()
		rec := perform(human, method, consolePath+action+"?cluster="+testCluster, testUser, nil)
		if rec.Code != 200 {
			t.Fatalf("console %s: %d %s", action, rec.Code, rec.Body.String())
		}
	}
	console(http.MethodGet, "")
	console(http.MethodPost, "/takeover")
	call(agentapi.ChangeSets(), map[string]any{"manifests": []string{manifest}}, 409)
	console(http.MethodPost, "/release")

	validate := func(id string) string {
		var receipt struct {
			Data struct {
				Job string `json:"jobName"`
			}
			Job string `json:"jobName"`
		}
		raw := call(agentapi.SmokeTests(), map[string]any{"selection": keys, "image": "registry.test/check", "command": []string{"true"}, "idempotencyKey": id}, 202)
		check(json.Unmarshal(raw, &receipt))
		if receipt.Job == "" {
			receipt.Job = receipt.Data.Job
		}
		job := &batch.Job{}
		check(db.Get(ctx, clientKey(sn.Name, receipt.Job), job))
		if id == "failed" {
			job.Status.Conditions = []batch.JobCondition{{Type: batch.JobFailed, Status: core.ConditionTrue}}
			job.Status.Failed = 1
			check(db.Status().Update(ctx, job))
			call(agentapi.ValidateChange(), selection, 409)
			return job.Annotations["kubecube.io/validated-digest"]
		}
		job.Status.Conditions = []batch.JobCondition{{Type: batch.JobComplete, Status: core.ConditionTrue}}
		job.Status.Succeeded = 1
		check(db.Status().Update(ctx, job))
		raw = call(agentapi.ValidateChange(), selection, 200)
		var answer struct {
			Data struct {
				Digest string `json:"changeSet"`
			}
			Digest string `json:"changeSet"`
		}
		check(json.Unmarshal(raw, &answer))
		if answer.Digest == "" {
			answer.Digest = answer.Data.Digest
		}
		if answer.Digest == "" {
			t.Fatalf("missing changeSet: %s", raw)
		}
		return answer.Digest
	}
	call(agentapi.ChangeRequests(), map[string]any{"summary": "failed", "changeSet": validate("failed"), "idempotencyKey": "failed"}, 409)
	body := map[string]any{"summary": "timeout", "changeSet": validate("one"), "idempotencyKey": "submit"}
	check(db.Get(ctx, clientKey(sn.Name, "orders"), replica))
	replica.Data["TIMEOUT"] = "31"
	check(db.Update(ctx, replica))
	call(agentapi.ChangeRequests(), body, 409)
	body["changeSet"] = validate("selection")
	call(agentapi.ValidateChange(), map[string]any{"selection": keys[:1]}, 409)
	call(agentapi.ChangeRequests(), body, 409)
	body["changeSet"] = validate("two")
	call(agentapi.SmokeTests(), map[string]any{"selection": keys, "image": "registry.test/check", "command": []string{"true"}, "idempotencyKey": "two"}, 202)
	reviewers := []string{"reviewer-1", "reviewer-2"}
	role := &rbac.Role{ObjectMeta: metav1.ObjectMeta{Name: "test-reviewer", Namespace: ns.Name}, Rules: []rbac.PolicyRule{{APIGroups: []string{app.GroupVersion.Group}, Resources: []string{"changerequests/approvals", "changerequests/land"}, Verbs: []string{"update"}}}}
	create(role)
	create(&rbac.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "test-reviewer", Namespace: ns.Name}, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: role.Name}, Subjects: []rbac.Subject{{Kind: "User", Name: reviewers[0]}, {Kind: "User", Name: reviewers[1]}}})
	policy := &app.ChangeApprovalPolicy{ObjectMeta: metav1.ObjectMeta{Name: app.ChangeApprovalPolicyName, Namespace: helmContentNamespace()}, Spec: app.ChangeApprovalPolicySpec{FinalApprovers: map[app.Environment][]string{app.EnvironmentProd: reviewers}}}
	create(policy)
	defer db.Delete(ctx, policy)

	call(agentapi.ChangeRequests(), body, 202)
	call(agentapi.ChangeRequests(), body, 200)
	call(agentapi.ChangeRequests(), map[string]any{"summary": "retry", "changeSet": body["changeSet"], "idempotencyKey": "another-key"}, 409)
	name, err := agentapi.RequestName(constants.RequestIDPrefixChange, string(s.UID), "submit")
	check(err)
	key := clientKey(ns.Name, name)
	check(db.Delete(ctx, policy))

	check(db.Get(ctx, clientKey(sn.Name, "orders"), replica))
	check(db.Get(ctx, clientKey(sn.Name, deploy.Name), copyDeploy))
	copyDeploy.Spec.Template.Spec.Containers[0].Image = "registry.test/orders:v1"
	check(db.Update(ctx, copyDeploy))
	keys = keys[:1]
	selection["selection"] = keys
	replica.Data["TIMEOUT"] = "32"
	check(db.Update(ctx, replica))
	call(agentapi.ChangeRequests(), map[string]any{"summary": "drift", "changeSet": validate("three"), "idempotencyKey": "drift"}, 202)
	driftName, err := agentapi.RequestName(constants.RequestIDPrefixChange, string(s.UID), "drift")
	check(err)
	driftKey := clientKey(ns.Name, driftName)
	extraPolicy := &network.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "unexpected", Namespace: sn.Name}}
	create(extraPolicy)
	send(http.MethodGet, agentapi.SessionInfo(), nil, 401)
	check(db.Delete(ctx, extraPolicy))
	ui(http.MethodDelete, sessionPath, nil, 200)
	send(http.MethodGet, agentapi.SessionInfo(), nil, 401)
	check(db.Delete(ctx, s))
	send(http.MethodGet, agentapi.SessionInfo(), nil, 401)
	reconcile()
	if !apierrors.IsNotFound(db.Get(ctx, client.ObjectKeyFromObject(s), &app.AgentSession{})) {
		t.Fatal("session finalizer still held")
	}
	for _, k := range []client.ObjectKey{sandbox.BaselineKey(s), sandbox.ProofKey(s)} {
		if !apierrors.IsNotFound(db.Get(ctx, k, &core.Secret{})) {
			t.Fatal("sandbox data not collected")
		}
	}
	check(db.Delete(ctx, replica))
	// envtest has no namespace controller.
	check(db.Get(ctx, client.ObjectKeyFromObject(sn), sn))
	if sn.DeletionTimestamp == nil {
		t.Fatal("namespace collection never started")
	}
	sn.Spec.Finalizers = nil
	_, err = cli.ClientSet().CoreV1().Namespaces().Finalize(ctx, sn, metav1.UpdateOptions{})
	check(err)
	if !apierrors.IsNotFound(db.Get(ctx, client.ObjectKeyFromObject(sn), &core.Namespace{})) {
		t.Fatal("sandbox namespace still exists")
	}
	_, err = (&changerequest.Reconciler{Client: db}).Reconcile(ctx, ctrl.Request{NamespacedName: key})
	check(err)
	change := &app.ChangeRequest{}
	check(db.Get(ctx, key, change))
	admit(webhook.KindChangeRequest, change, true)
	changed := change.DeepCopy()
	changed.Spec.Summary = "different"
	admit(webhook.KindChangeRequest, changed, false)
	detail := ui(http.MethodGet, "/api/v1/cube/changerequests/"+ns.Name+"/"+name, nil, 200)
	if !strings.Contains(string(detail), "/data/TIMEOUT") || strings.Contains(string(detail), "excluded") {
		t.Fatal("missing or unsafe sealed diff")
	}
	if change.Status.Requester != testUser || change.Status.Phase != app.ChangeRequestPhasePending {
		t.Fatalf("failed restoration: %+v", change.Status)
	}
	ref := change.Spec.Evidence.ChangeRef
	defer db.Delete(ctx, &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}})
	path := "/api/v1/cube/changerequests/" + ns.Name + "/" + name + "/approve"
	if rec := perform(human, http.MethodPost, path, testUser, nil); rec.Code != 403 {
		t.Fatalf("owner outside captured list: %d", rec.Code)
	}
	start := make(chan struct{})
	results := make(chan string, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		reviewer := reviewers[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r := perform(human, http.MethodPost, path, reviewer, nil)
			results <- fmt.Sprintf("%d %s", r.Code, r.Body.String())
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var applied, conflict int
	for r := range results {
		if strings.HasPrefix(r, "202 ") {
			applied++
		} else if strings.HasPrefix(r, "409 ") {
			conflict++
		} else {
			t.Error(r)
		}
	}
	if applied != 1 || conflict != 1 {
		t.Fatalf("approvals: %d accepted and %d refused", applied, conflict)
	}
	check(db.Get(ctx, key, change))
	if change.Status.Phase != app.ChangeRequestPhaseApplied || len(change.Status.Approvals) != 1 {
		t.Fatalf("failed landing: %+v", change.Status)
	}
	check(db.Get(ctx, clientKey(ns.Name, "orders"), original))
	check(db.Get(ctx, clientKey(ns.Name, deploy.Name), deploy))
	if *deploy.Spec.Replicas != 4 || deploy.Spec.Template.Spec.Containers[0].Image != "registry.test/orders:v2" || deploy.Spec.Template.Spec.ServiceAccountName != "production" {
		t.Fatal("unexpected formal deployment")
	}
	if len(change.Spec.Targets) != 3 {
		t.Fatal("expected one approval for three resources")
	}
	created := &core.ConfigMap{}
	check(db.Get(ctx, clientKey(ns.Name, "orders-extra"), created))
	if created.GetLabels()[resourcegroup.Label] != string(g.UID) || created.Data["TIMEOUT"] != "30" {
		t.Fatal("new business object missing")
	}
	if original.Data["TIMEOUT"] != "31" || original.Data["PASSWORD"] != "excluded" {
		t.Fatal("formal target differs")
	}
	_, err = (&changerequest.Reconciler{Client: db}).Reconcile(ctx, ctrl.Request{NamespacedName: driftKey})
	check(err)
	drift := &app.ChangeRequest{}
	check(db.Get(ctx, driftKey, drift))
	ref = drift.Spec.Evidence.ChangeRef
	defer db.Delete(ctx, &core.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}})
	pending := drift.DeepCopy()
	rec := perform(human, http.MethodPost, strings.Replace(path, name, driftName, 1), testUser, nil)
	if rec.Code != 409 {
		t.Fatalf("expected drift: %d %s", rec.Code, rec.Body.String())
	}
	check(db.Get(ctx, driftKey, drift))
	check(webhook.ValidateChangeRequestUpdate(pending, drift))
	if drift.Status.Phase != app.ChangeRequestPhaseAccepted || !strings.Contains(drift.Status.Message, "changed or access lost") {
		t.Fatalf("drift failure: %+v", drift.Status)
	}
	check(db.Get(ctx, clientKey(ns.Name, "orders"), original))
	if original.Data["TIMEOUT"] != "31" {
		t.Fatal("stale request overwrote target")
	}
}
