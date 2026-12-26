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

package alerttest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func policy() approval {
	return approval{Target: target{Cluster: "east", Namespace: "team", Config: "oncall", UID: "cfg-1", Version: "32", Receiver: "support", Channel: "webhook", Number: 2},
		Users: []string{"tester"}, AllowRecovery: true, Host: "example.com", IP: "192.0.2.20", Port: 443,
		Secrets: []secretPin{{Name: "hooks", UID: "secret-1", Version: "20"}}}
}

func requestFor(p approval, now time.Time) testRequest {
	return testRequest{Target: p.Target, Confirm: p.Target.Config, RequestID: strings.Repeat("a", 32), RequestedAt: now, Phase: "resolved"}
}

func jsonText(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func call(h handler, user, raw, confirm string) *httptest.ResponseRecorder {
	r := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(r)
	c.Set(constants.UserName, user)
	c.Request = httptest.NewRequest("POST", constants.ApiPathRoot+"/alerts/test", strings.NewReader(raw))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("X-KubeCube-Alert-Test", confirm)
	h.handle(c)
	return r
}

func TestApprovalsAndExplicitConfirmation(t *testing.T) {
	p := policy()
	policies := loadApprovals(jsonText([]approval{p}))
	if len(policies) != 1 {
		t.Fatal("valid policy refused")
	}
	for _, bad := range []string{"", "null", "{}", jsonText([]approval{p, p}), strings.Replace(jsonText(policies), "192.0.2.20", "127.0.0.1", 1), strings.Replace(jsonText(policies), "192.0.2.20", "169.254.169.254", 1), strings.Replace(jsonText(policies), "example.com", "*.example.com", 1)} {
		if len(loadApprovals(bad)) != 0 {
			t.Fatal("invalid policy accepted")
		}
	}
	now := time.Now().UTC()
	h := handler{policies: policies, now: func() time.Time { return now }}
	req := requestFor(p, now)
	raw := jsonText(req)
	// All of these must fail before any cluster, lease or connector call.
	tests := []struct {
		user, raw, confirm string
		want               int
	}{
		{"", raw, "confirm", 401}, {"other", raw, "confirm", 403}, {"tester", raw, "", 400},
		{"tester", raw + "{}", "confirm", 400}, {"tester", raw[:len(raw)-1] + `,"url":"https://outside.invalid"}`, "confirm", 400},
		{"tester", strings.Replace(raw, `"confirm":"oncall"`, `"confirm":""`, 1), "confirm", 400},
		{"tester", jsonText(requestFor(p, now.Add(-46*time.Second))), "confirm", 409},
		{"tester", jsonText(requestFor(p, now.Add(11*time.Second))), "confirm", 409},
	}
	for _, tc := range tests {
		if got := call(h, tc.user, tc.raw, tc.confirm); got.Code != tc.want {
			t.Fatalf("got %d want %d", got.Code, tc.want)
		}
	}
	for _, mutate := range []func(*target){
		func(q *target) { q.Cluster = "west" }, func(q *target) { q.Namespace = "other" }, func(q *target) { q.Config = "other" }, func(q *target) { q.UID = "other" },
		func(q *target) { q.Version = "42" }, func(q *target) { q.Receiver = "other" }, func(q *target) { q.Channel = "email" }, func(q *target) { q.Number = 1 },
	} {
		other := req
		mutate(&other.Target)
		other.Confirm = other.Target.Config
		if got := call(h, "tester", jsonText(other), "confirm"); got.Code != 403 {
			t.Fatal("unapproved target")
		}
	}
	h.policies[0].AllowRecovery = false
	if got := call(h, "tester", raw, "confirm"); got.Code != 403 {
		t.Fatal("recovery should be refused")
	}
	h.policies = nil
	if got := call(h, "tester", raw, "confirm"); got.Code != 403 {
		t.Fatal("missing approval should fail closed")
	}
}

func TestRequestReadsOnlyApprovedSavedChannelAsUser(t *testing.T) {
	p := policy()
	now := time.Now().UTC()
	var reviews, configs, secrets, sends atomic.Int32
	var denied, expired, disabled, secretChanged, secretDenied, endpointChanged bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Impersonate-User") != "tester" {
			t.Error("not user scoped")
		}
		w.Header().Set("Content-Type", "application/json")
		encoder := json.NewEncoder(w)
		switch r.URL.Path {
		case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
			reviews.Add(1)
			var sar authv1.SelfSubjectAccessReview
			if err := json.NewDecoder(r.Body).Decode(&sar); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			a := sar.Spec.ResourceAttributes
			if r.Method != "POST" || a == nil || a.Group != "monitoring.coreos.com" || a.Resource != "alertmanagerconfigs" || a.Name != "oncall" || a.Namespace != "team" || a.Verb != "patch" {
				t.Error("wrong access review")
			}
			sar.Status.Allowed = !denied
			_ = encoder.Encode(sar)
		case "/apis/monitoring.coreos.com/v1alpha1/namespaces/team/alertmanagerconfigs/oncall":
			configs.Add(1)
			version := "32"
			if expired {
				version = "33"
			}
			_ = encoder.Encode(gin.H{"apiVersion": "monitoring.coreos.com/v1alpha1", "kind": "AlertmanagerConfig", "metadata": gin.H{"uid": "cfg-1", "name": "oncall", "namespace": "team", "resourceVersion": version},
				"spec": gin.H{"receivers": []any{
					gin.H{"name": "other", "webhookConfigs": []any{gin.H{"url": "never"}}},
					gin.H{"name": "support", "webhookConfigs": []any{gin.H{"url": "never"}, gin.H{"url": "https://ignored.invalid", "urlSecret": gin.H{"name": "hooks", "key": "endpoint"}, "sendResolved": !disabled}}},
				}}})
		case "/api/v1/namespaces/team/secrets/hooks":
			secrets.Add(1)
			if secretDenied {
				w.WriteHeader(403)
				return
			}
			version := "20"
			if secretChanged {
				version = "21"
			}
			endpoint := "https://example.com/hidden"
			if endpointChanged {
				endpoint = "https://unapproved.invalid"
			}
			_ = encoder.Encode(corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "hooks", Namespace: "team", UID: "secret-1", ResourceVersion: version}, Type: corev1.SecretTypeOpaque, Data: map[string][]byte{"endpoint": []byte(endpoint)}})
		default:
			t.Error("unexpected request")
			w.WriteHeader(404)
		}
	}))
	defer api.Close()
	c := fake.NewClientBuilder().Build()
	h := handler{policies: []approval{p}, now: func() time.Time { return now },
		saved: func(ctx context.Context, user string, selected approval, phase string) (channelData, error) {
			cfg := &rest.Config{Host: api.URL, Impersonate: rest.ImpersonationConfig{UserName: user}}
			return readFrom(ctx, cfg, selected, phase)
		},
		claim: func(ctx context.Context, req testRequest, stamp time.Time) error {
			return claimLease(ctx, c, "pivot", req, stamp)
		},
		send: func(ctx context.Context, selected approval, s channelData, phase string) error {
			if s.URL != "https://example.com/hidden" || phase != "resolved" {
				t.Fatal("wrong saved channel")
			}
			sends.Add(1)
			return nil
		}}
	check := func(expected int, result string) {
		t.Helper()
		resp := call(h, "tester", jsonText(requestFor(p, now)), "confirm")
		body := resp.Body.String()
		if resp.Code != expected || !strings.Contains(body, `"status":"`+result+`"`) || !strings.Contains(body, `"time":"`) || strings.Contains(body, "hidden") || strings.Contains(body, "example.com") {
			t.Fatalf("%d %s", resp.Code, body)
		}
	}
	denied = true
	check(403, "forbidden")
	if configs.Load() != 0 {
		t.Fatal("read after failed RBAC")
	}
	denied = false
	expired = true
	check(409, "changed")
	expired = false
	disabled = true
	check(409, "recovery-disabled")
	disabled = false
	h.policies[0].Secrets = nil
	check(403, "forbidden")
	if secrets.Load() != 0 {
		t.Fatal("unexpected secret read")
	}
	h.policies[0].Secrets = p.Secrets
	secretDenied = true
	check(403, "forbidden")
	secretDenied = false
	secretChanged = true
	check(409, "changed")
	secretChanged = false
	endpointChanged = true
	check(422, "unsupported")
	endpointChanged = false
	check(200, "accepted")
	check(409, "duplicate")
	if sends.Load() != 1 || reviews.Load() != 9 {
		t.Fatal("wrong number of sends or authorization checks")
	}
}

// controller-runtime v0.15.1's fake tracker performs its version check
// (Get) and write (Update) under two separate locks. Model the API server's
// atomic Update only. Keep claimLease, including its Get, fully concurrent.
type atomicFakeUpdates struct {
	client.Client
	mu sync.Mutex
}

func (c *atomicFakeUpdates) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Client.Update(ctx, obj, opts...)
}

// Force every contender to see exactly the same initial version, including
// the initial NotFound. This exercises both AlreadyExists and Conflict.
type concurrentReads struct {
	client.Client
	ready sync.WaitGroup
}

func (c *concurrentReads) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := c.Client.Get(ctx, key, obj, opts...)
	c.ready.Done()
	c.ready.Wait()
	return err
}

func TestCrossReplicaCooldown(t *testing.T) {
	exerciseCooldown(t, &atomicFakeUpdates{Client: fake.NewClientBuilder().Build()}, "pivot")
}

func exerciseCooldown(t *testing.T, c client.Client, ns string) {
	t.Helper()
	now := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req := requestFor(policy(), now)
	req.Target.UID = fmt.Sprintf("test-%d", now.UnixNano())
	const replicas = 5
	for round, stamp := range []time.Time{now, now.Add(61 * time.Second)} {
		req.RequestedAt = stamp
		parallel := &concurrentReads{Client: c}
		parallel.ready.Add(replicas)
		results := make(chan error, replicas)
		for i := 0; i < replicas; i++ {
			attempt := req
			attempt.RequestID = fmt.Sprintf("%032x", round*replicas+i)
			go func() { results <- claimLease(ctx, parallel, ns, attempt, stamp) }()
		}
		accepted, duplicates := 0, 0
		for i := 0; i < replicas; i++ {
			switch err := <-results; err {
			case nil:
				accepted++
			case errDuplicate:
				duplicates++
			default:
				t.Error(err)
			}
		}
		if accepted != 1 || duplicates != replicas-1 {
			t.Fatalf("round %d: accepted %d, duplicates %d", round, accepted, duplicates)
		}
		req.RequestedAt = stamp.Add(5 * time.Second)
		if claimLease(ctx, c, ns, req, req.RequestedAt) != errDuplicate {
			t.Fatal("bypassed cooldown")
		}
	}
	req.Phase = "firing"
	if claimLease(ctx, c, ns, req, req.RequestedAt) != nil {
		t.Fatal("independent phase blocked")
	}
}

func TestNoRetriesOnUnknownProviderResponse(t *testing.T) {
	p := policy()
	now := time.Now()
	c := fake.NewClientBuilder().Build()
	count := 0
	h := handler{policies: []approval{p}, now: func() time.Time { return now },
		saved: func(context.Context, string, approval, string) (channelData, error) { return channelData{}, nil },
		claim: func(ctx context.Context, req testRequest, stamp time.Time) error {
			return claimLease(ctx, c, "pivot", req, stamp)
		},
		send: func(context.Context, approval, channelData, string) error { count++; return context.DeadlineExceeded },
	}
	raw := jsonText(requestFor(p, now))
	first := call(h, "tester", raw, "confirm")
	if first.Code != 502 || !strings.Contains(first.Body.String(), `"status":"unknown"`) || strings.Contains(first.Body.String(), "deadline") {
		t.Fatal("uncertain result exposed")
	}
	if got := call(h, "tester", raw, "confirm"); got.Code != 409 || count != 1 {
		t.Fatal("retried uncertain notification")
	}
}

func TestNoUnapprovedExits(t *testing.T) {
	for _, ip := range []string{"::1", "::ffff:127.0.0.1", "100.64.0.5", "192.168.0.1", "169.254.169.254", "64:ff9b::c0a8:0001", "198.18.0.1", "0.0.0.0", "ff02::1", "fd00::1234"} {
		p := policy()
		p.IP = ip
		if p.valid() {
			t.Errorf("restricted destination %q approved", ip)
		}
	}
}

// A missing version must never turn a lease renewal into a blind overwrite.
type noLeaseVersion struct{ client.Client }

func (c noLeaseVersion) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := c.Client.Get(ctx, key, obj, opts...)
	obj.SetResourceVersion("")
	return err
}

func TestClaimWithoutVersionFailsClosed(t *testing.T) {
	c := fake.NewClientBuilder().Build()
	req := requestFor(policy(), time.Now())
	if err := claimLease(context.Background(), c, "pivot", req, req.RequestedAt); err != nil {
		t.Fatal(err)
	}
	req.RequestID = strings.Repeat("b", 32)
	req.RequestedAt = req.RequestedAt.Add(time.Minute)
	if err := claimLease(context.Background(), noLeaseVersion{c}, "pivot", req, req.RequestedAt); err != errUnavailable {
		t.Fatal("accepted a versionless renewal")
	}
}
