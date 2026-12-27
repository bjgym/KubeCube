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
	"errors"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientfake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

func TestOwnerCanReadRequest(t *testing.T) {
	startPlatform(t, nil, nil)
	withMemberMapper(t, memberMapper())
	session := agentSessionWithTools(appv1.ToolGetResource, appv1.ToolGetEvents, appv1.ToolGetLogs)
	req := permissionRequestObject(string(session.UID), "pod-read", appv1.PermissionRequestPhasePending)
	req.Spec.Tools = session.Spec.Tools
	req.Spec.Target = appv1.PermissionTarget{Objects: []appv1.TargetObject{
		{Namespace: testNamespace, APIVersion: "v1", Kind: "Pod", Name: "web"},
		{Namespace: testNamespace, APIVersion: "v1", Kind: "Pod", Name: "redis"},
	}}
	want := map[authorizationv1.ResourceAttributes]bool{
		{Namespace: testNamespace, Verb: "get", Version: "v1", Resource: "pods", Name: "web"}:                       true,
		{Namespace: testNamespace, Verb: "get", Version: "v1", Resource: "pods", Name: "redis"}:                     true,
		{Namespace: testNamespace, Verb: "get", Version: "v1", Resource: "pods", Subresource: "log", Name: "web"}:   true,
		{Namespace: testNamespace, Verb: "get", Version: "v1", Resource: "pods", Subresource: "log", Name: "redis"}: true,
		{Namespace: testNamespace, Verb: "list", Version: "v1", Resource: "events"}:                                 true,
	}
	var calls int
	status := authorizationv1.SubjectAccessReviewStatus{Allowed: true}
	var reviewErr error
	client := clients.Interface().Kubernetes(testCluster).ClientSet().(*clientfake.Clientset)
	client.PrependReactor("create", "subjectaccessreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
		review := action.(clienttesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview)
		if review.Spec.User != testUser || review.Spec.ResourceAttributes == nil {
			t.Fatalf("review has wrong subject or no resource: %+v", review.Spec)
		}
		attrs := *review.Spec.ResourceAttributes
		if _, ok := want[attrs]; !ok {
			t.Fatalf("unexpected resource review: %+v", attrs)
		}
		calls++
		review.Status = status
		if !want[attrs] {
			review.Status = authorizationv1.SubjectAccessReviewStatus{Denied: true}
		}
		return true, review, reviewErr
	})

	check := func(allowed, failed bool) {
		t.Helper()
		calls = 0
		got, err := ownerCanReadRequest(context.Background(), session, req)
		if got != allowed || (err != nil) != failed {
			t.Fatalf("allowed=%v err=%v, want allowed=%v failed=%v", got, err, allowed, failed)
		}
	}
	check(true, false)
	if calls != len(want) {
		t.Fatalf("got %d reviews, want %d distinct checks", calls, len(want))
	}
	// A single missing verb or pod must prevent the entire owner grant,
	// even if the previous request passed with the same owner and targets.
	for attrs := range want {
		want[attrs] = false
		check(false, false)
		want[attrs] = true
	}
	status.EvaluationError = "authorization incomplete"
	check(false, true)
	status.EvaluationError = ""
	reviewErr = errors.New("unreachable member")
	check(false, true)
	reviewErr = nil
	req.Spec.SessionRef.UID = "replacement"
	check(false, true)
	if calls != 0 {
		t.Fatal("reviewed a different session")
	}
}

func TestOwnerReadChecksWideScope(t *testing.T) {
	mapper := memberMapper()
	scope, err := permission.ScopeOf(appv1.AgentPermissionSpec{
		Namespaces: []string{"one", "two"},
		Target:     appv1.PermissionTarget{Kinds: []string{"apps/v1/Deployment"}, MatchLabels: map[string]string{"app": "web"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	checks, err := ownerReadChecks(mapper, scope, []appv1.ToolName{appv1.ToolRenderMember, appv1.ToolListResources})
	if err != nil || len(checks) != 4 {
		t.Fatalf("expected two operations in each namespace, got %v, %v", checks, err)
	}
	for _, ns := range scope.Namespaces {
		for _, verb := range []string{"get", "list"} {
			want := authorizationv1.ResourceAttributes{Verb: verb, Group: "apps", Version: "v1", Resource: "deployments", Namespace: ns}
			if _, ok := checks[want]; !ok {
				t.Errorf("missing %+v", want)
			}
		}
	}
	checks, err = ownerReadChecks(mapper, permission.Scope{Namespaces: []string{"one"}}, []appv1.ToolName{appv1.ToolGetResource})
	want := authorizationv1.ResourceAttributes{Verb: "get", Group: "*", Version: "*", Resource: "*", Namespace: "one"}
	if _, ok := checks[want]; !ok || len(checks) != 1 || err != nil {
		t.Fatalf("namespace-wide request must require wildcard access: %v, %v", checks, err)
	}
}

func TestOwnerReadChecksRejectUnsupportedTargets(t *testing.T) {
	for _, tc := range []struct {
		tool      appv1.ToolName
		kind      string
		namespace string
	}{
		{appv1.ToolResourceApply, "Pod", "one"},
		{appv1.ToolGetLogs, "Deployment", "one"},
		{appv1.ToolGetResource, "Unknown", "one"},
		{appv1.ToolGetResource, "Secret", "one"},
		{appv1.ToolGetEvents, "Pod", "other"},
		{appv1.ToolGetResource, "Pod", ""},
	} {
		scope := permission.Scope{
			Namespaces: []string{"one"},
			Objects:    []appv1.TargetObject{{Namespace: tc.namespace, Name: "obj", APIVersion: "v1", Kind: tc.kind}},
		}
		if tc.kind == "Deployment" {
			scope.Objects[0].APIVersion = "apps/v1"
		}
		if _, err := ownerReadChecks(memberMapper(), scope, []appv1.ToolName{tc.tool}); err == nil {
			t.Errorf("unexpected permission check for %+v", tc)
		}
	}
}
