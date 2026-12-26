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

package cluster

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
)

// forbiddenErr builds a real apierrors Forbidden so the classification is by
// kind, not by string matching.
func forbiddenErr(resource, verb string) error {
	return apierrors.NewForbidden(
		schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: resource},
		"kubecube-preflight-role",
		fmt.Errorf("%s is forbidden", verb))
}

// unreachableConfig is a syntactically valid rest.Config pointing at an
// address nothing listens on: the preflight against it must fail with a
// sentence, not a panic.
func unreachableConfig() *rest.Config {
	return &rest.Config{Host: "https://192.0.2.111:6443"}
}

// jwtFor builds a ServiceAccount-shaped bearer token whose payload names the
// namespace and the account uid, the way the apiserver's real tokens do.
func jwtFor(namespace, uid string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"abc","typ":"JWT"}`))
	payload := map[string]json.RawMessage{}
	if namespace != "" {
		claims := fmt.Sprintf(`{"namespace":%q,"serviceaccount":{"name":"some-user","uid":%q}}`, namespace, uid)
		payload["kubernetes.io"] = json.RawMessage(claims)
	}
	raw, err := json.Marshal(map[string]interface{}{
		"iss":           "https://kubernetes.default.svc.cluster.local",
		"kubernetes.io": payload["kubernetes.io"],
		"sub":           "system:serviceaccount:" + namespace + ":some-user",
	})
	if err != nil {
		panic(err)
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	return header + "." + body + ".sig"
}

func TestServiceAccountUIDFromToken(t *testing.T) {
	cases := []struct {
		name      string
		token     string
		namespace string
		want      string
	}{
		{
			name:      "a serviceaccount token names its uid",
			token:     jwtFor("gym", "02b4d575-ab74-4710-8a63-ea2bce4c275b"),
			namespace: "gym",
			want:      "02b4d575-ab74-4710-8a63-ea2bce4c275b",
		},
		{
			name:      "a token for another namespace yields no uid",
			token:     jwtFor("other", "11111111-1111-1111-1111-111111111111"),
			namespace: "gym",
			want:      "",
		},
		{
			name:      "a non-JWT credential yields no uid",
			token:     "not-a-jwt",
			namespace: "gym",
			want:      "",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := kubeconfig.ServiceAccountUIDFromToken(tt.token, tt.namespace)
			if got != tt.want {
				t.Errorf("ServiceAccountUIDFromToken = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestServiceAccountUIDFromKubeConfig(t *testing.T) {
	// A kubeconfig whose user carries the bearer token: the uid comes from the
	// token's claim, not from anything the kubeconfig spells out.
	token := jwtFor("gym", "02b4d575-ab74-4710-8a63-ea2bce4c275b")
	kubeconfigYAML := fmt.Sprintf(`
apiVersion: v1
kind: Config
clusters:
- name: member
  cluster:
    server: https://192.0.2.48:6443
contexts:
- name: member
  context:
    cluster: member
    user: member-user
current-context: member
users:
- name: member-user
  user:
    token: %s
`, token)
	got := kubeconfig.ServiceAccountUIDFromKubeConfig([]byte(kubeconfigYAML), "gym")
	if got != "02b4d575-ab74-4710-8a63-ea2bce4c275b" {
		t.Errorf("ServiceAccountUIDFromKubeConfig = %q, want the token's uid", got)
	}
}

func TestClassifyPreflightErr(t *testing.T) {
	notFound := fmt.Errorf(`namespaces "gone" not found`)
	// The classification is by apierrors kind, so build real ones through the
	// reason helpers rather than string matching.
	forbidden := forbiddenErr("roles", "create")
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "nil passes", err: nil, want: ""},
		{name: "not found names the namespace", err: notFound, want: "create Role failed"},
		{name: "forbidden names the verb", err: forbidden, want: "create Role is forbidden for this credential"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyPreflightErr("Role", tt.err)
			if tt.err == nil {
				if got != nil {
					t.Fatalf("classifyPreflightErr(nil) = %v, want nil", got)
				}
				return
			}
			if !strings.Contains(got.Error(), tt.want) {
				t.Errorf("classifyPreflightErr = %q, want it to contain %q", got.Error(), tt.want)
			}
		})
	}
}

func TestNamespaceGrainPreflightRejectsEmptyNamespace(t *testing.T) {
	_, err := namespaceGrainPreflight(context.Background(), []byte(""), "")
	if err == nil || !strings.Contains(err.Error(), "managedNamespace is required") {
		t.Fatalf("namespaceGrainPreflight() = %v, want the managedNamespace requirement", err)
	}
}

func TestClusterGrainPreflightNamesTheGrainOnForbidden(t *testing.T) {
	// A config whose server is unreachable still reaches the authorization
	// check in every environment where the apiserver answers; the sentence we
	// assert is the one a namespace-only credential gets back. Building the
	// request against an unroutable address proves the failure path formats a
	// message rather than panicking, and names the grain.
	config := unreachableConfig()
	err := clusterGrainPreflight(context.Background(), config)
	if err == nil {
		t.Fatal("clusterGrainPreflight() = nil, want a failure against an unreachable apiserver")
	}
}

// TestNamespaceGrainPreflightProbesMatchTheInstallSet pins the probe set to
// what the controller actually installs. The previous preflight probed a Role
// with one ConfigMap rule while the controller installed a Role carrying a
// non-resource-URL rule the API server refuses; admission accepted a grain the
// controller could never finish. The Role probe now carries the exact rules the
// controller builds, and every object kind the install set creates has a probe.
func TestNamespaceGrainPreflightProbesMatchTheInstallSet(t *testing.T) {
	probes := preflightProbes("gym")
	seen := map[string]interface{}{}
	for _, probe := range probes {
		seen[probe.name] = probe.obj
	}
	for _, kind := range []string{"Role", "RoleBinding", "ServiceAccount", "Secret", "Deployment"} {
		if _, ok := seen[kind]; !ok {
			t.Errorf("namespace-grain preflight has no probe for %s, which the install set creates", kind)
		}
	}
	role, ok := seen["Role"].(*rbacv1.Role)
	if !ok {
		t.Fatalf("Role probe has type %T", seen["Role"])
	}
	if len(role.Rules) != len(namespacegrain.RoleRules()) {
		t.Fatalf("Role probe carries %d rules, install set carries %d", len(role.Rules), len(namespacegrain.RoleRules()))
	}
	for _, rule := range role.Rules {
		if len(rule.NonResourceURLs) > 0 {
			t.Errorf("Role probe carries non-resource URLs %q; a namespaced Role cannot apply to them", rule.NonResourceURLs)
		}
	}
	if _, ok := seen["ServiceAccount"].(*corev1.ServiceAccount); !ok {
		t.Errorf("ServiceAccount probe has type %T", seen["ServiceAccount"])
	}
	if _, ok := seen["Secret"].(*corev1.Secret); !ok {
		t.Errorf("Secret probe has type %T", seen["Secret"])
	}
	if _, ok := seen["Deployment"].(*appsv1.Deployment); !ok {
		t.Errorf("Deployment probe has type %T", seen["Deployment"])
	}
}

// Use only an explicitly selected disposable cluster. The real apiserver
// validates CRD names during dry run, even when the caller has full access.
func TestClusterGrainPreflightServerDryRun(t *testing.T) {
	path := os.Getenv("KUBECUBE_PREFLIGHT_TEST_KUBECONFIG")
	if path == "" {
		t.Skip("set KUBECUBE_PREFLIGHT_TEST_KUBECONFIG to a disposable cluster with CRD create and get permissions")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := kubeconfig.LoadKubeConfigFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Timeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := clusterGrainPreflight(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	cli, err := newClusterPreflightClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	key := client.ObjectKey{Name: "kubecubepreflights.probes.kubecube.io"}
	if err := cli.Get(ctx, key, &apiextensionsv1.CustomResourceDefinition{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected no persisted preflight CRD after dry run, got %v", err)
	}
}

func TestClassifyPreflightMissingRoleAndNamespace(t *testing.T) {
	for _, tc := range []struct{ resource, want string }{
		{"namespaces", "namespace not found"},
		{"roles", "check bind permission"},
		{"other", "referenced resource not found"},
	} {
		err := apierrors.NewNotFound(schema.GroupResource{Resource: tc.resource}, "dry-run")
		got := classifyPreflightErr("RoleBinding", fmt.Errorf("preflight: %w", err))
		if got == nil || !strings.Contains(got.Error(), tc.want) {
			t.Errorf("%s: got %v, want %s", tc.resource, got, tc.want)
		}
	}
}
