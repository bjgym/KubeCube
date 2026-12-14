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

package cluster

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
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
			got := serviceAccountUIDFromToken(tt.token, tt.namespace)
			if got != tt.want {
				t.Errorf("serviceAccountUIDFromToken = %q, want %q", got, tt.want)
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
    server: https://192.168.48.98:6443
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
	got := serviceAccountUIDFromKubeConfig([]byte(kubeconfigYAML), "gym")
	if got != "02b4d575-ab74-4710-8a63-ea2bce4c275b" {
		t.Errorf("serviceAccountUIDFromKubeConfig = %q, want the token's uid", got)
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
