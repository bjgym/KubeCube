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
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// A manifest is what a person would apply, so it must not carry the fields that
// describe one storage of the object or the platform's claim on it.
func TestRenderOneRemovesServerFieldsAndGroupLabels(t *testing.T) {
	object := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":              "web",
			"namespace":         "shop-staging",
			"uid":               "abc",
			"resourceVersion":   "12",
			"generation":        int64(3),
			"creationTimestamp": "2026-11-27T00:00:00Z",
			"managedFields":     []interface{}{map[string]interface{}{"manager": "kubectl"}},
			"labels": map[string]interface{}{
				"app":                        "web",
				"kubecube.io/resource-group": "rg-shop",
			},
			"annotations": map[string]interface{}{
				"kubecube.io/owner": "alice",
			},
		},
		"spec":   map[string]interface{}{"replicas": int64(1)},
		"status": map[string]interface{}{"readyReplicas": int64(1)},
	}}
	object.SetAPIVersion("apps/v1")
	object.SetKind("Deployment")

	rendered, err := renderOne(object, nil)
	if err != nil {
		t.Fatalf("renderOne: %v", err)
	}

	for _, unwanted := range []string{"uid", "resourceVersion", "generation", "creationTimestamp", "managedFields", "status", "kubecube.io/resource-group", "kubecube.io/owner"} {
		if strings.Contains(rendered, unwanted) {
			t.Errorf("the manifest still carries %q:\n%s", unwanted, rendered)
		}
	}
	for _, wanted := range []string{"apiVersion: apps/v1", "kind: Deployment", "name: web", "app: web", "replicas: 1"} {
		if !strings.Contains(rendered, wanted) {
			t.Errorf("the manifest is missing %q:\n%s", wanted, rendered)
		}
	}
}

// Values are merged, not applied: a nested field replaces only that field, and a
// null clears one.
func TestRenderOneMergesValues(t *testing.T) {
	object := &unstructured.Unstructured{Object: map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "web"},
		"spec": map[string]interface{}{
			"replicas": int64(1),
			"template": map[string]interface{}{"metadata": map[string]interface{}{"labels": map[string]interface{}{"app": "web"}}},
		},
	}}
	object.SetAPIVersion("apps/v1")
	object.SetKind("Deployment")

	rendered, err := renderOne(object, map[string]interface{}{
		"apiVersion": "apps/v1",
		"spec": map[string]interface{}{
			"replicas": int64(3),
			"template": map[string]interface{}{"metadata": map[string]interface{}{"labels": map[string]interface{}{"version": "v2"}}},
			"paused":   nil,
		},
	})
	if err != nil {
		t.Fatalf("renderOne: %v", err)
	}
	if !strings.Contains(rendered, "replicas: 3") {
		t.Errorf("the value did not replace the field:\n%s", rendered)
	}
	if !strings.Contains(rendered, "version: v2") || !strings.Contains(rendered, "app: web") {
		t.Errorf("merging replaced a sibling map instead of merging it:\n%s", rendered)
	}
	if strings.Contains(rendered, "paused") {
		t.Errorf("a null value did not clear the field:\n%s", rendered)
	}
}

func TestSplitMember(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())

	namespace, kind, name, ok := splitMember(c, "shop-staging/Deployment/web")
	if !ok || namespace != "shop-staging" || kind != "Deployment" || name != "web" {
		t.Fatalf("splitMember = %q,%q,%q,%v", namespace, kind, name, ok)
	}

	for _, member := range []string{"", "web", "shop-staging/web", "shop-staging/Deployment/web/extra", "/Deployment/web", "shop-staging//web"} {
		if _, _, _, ok := splitMember(c, member); ok {
			t.Errorf("splitMember accepted %q", member)
		}
	}
}

// A kind alone does not identify a type, so a render without one is refused
// rather than resolved to whichever group answers first.
func TestAPIVersionOf(t *testing.T) {
	if _, ok := apiVersionOf(map[string]interface{}{"apiVersion": "apps/v1"}); !ok {
		t.Error("an explicit apiVersion was refused")
	}
	for name, values := range map[string]map[string]interface{}{
		"missing":   {},
		"empty":     {"apiVersion": ""},
		"notString": {"apiVersion": 1},
	} {
		if _, ok := apiVersionOf(values); ok {
			t.Errorf("%s was accepted as an apiVersion", name)
		}
	}
}

// Both tools are served now: a route that still answered "not implemented" would
// be the plan's M3 DoD failing quietly.
func TestRenderAndChartRoutesAreServed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	AddAgentApisTo(engine.Group("/api/v1/cube/agent"))

	paths := make(map[string]bool)
	for _, route := range engine.Routes() {
		paths[route.Method+" "+route.Path] = true
	}
	for _, wanted := range []string{
		"POST /api/v1/cube/agent/group/render",
		"GET /api/v1/cube/agent/charts/:chart/versions",
	} {
		if !paths[wanted] {
			t.Errorf("the route %q is not registered", wanted)
		}
	}
}
