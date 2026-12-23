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

package agenthelm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactValuesRemovesCredentialsWithoutMutatingInput(t *testing.T) {
	input := map[string]interface{}{
		"dbPassword": "super-secret",
		"nested": map[string]interface{}{
			"apiToken": "token-value",
			"name":     "frontend",
		},
		"env": []interface{}{
			map[string]interface{}{"name": "DB_PASSWORD", "value": "env-secret"},
			map[string]interface{}{"name": "LOG_LEVEL", "value": "info"},
		},
	}
	redacted := RedactValues(input)
	encoded, err := json.Marshal(redacted)
	if err != nil {
		t.Fatalf("encoding the redacted values: %v", err)
	}
	for _, secret := range []string{"super-secret", "token-value", "env-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("the redacted values still contain %q: %s", secret, encoded)
		}
	}
	if strings.Contains(string(encoded), `"frontend"`) == false {
		t.Fatalf("a non-secret value was removed: %s", encoded)
	}
	if input["dbPassword"] != "super-secret" {
		t.Fatalf("RedactValues mutated its input")
	}
	env := input["env"].([]interface{})
	if env[0].(map[string]interface{})["value"] != "env-secret" {
		t.Fatalf("RedactValues mutated an environment entry")
	}
}

func TestRedactObjectRedactsSecretDataAndLastApplied(t *testing.T) {
	object := map[string]interface{}{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]interface{}{
			"name": "db",
			"annotations": map[string]interface{}{
				"kubectl.kubernetes.io/last-applied-configuration": `{"data":{"password":"old-secret"}}`,
			},
		},
		"data": map[string]interface{}{
			"password": "c2VjcmV0",
		},
		"stringData": map[string]interface{}{
			"token": "token-secret",
		},
	}
	redacted, notes := RedactObject(object)
	encoded, _ := json.Marshal(redacted)
	for _, secret := range []string{"c2VjcmV0", "token-secret", "old-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("the redacted Secret contains %q: %s", secret, encoded)
		}
	}
	if len(notes) == 0 {
		t.Fatalf("the redaction did not report what it removed")
	}
	if object["data"].(map[string]interface{})["password"] != "c2VjcmV0" {
		t.Fatalf("RedactObject mutated its input")
	}
}

func TestRedactReleaseRedactsValuesManifestsAndHooks(t *testing.T) {
	release := &Release{
		Name: "frontend",
		Config: map[string]interface{}{
			"password": "value-secret",
		},
		Objects: []Manifest{{
			Ref: ResourceRef{Kind: "Secret", Namespace: "ns", Name: "db"},
			Object: map[string]interface{}{
				"apiVersion": "v1", "kind": "Secret",
				"metadata": map[string]interface{}{"name": "db"},
				"data":     map[string]interface{}{"key": "manifest-secret"},
			},
		}},
		Hooks: []Hook{{
			Ref: ResourceRef{Kind: "Job", Namespace: "ns", Name: "migrate"},
			Object: map[string]interface{}{
				"apiVersion": "batch/v1", "kind": "Job",
				"metadata": map[string]interface{}{"name": "migrate"},
				"spec": map[string]interface{}{
					"template": map[string]interface{}{
						"spec": map[string]interface{}{
							"containers": []interface{}{map[string]interface{}{
								"name": "migrate",
								"env": []interface{}{map[string]interface{}{
									"name": "DB_PASSWORD", "value": "hook-secret",
								}},
							}},
						},
					},
				},
			},
		}},
	}
	redacted := RedactRelease(release)
	encoded, _ := json.Marshal(redacted)
	for _, secret := range []string{"value-secret", "manifest-secret", "hook-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("the redacted release contains %q: %s", secret, encoded)
		}
	}
	if release.Config["password"] != "value-secret" {
		t.Fatalf("RedactRelease mutated the original release")
	}
}
