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
	"strings"
)

// RedactedValue replaces every value this package refuses to disclose. It is a
// single sentinel rather than an empty string so a reviewer can tell "the chart
// set this to empty" from "the platform removed this".
const RedactedValue = "***REDACTED***"

// sensitiveKeyParts are the fragments that make a values or config key hold a
// credential. They are matched after punctuation is removed, so
// `client_secret`, `clientSecret` and `client.secret` are the same key.
var sensitiveKeyParts = []string{
	"password",
	"passwd",
	"pwd",
	"secret",
	"token",
	"credential",
	"apikey",
	"privatekey",
	"accesskey",
	"clientsecret",
	"bearer",
	"authorization",
	"authkey",
	"sessionkey",
}

// IsSensitiveKey reports whether a key names a credential-bearing field.
//
// The match is intentionally broad: redacting a harmless `secretName` is a
// smaller failure than disclosing the value of a key an operator named
// `dbPassword` or `registryToken`.
func IsSensitiveKey(key string) bool {
	normalized := strings.ToLower(key)
	normalized = strings.NewReplacer("-", "", "_", "", ".", "").Replace(normalized)
	for _, part := range sensitiveKeyParts {
		if strings.Contains(normalized, part) {
			return true
		}
	}
	return false
}

// RedactValues returns a deep copy of Helm values with credential-bearing
// fields replaced. The input is never mutated.
func RedactValues(values map[string]interface{}) map[string]interface{} {
	if values == nil {
		return nil
	}
	var notes []string
	out := redactValue(values, "", &notes)
	if dst, ok := out.(map[string]interface{}); ok {
		return dst
	}
	return map[string]interface{}{}
}

// RedactObject returns a redacted copy of one manifest and the notes that say
// what was removed. A Secret's data and stringData are always replaced, even
// when their keys do not look sensitive.
func RedactObject(object map[string]interface{}) (map[string]interface{}, []string) {
	notes := make([]string, 0, 2)
	out := redactValue(object, "", &notes)
	redacted, ok := out.(map[string]interface{})
	if !ok {
		return map[string]interface{}{}, notes
	}

	if kind, _ := redacted["kind"].(string); kind == "Secret" {
		for _, field := range []string{"data", "stringData"} {
			values, ok := redacted[field].(map[string]interface{})
			if !ok {
				continue
			}
			for key := range values {
				values[key] = RedactedValue
			}
			notes = append(notes, "Secret "+field+" values were redacted")
		}
	}

	// A last-applied annotation can contain a complete earlier manifest,
	// including one this function just redacted. Removing it is the only way
	// the annotation cannot become a second copy of the secret.
	if metadata, ok := redacted["metadata"].(map[string]interface{}); ok {
		if annotations, ok := metadata["annotations"].(map[string]interface{}); ok {
			for _, key := range []string{"kubectl.kubernetes.io/last-applied-configuration"} {
				if _, exists := annotations[key]; exists {
					delete(annotations, key)
					notes = append(notes, "the last-applied annotation was removed because it can contain the previous manifest")
				}
			}
		}
	}

	return redacted, notes
}

// RedactRelease returns a deep copy of a release safe to answer with. Values,
// manifests and hooks are redacted; chart metadata and the revision summary
// remain because they describe the release without disclosing a credential.
func RedactRelease(release *Release) *Release {
	if release == nil {
		return nil
	}
	out := *release
	out.Config = RedactValues(release.Config)
	out.Objects = make([]Manifest, 0, len(release.Objects))
	for _, object := range release.Objects {
		redacted, _ := RedactObject(object.Object)
		out.Objects = append(out.Objects, Manifest{
			Ref:    object.Ref,
			Object: redacted,
			Digest: object.Digest,
		})
	}
	out.Hooks = make([]Hook, 0, len(release.Hooks))
	for _, hook := range release.Hooks {
		redacted, _ := RedactObject(hook.Object)
		out.Hooks = append(out.Hooks, Hook{
			Ref:            hook.Ref,
			Events:         append([]string(nil), hook.Events...),
			Weight:         hook.Weight,
			DeletePolicies: append([]string(nil), hook.DeletePolicies...),
			Object:         redacted,
			Digest:         hook.Digest,
		})
	}
	return &out
}

func redactValue(value interface{}, path string, notes *[]string) interface{} {
	switch typed := value.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(typed))
		// An environment entry is `{name: DB_PASSWORD, value: ...}`; the key
		// that carries the secret is the sibling name, not `value`.
		if name, ok := typed["name"].(string); ok && IsSensitiveKey(name) {
			if _, exists := typed["value"]; exists {
				for key, child := range typed {
					if key == "value" {
						out[key] = RedactedValue
						*notes = append(*notes, "a credential-bearing environment value was redacted")
						continue
					}
					out[key] = redactValue(child, joinPath(path, key), notes)
				}
				return out
			}
		}

		for key, child := range typed {
			childPath := joinPath(path, key)
			if IsSensitiveKey(key) {
				out[key] = RedactedValue
				*notes = append(*notes, "a credential-bearing field was redacted")
				continue
			}
			out[key] = redactValue(child, childPath, notes)
		}
		return out

	case []interface{}:
		out := make([]interface{}, 0, len(typed))
		for _, child := range typed {
			out = append(out, redactValue(child, joinPath(path, "[]"), notes))
		}
		return out

	default:
		// A string value is never guessed at by its shape; a credential was
		// caught by its key or by the Secret rule, which are stable rules.
		return value
	}
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
