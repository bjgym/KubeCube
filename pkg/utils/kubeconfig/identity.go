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

package kubeconfig

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// ServiceAccountUIDFromKubeConfig extracts the ServiceAccount UID from the
// bearer token a raw kubeconfig carries.
//
// ServiceAccount tokens are JWTs whose payload carries a `kubernetes.io` claim
// shaped like {"namespace": ..., "serviceaccount": {"name": ..., "uid": ...}}.
// A credential that is not a ServiceAccount token (a user certificate, for
// instance) has no such claim and yields an empty uid; a token file is read on
// use rather than here, so it also yields empty. The anchor records what it can
// see instead of failing.
func ServiceAccountUIDFromKubeConfig(rawKubeConfig []byte, namespace string) string {
	clientConfig, err := LoadKubeConfigFromBytes(rawKubeConfig)
	if err != nil {
		return ""
	}
	token := ""
	if clientConfig.BearerToken != "" {
		token = clientConfig.BearerToken
	} else if len(clientConfig.BearerTokenFile) > 0 {
		return ""
	}
	if token == "" {
		return ""
	}
	return ServiceAccountUIDFromToken(token, namespace)
}

// ServiceAccountUIDFromToken parses the ServiceAccount uid out of a JWT payload
// when the token names the expected namespace. Any parse failure returns "".
func ServiceAccountUIDFromToken(token string, namespace string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := decodeJWTSegment(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		KubernetesIO struct {
			Namespace      string `json:"namespace"`
			ServiceAccount struct {
				UID string `json:"uid"`
			} `json:"serviceaccount"`
		} `json:"kubernetes.io"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	if claims.KubernetesIO.Namespace != "" && namespace != "" && claims.KubernetesIO.Namespace != namespace {
		return ""
	}
	return claims.KubernetesIO.ServiceAccount.UID
}

// decodeJWTSegment decodes one base64url JWT segment without padding.
func decodeJWTSegment(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(seg)
}
