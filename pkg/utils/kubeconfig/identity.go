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
