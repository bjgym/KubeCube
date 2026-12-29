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

package mcp

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// SignDeliveryGrant authenticates one read and its complete target projection.
// AgentEnv receives neither the session bearer nor a platform credential.
func SignDeliveryGrant(secret string, s *appv1.AgentSession, tool appv1.ToolName, groups []appv1.GroupRef, args json.RawMessage, now time.Time) (string, error) {
	if strings.TrimSpace(secret) == "" || !s.IsDeliveryObserver() || s.Status.Phase != appv1.SessionPhaseReady || s.DeletionTimestamp != nil ||
		s.Status.TokenJTI == "" || s.Status.ExpiresAt == nil || s.Status.ExpiresAt.Unix() <= now.Unix() || s.UID == "" || s.Namespace == "" || s.Name == "" || s.Spec.Owner.User == "" ||
		len(groups) == 0 || len(groups) > 128 || !json.Valid(args) {
		return "", fmt.Errorf("invalid delivery authorization")
	}
	listed := false
	for _, name := range s.Spec.Tools {
		if name == tool {
			listed = true
		}
	}
	if !listed {
		return "", fmt.Errorf("unlisted delivery tool")
	}
	seen := map[string]bool{}
	for _, g := range groups {
		if g.Cluster == "" || g.Name == "" || g.Namespace == "" || g.UID == "" || seen[g.UID] {
			return "", fmt.Errorf("invalid delivery group")
		}
		seen[g.UID] = true
	}
	id, err := NewJTI()
	if err != nil {
		return "", err
	}
	expiry := now.Add(EnvironmentGrantMaxTTL)
	if s.Status.ExpiresAt.Time.Before(expiry) {
		expiry = s.Status.ExpiresAt.Time
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	return signInternalGrant(secret, "kcdelg1", map[string]any{
		"iss": EnvironmentGrantIssuer, "aud": "kubecube-agentenv-delivery", "jti": id, "iat": now.Unix(), "exp": expiry.Unix(),
		"sid": string(s.UID), "sns": s.Namespace, "snm": s.Name, "sjti": s.Status.TokenJTI, "sexp": s.Status.ExpiresAt.Unix(), "sph": s.Status.Phase,
		"owner": s.Spec.Owner.User, "mode": ModeReadOnly, "tool": tool, "groups": groups, "args_sha256": fmt.Sprintf("%x", sha256.Sum256(raw)),
	})
}
