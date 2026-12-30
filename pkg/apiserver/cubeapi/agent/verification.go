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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
)

func runningVerification(raw json.RawMessage, envID string) string {
	var result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	var view struct {
		ID     string `json:"run_id"`
		EnvID  string `json:"env_id"`
		Status string `json:"status"`
	}
	if json.Unmarshal(raw, &result) != nil || result.IsError || len(result.Content) != 1 ||
		json.Unmarshal([]byte(result.Content[0].Text), &view) != nil || view.EnvID != envID || view.Status != "running" {
		return ""
	}
	return view.ID
}

// A renewal belongs to the original CR, token generation, explicit anchor and
// Run. No caller bearer token is retained. Any loss of the live grant stops
// both the runtime and AgentEnv leases, including a restart of this process.
func watchGroupVerification(session *appv1.AgentSession, group *appv1.ResourceGroup, decision mcp.EnvironmentDecision, claims mcp.EnvironmentGrantClaims, endpoint, secret, id string) {
	limit := time.Now().Add(16 * time.Minute)
	if expiry := time.Unix(claims.SessionExpiresAt, 0); expiry.Before(limit) {
		limit = expiry
	}
	ctx, cancel := context.WithDeadline(context.Background(), limit)
	defer cancel()
	args, _ := json.Marshal(map[string]string{"run_id": id})
	claims.VerificationArgsSHA256 = fmt.Sprintf("%x", sha256.Sum256(args))
	claims.Tool = string(appv1.ToolVerificationStatus)
	claims.VerificationHeartbeat = true
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if environmentCallStillAllowed(ctx, session, group, decision, claims.Tool, false) != "" {
				return
			}
			claims.TokenID = ""
			claims.IssuedAt = time.Now().Unix()
			claims.ExpiresAt = claims.IssuedAt + int64(mcp.EnvironmentGrantMaxTTL/time.Second)
			if claims.ExpiresAt > claims.SessionExpiresAt {
				claims.ExpiresAt = claims.SessionExpiresAt
			}
			grant, err := mcp.SignEnvironmentGrant(secret, claims)
			if err != nil {
				return
			}
			callCtx, stop := context.WithTimeout(ctx, 12*time.Second)
			watch := startEnvironmentCallWatch(callCtx, stop, session, group, decision, claims.Tool, false)
			raw, status, _ := callEnvironmentExecution(callCtx, endpoint, grant, claims.Tool, args)
			watch.stop()
			stop()
			var answer struct {
				Result json.RawMessage `json:"result"`
				Error  json.RawMessage `json:"error"`
			}
			if status != http.StatusOK || watch.reason() != "" || json.Unmarshal(raw, &answer) != nil || len(answer.Error) != 0 || runningVerification(answer.Result, claims.EnvironmentID) != id {
				return
			}
		}
	}
}
