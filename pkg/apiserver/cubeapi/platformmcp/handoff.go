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

package platformmcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const handoffSecretLabel = "kubecube.io/platform-mcp-handoff"
const handoffSecretData = "handoff.json"
const handoffTTL = 10 * time.Minute

type handoffRecord struct {
	Owner     string          `json:"owner"`
	GrantID   string          `json:"grantId"`
	Tool      string          `json:"tool"`
	Args      json.RawMessage `json:"args"`
	DraftID   string          `json:"draftId"`
	TargetUID string          `json:"targetUid,omitempty"`
	ExpiresAt time.Time       `json:"expiresAt"`
}

func (h *Handler) handoffKube() (client.Client, error) {
	if h.handoffClient != nil {
		return h.handoffClient, nil
	}
	return realPivot{}.kube(constants.LocalCluster)
}

func handoffKey(ref string) client.ObjectKey {
	return client.ObjectKey{Namespace: env.CubeNamespace(), Name: fmt.Sprintf("platformmcp-handoff-%x", sha256.Sum256([]byte(ref)))}
}

// Only normalized, schema-allowlisted arguments reach storage. The reference
// stays with the caller. The Secret name contains only its digest.
func (h *Handler) issueHandoff(ctx context.Context, id Identity, tool string, args json.RawMessage, draftID, uid string) (string, time.Time, error) {
	now := h.now()
	expires := now.Add(handoffTTL)
	if id.ExpiresAt.Before(expires) {
		expires = id.ExpiresAt
	}
	if !id.External() || id.GrantID == "" || id.User == "" || !expires.After(now) {
		return "", time.Time{}, badDraft("a live grant is required")
	}
	kube, err := h.handoffKube()
	if err != nil {
		return "", time.Time{}, err
	}
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	ref := base64.RawURLEncoding.EncodeToString(raw[:])
	key := handoffKey(ref)
	data, err := json.Marshal(handoffRecord{Owner: id.User, GrantID: id.GrantID, Tool: tool, Args: args, DraftID: draftID, TargetUID: uid, ExpiresAt: expires})
	if err != nil {
		return "", time.Time{}, err
	}
	err = kube.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, Labels: map[string]string{handoffSecretLabel: "true"}},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{handoffSecretData: data},
	})
	return ref, expires, err
}

func removeHandoff(ctx context.Context, kube client.Client, s *corev1.Secret) error {
	return kube.Delete(ctx, s, client.Preconditions{UID: &s.UID, ResourceVersion: &s.ResourceVersion})
}

func (h *Handler) consumeHandoff(c *gin.Context) {
	const event = "PlatformMCP.HandoffConsume"
	c.Set(constants.EventRespBody, "{}")
	var record handoffRecord
	defer func() {
		details := gin.H{"draftId": record.DraftID, "grantID": record.GrantID, "mode": ModeExternal}
		auditutils.SetAuditInfo(c, &auditutils.EventInfo{EventName: event, Description: event, ResourceType: "platformmcphandoff"}, record.DraftID, details)
		auditutils.SetChain(c, auditutils.Chain{Tool: record.Tool, Decision: decisionOfStatus(c.Writer.Status()), Details: details})
	}()
	owner, ok := callerOf(c)
	if !ok {
		return
	}
	var req struct {
		Ref string `json:"ref"`
	}
	if c.ShouldBindJSON(&req) != nil || len(req.Ref) != 43 {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	ctx := c.Request.Context()
	kube, err := h.handoffKube()
	if err != nil {
		c.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	secret := &corev1.Secret{}
	if kube.Get(ctx, handoffKey(req.Ref), secret) != nil || secret.Labels[handoffSecretLabel] != "true" || json.Unmarshal(secret.Data[handoffSecretData], &record) != nil || record.Owner != owner {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	if !record.ExpiresAt.After(h.now()) {
		c.AbortWithStatus(http.StatusGone)
		return
	}
	grant, err := h.Grants.GetByID(ctx, record.GrantID)
	if err != nil || grant.Owner != owner || !grant.Usable(h.now()) {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	id := Identity{Mode: ModeExternal, User: owner, GrantID: grant.ID, GrantClient: grant.Client, Tools: grant.Tools, ExpiresAt: grant.ExpiresAt}
	draft, uid, err := h.replayDraft(ctx, id, record.Tool, record.Args, record.DraftID)
	if err != nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	// Only the winner of the conditional delete receives the form.
	if uid != record.TargetUID || !record.ExpiresAt.After(h.now()) || removeHandoff(ctx, kube, secret) != nil {
		c.AbortWithStatus(http.StatusConflict)
		return
	}
	c.Header("Cache-Control", "no-store")
	response.SuccessReturn(c, draft)
}

func (h *Handler) cleanupHandoffs(ctx context.Context) {
	kube, err := h.handoffKube()
	if err != nil {
		return
	}
	var list corev1.SecretList
	if kube.List(ctx, &list, client.InNamespace(env.CubeNamespace()), client.MatchingLabels{handoffSecretLabel: "true"}) != nil {
		return
	}
	now := h.now()
	for i := range list.Items {
		s := &list.Items[i]
		var record handoffRecord
		if json.Unmarshal(s.Data[handoffSecretData], &record) == nil && !record.ExpiresAt.IsZero() && !record.ExpiresAt.After(now) {
			_ = removeHandoff(ctx, kube, s)
		}
	}
}
