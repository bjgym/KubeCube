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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type deliveryScope map[appv1.ToolName][]appv1.GroupRef

// deliveryAccess is also the post-read barrier. A session revoked or a grant
// changed while AgentEnv was reading cannot release a stale projection.
func deliveryAccess(c *gin.Context, s *appv1.AgentSession) (deliveryScope, int) {
	if !s.IsDeliveryObserver() {
		return nil, http.StatusForbidden
	}
	ctx := c.Request.Context()
	cli, err := pivot()
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	reader := cli.Direct()
	now := time.Now().UTC()
	live := &appv1.AgentSession{}
	if reader.Get(ctx, clientKey(s.Namespace, s.Name), live) != nil || live.UID != s.UID || live.DeletionTimestamp != nil || !live.IsDeliveryObserver() ||
		live.Status.Phase != appv1.SessionPhaseReady || live.Status.TokenJTI == "" || live.Status.TokenJTI != s.Status.TokenJTI || live.Spec.Owner.User != s.Spec.Owner.User ||
		live.Status.ExpiresAt == nil || !live.Status.ExpiresAt.After(now) || s.Status.ExpiresAt == nil || !live.Status.ExpiresAt.Time.Equal(s.Status.ExpiresAt.Time) ||
		*live.Spec.Scope != *s.Spec.Scope {
		return nil, http.StatusUnauthorized
	}
	boundary, err := permissionRequestNamespaces(ctx, live)
	if err != nil {
		return nil, http.StatusForbidden
	}
	items := &appv1.AgentPermissionList{}
	if err := reader.List(ctx, items, client.InNamespace(s.Namespace)); err != nil {
		return nil, http.StatusServiceUnavailable
	}
	candidates := permission.DeliveryGroups(live, items.Items, boundary, now)
	out := deliveryScope{}
	visible := map[appv1.GroupRef]bool{}
	for _, tool := range s.Spec.Tools {
		for _, ref := range candidates[tool] {
			if _, checked := visible[ref]; !checked {
				if len(visible) >= 128 {
					return nil, http.StatusForbidden
				}
				group := &appv1.ResourceGroup{}
				if reader.Get(ctx, clientKey(ref.Namespace, ref.Name), group) != nil || group.DeletionTimestamp != nil ||
					string(group.UID) != ref.UID || group.Spec.Cluster != ref.Cluster || group.Status.Phase != appv1.GroupPhaseReady {
					return nil, http.StatusForbidden
				}
				visible[ref] = authorizeQuiet(c, ref.Cluster, s.Spec.Owner.User, constants.GetVerb, ref.Namespace, "resourcegroups", "")
			}
			if visible[ref] {
				out[tool] = append(out[tool], ref)
			}
		}
	}
	return out, 0
}

func deliveryEndpoint() (string, string) {
	endpoint := strings.TrimRight(strings.TrimSpace(os.Getenv("AGENTENV_MCP_INTERNAL_URL")), "/")
	secret := strings.TrimSpace(os.Getenv("KUBECUBE_MCP_ENVIRONMENT_SECRET"))
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") || !strings.HasSuffix(endpoint, "/mcp/internal/environment") || secret == "" {
		return "", ""
	}
	return strings.TrimSuffix(endpoint, "/environment") + "/delivery", secret
}

func deliveryCatalogue(c *gin.Context) {
	s, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if endpoint, _ := deliveryEndpoint(); endpoint == "" {
		c.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	access, status := deliveryAccess(c, &s)
	if status != 0 {
		c.AbortWithStatus(status)
		return
	}
	tools := []appv1.ToolName{}
	for _, tool := range s.Spec.Tools {
		if len(access[tool]) > 0 {
			tools = append(tools, tool)
		}
	}
	c.Header("Cache-Control", "no-store")
	succeed(c, gin.H{"tools": tools})
}

func deliveryRead(c *gin.Context) {
	s, ok := requireAgentSession(c)
	if !ok {
		return
	}
	tool := appv1.ToolName(c.Param("tool"))
	if !appv1.IsDeliveryTool(tool) || c.Request.URL.RawQuery != "" {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, 8<<10))
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if err != nil || !mcp.ValidDeliveryArguments(tool, raw) {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	endpoint, secret := deliveryEndpoint()
	if endpoint == "" {
		c.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	access, status := deliveryAccess(c, &s)
	if status != 0 {
		c.AbortWithStatus(status)
		return
	}
	groups := access[tool]
	if len(groups) == 0 {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	args := json.RawMessage(raw)
	signingSession := s
	if deadline, ok := c.Request.Context().Deadline(); ok && deadline.Before(s.Status.ExpiresAt.Time) {
		expiry := metav1.NewTime(deadline)
		signingSession.Status.ExpiresAt = &expiry
	}
	grant, err := mcp.SignDeliveryGrant(secret, &signingSession, tool, groups, args, time.Now().UTC())
	if err != nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithDeadline(c.Request.Context(), s.Status.ExpiresAt.Time)
	defer cancel()
	data, status := callDeliveryRead(ctx, endpoint, grant, tool, args)
	if ctx.Err() != nil {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	if status != 0 {
		c.AbortWithStatus(status)
		return
	}
	current, status := deliveryAccess(c, &s)
	if status != 0 {
		c.AbortWithStatus(status)
		return
	}
	if !reflect.DeepEqual(groups, current[tool]) {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/json", data)
}

func callDeliveryRead(ctx context.Context, endpoint, grant string, tool appv1.ToolName, args json.RawMessage) ([]byte, int) {
	body, err := json.Marshal(map[string]any{"tool": tool, "arguments": args})
	if err != nil {
		return nil, http.StatusBadRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+grant)
	req.Header.Set("Content-Type", "application/json")
	httpClient := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusForbidden:
		return nil, http.StatusForbidden
	case http.StatusBadRequest:
		return nil, http.StatusBadRequest
	default:
		return nil, http.StatusBadGateway
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	if err != nil || len(raw) > 1<<20 || len(raw) == 0 || raw[0] != '{' || !json.Valid(raw) {
		return nil, http.StatusBadGateway
	}
	return raw, 0
}
