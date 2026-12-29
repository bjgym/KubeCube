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
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

// Both discovery methods use the same view as dispatch. A grant with no
// allowlist still cannot opt into a browser-only tool.
func (h *Handler) toolsFor(id Identity) []Tool {
	var out []Tool
	for _, t := range h.toolCatalogue() {
		if id.External() && t.AssistantOnly || !id.AllowsTool(t.Name) {
			continue
		}
		if strings.HasPrefix(t.Name, "prepare_") {
			props, _ := t.InputSchema["properties"].(map[string]interface{})
			required, _ := t.InputSchema["required"].([]string)
			if id.Assistant() {
				required = nil
				if props["action"] != nil {
					required = []string{"action"}
				}
				t.Description += " Use the selected page target only if unambiguous. Ask for missing information."
			} else {
				if props["cluster"] != nil {
					required = append(append([]string{}, required...), "cluster")
				}
				t.Description += " Supply the full target. Return the single-use handoff link to the owner for manual submission."
			}
			t.InputSchema = objectSchema(props, required...)
		}
		out = append(out, t)
	}
	return out
}

func badDraft(message string) error { return &Refusal{Status: http.StatusBadRequest, Message: message} }

// Page data is only a hint. Never combine a selection with an explicit
// conflicting parent. Authorization always runs on the resolved target.
func normalizeArguments(call *Call) error {
	t := call.Tool
	if !strings.HasPrefix(t.Name, "prepare_") && t.Name != "navigate" {
		return nil
	}
	var values map[string]string
	if err := call.Decode(&values); err != nil {
		return err
	}
	if values == nil {
		values = map[string]string{}
	}
	props, _ := t.InputSchema["properties"].(map[string]interface{})
	for k, v := range values {
		if props[k] == nil || len(v) > 4096 {
			return badDraft("unsupported or oversized form field")
		}
	}
	if t.Name == "navigate" {
		return nil
	}
	p := call.Identity.Page
	if call.Identity.Assistant() {
		fill := func(k, v string) bool {
			if props[k] == nil || v == "" {
				return true
			}
			if values[k] == "" {
				values[k] = v
			}
			return values[k] == v
		}
		if fill("cluster", p.Cluster) && fill("namespace", p.Namespace) {
			switch t.Name {
			case "prepare_agent_session":
				if fill("group", p.Group) && values["action"] == "revoke" {
					fill("session", p.Session)
				}
			case "prepare_resource_group":
				if values["action"] == "update" {
					fill("name", p.Group)
				}
			case "prepare_resource_group_member":
				if fill("group", p.Group) && fill("kind", p.Kind) && fill("name", p.Name) {
					fill("apiVersion", p.APIVersion)
				}
			case "prepare_permission_decision":
				if fill("kind", p.ApprovalKind) {
					fill("name", p.ApprovalName)
				}
			}
		}
	} else if props["cluster"] != nil && strings.TrimSpace(values["cluster"]) == "" {
		return badDraft("cluster is required")
	}
	var err error
	call.Arguments, err = json.Marshal(values)
	return err
}

func formDraft(d Confirmation, draftID string) map[string]interface{} {
	target, fields := map[string]interface{}{}, map[string]interface{}{}
	missing := []string{}
	for k, v := range d.Prefill {
		if k == "action" || v == "" {
			continue
		}
		switch {
		case k == "ttl" || k == "username" || k == "description" || k == "displayName" || k == "session" && d.Action == "agent_session_create" || k == "name" && d.Action == "resource_group_create":
			fields[k] = v
		default:
			target[k] = v
		}
	}
	if d.TargetUID != "" {
		target["uid"] = d.TargetUID
	}
	switch d.Action {
	case "agent_session_create":
		if fields["session"] == nil {
			missing = append(missing, "session")
		}
	case "resource_group_create":
		if fields["name"] == nil {
			missing = append(missing, "name")
		}
	case "platform_user":
		if fields["username"] == nil {
			missing = append(missing, "username")
		}
		missing = append(missing, "displayName", "password")
	}
	return map[string]interface{}{"draftId": draftID, "action": d.Action, "summary": d.Summary, "target": target, "fields": fields, "missingFields": missing, "requiresHumanSubmit": true, "permission": map[string]bool{"allowed": true}, "note": d.Note}
}

func internalForm(d Confirmation, draftID string) map[string]interface{} {
	result := formDraft(d, draftID)
	result["form"] = d.Action
	result["consolePath"] = d.ConsolePath
	return result
}

// Re-run the same read-only preparation before consuming a reference.
// This does not go through issuance and cannot mint another link.
func (h *Handler) replayDraft(ctx context.Context, id Identity, tool string, args json.RawMessage, draftID string) (map[string]interface{}, string, error) {
	t, ok := h.lookupTool(tool)
	if !ok || !strings.HasPrefix(tool, "prepare_") || t.AssistantOnly || !id.External() || !id.AllowsTool(tool) {
		return nil, "", badDraft("unavailable form")
	}
	call := &Call{Identity: id, Tool: t, Arguments: args}
	if err := normalizeArguments(call); err != nil {
		return nil, "", err
	}
	raw, err := safeCall(ctx, t, call)
	if err != nil {
		return nil, "", err
	}
	d, ok := raw.(Confirmation)
	if !ok {
		return nil, "", badDraft("unavailable form")
	}
	return internalForm(d, draftID), d.TargetUID, nil
}

func (h *Handler) runPlatformTool(ctx context.Context, c *gin.Context, call *Call) (map[string]interface{}, error) {
	if err := normalizeArguments(call); err != nil {
		return nil, err
	}
	id, t := call.Identity, call.Tool
	result, err := safeCall(ctx, t, call)
	if err != nil {
		return nil, err
	}
	out := map[string]interface{}{"result": result}
	if d, ok := result.(Confirmation); ok {
		if id.Assistant() && d.TargetUID != "" {
			p := id.Page
			switch d.Action {
			case actionAgentSessionRevoke:
				if p.SessionUID != "" && d.Prefill["session"] == p.Session && p.SessionUID != d.TargetUID {
					return nil, badDraft("the selected session changed")
				}
			case actionAgentSessionCreate, actionResourceGroupUpdate, actionResourceGroupMemberDeclare, actionResourceGroupMemberRelease:
				if p.GroupUID != "" && (d.Prefill["group"] == p.Group || d.Action == actionResourceGroupUpdate && d.Prefill["name"] == p.Group) && p.GroupUID != d.TargetUID {
					return nil, badDraft("the selected resource group changed")
				}
			}
		}
		draftID := uuid.NewString()
		details := map[string]interface{}{"mode": id.Mode, "draftId": draftID, "action": d.Action, "targetUID": d.TargetUID}
		if id.External() {
			details["grantID"], details["grantClient"] = id.GrantID, id.GrantClient
			ref, expiry, err := h.issueHandoff(ctx, id, t.Name, call.Arguments, draftID, d.TargetUID)
			if err != nil {
				return nil, err
			}
			link := url.URL{Scheme: "https", Host: c.Request.Host, Path: "/settings/platform-mcp", Fragment: "handoff=" + ref}
			draft := formDraft(d, draftID)
			draft["handoff"] = map[string]interface{}{"openUrl": link.String(), "expiresAt": expiry}
			draft["instruction"] = "请由原用户登录控制台，打开一次性草稿并核对提交。"
			out["result"] = draft
		} else {
			out["result"] = internalForm(d, draftID)
		}
		auditutils.SetChain(c, auditutils.Chain{Details: details})
	}
	if id.Assistant() && t.Navigation != nil {
		if nav := t.Navigation(call, result); nav != nil {
			out["navigation"] = nav
		}
	}
	return out, nil
}

// CleanExpiredHandoffs runs only for the lifetime of the Cube API server.
func CleanExpiredHandoffs(stop <-chan struct{}) {
	h := NewHandler()
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			h.cleanupHandoffs(ctx)
			cancel()
		}
	}
}
