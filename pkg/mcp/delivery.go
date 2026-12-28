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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

var deliveryIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}$`)

// ValidDeliveryArguments rejects unsupported fields before any grant is minted.
func ValidDeliveryArguments(name appv1.ToolName, raw json.RawMessage) bool {
	tool, known := Lookup(string(name))
	var params map[string]json.RawMessage
	if !known || !appv1.IsDeliveryTool(name) || json.Unmarshal(raw, &params) != nil || params == nil {
		return false
	}
	required, _ := tool.InputSchema["required"].([]string)
	for _, k := range required {
		if len(params[k]) == 0 {
			return false
		}
	}
	properties := tool.InputSchema["properties"].(map[string]any)
	for key, value := range params {
		if _, ok := properties[key]; !ok {
			return false
		}
		if key == "limit" {
			var n int
			if json.Unmarshal(value, &n) != nil || n < 1 || n > 100 {
				return false
			}
			continue
		}
		var str string
		if json.Unmarshal(value, &str) != nil || str == "" {
			return false
		}
		switch key {
		case "sort":
			if str != "asc" && str != "desc" {
				return false
			}
		case "cursor":
			if len(str) > 4096 {
				return false
			}
		default:
			if !deliveryIdentifier.MatchString(str) {
				return false
			}
		}
	}
	return true
}

func (s Session) HasDeliveryTool() bool {
	for _, tool := range s.Tools {
		if appv1.IsDeliveryTool(appv1.ToolName(tool)) {
			return true
		}
	}
	return false
}

func (s Session) DeliveryObserver() bool {
	if !s.Scoped || s.Scope.Kind != scope.KindProject || s.Mode != ModeReadOnly || len(s.Tools) == 0 || s.SandboxNamespaceUID != "" ||
		len(s.Capabilities) != 1 || s.Capabilities[0] != scope.CapabilityPipeline || len(s.EnvironmentCapabilities) > 0 {
		return false
	}
	for _, tool := range s.Tools {
		if !appv1.IsDeliveryTool(appv1.ToolName(tool)) {
			return false
		}
	}
	return true
}

func DeliveryTools() []Tool {
	id := stringProp("Release identifier")
	page := map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 100, "default": 20}
	cursor := stringProp("Opaque continuation cursor from the same authorized query")
	tool := func(name appv1.ToolName, description string, properties map[string]any, required ...string) Tool {
		return Tool{Name: string(name), Tier: TierRead, Class: ClassResource, Description: description, InputSchema: schema(properties, required)}
	}
	return []Tool{
		tool(appv1.ToolEnvVerifySummary, "Read the latest environment verification summary.", map[string]any{"env_id": stringProp("Environment identifier")}, "env_id"),
		tool(appv1.ToolReleaseList, "List releases after filtering to the visible groups.", map[string]any{"app_id": stringProp("Application identifier"), "status": stringProp("Release status"), "sort": map[string]any{"type": "string", "enum": []string{"asc", "desc"}, "default": "desc"}, "limit": page, "cursor": cursor}),
		tool(appv1.ToolReleaseGet, "Read the visible release targets and checkpoints.", map[string]any{"release_id": id}, "release_id"),
		tool(appv1.ToolReleaseDiff, "Read redacted differences for this release.", map[string]any{"release_id": id}, "release_id"),
		tool(appv1.ToolReleaseChecks, "Read gate results and evidence freshness.", map[string]any{"release_id": id}, "release_id"),
		tool(appv1.ToolReleaseTimeline, "Read authorized release events in order.", map[string]any{"release_id": id, "limit": page, "cursor": cursor}, "release_id"),
		tool(appv1.ToolReleaseEvidenceGet, "Read a redacted evidence summary belonging to this release.", map[string]any{"release_id": id, "evidence_id": stringProp("Evidence identifier")}, "release_id", "evidence_id"),
	}
}

type deliveryDiscovery interface {
	DeliveryCatalogue(context.Context) ([]string, error)
}

// DeliveryCatalogue is a fresh platform read on every discovery request.
func (p Platform) DeliveryCatalogue(ctx context.Context) ([]string, error) {
	var out struct {
		Tools []string `json:"tools"`
	}
	err := p.Do(ctx, http.MethodGet, agentapi.Delivery(), nil, &out)
	return out.Tools, err
}

func (s *Server) deliveryDiscovery(ctx context.Context, session Session) (Session, error) {
	platform, ok := s.Handler.(deliveryDiscovery)
	if !ok || !session.DeliveryObserver() {
		return Session{}, fmt.Errorf("delivery observation unavailable")
	}
	names, err := platform.DeliveryCatalogue(ctx)
	if err != nil {
		return Session{}, err
	}
	active := []string{}
	for _, name := range names {
		if appv1.IsDeliveryTool(appv1.ToolName(name)) && session.grants(name) {
			active = append(active, name)
		}
	}
	session.Tools = active
	return session, nil
}
