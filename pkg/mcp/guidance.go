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
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const consoleSessions = "/control/agent/sessions"

// Discovery only reports what the authorization gate decided. It cannot add
// tools to a signed token or promise that a target-specific grant exists.
func (s *Server) discovery(session Session, raw json.RawMessage) map[string]any {
	available := s.advertised(session)
	out := map[string]any{"tools": available}
	if session.UID == "" {
		return out
	}
	var metadata struct {
		Meta struct {
			Tool string `json:"kubecube.io/diagnoseTool"`
		} `json:"_meta"`
	}
	_ = json.Unmarshal(raw, &metadata)
	helm := make([]string, 0)
	for _, item := range available {
		name := item["name"].(string)
		if strings.HasPrefix(name, "helm_") {
			helm = append(helm, name)
		}
	}
	meta := map[string]any{"kubecube.io/helmTools": helm, "kubecube.io/help": "Use params._meta[\"kubecube.io/diagnoseTool\"] with a tool name to check the session selection, mode and scope."}
	if name := metadata.Meta.Tool; name != "" {
		reason := "Unknown tool. Check the name and server version."
		if tool, found := session.platformTool(name); found {
			if err := session.Authorize(tool); err != nil {
				reason = err.Error() + ". Review the session wizard before reconnecting."
			} else {
				reason = "Selected for this session. The platform still checks the target and live permissions."
				if tool.Tier == TierOperation {
					reason += " Resource writes follow session permissions and approval policy. Pod exec requires a direct execution grant."
				}
			}
		}
		meta["kubecube.io/diagnosis"] = reason
	}
	out["_meta"] = meta
	return out
}

func destructionNotice(s Session) string {
	return fmt.Sprintf("Destroy sandbox %s and end session %s (%s), discarding unsaved work. Export work first. Ask the user to confirm this session UID or cancel by omitting confirmation or setting cancel=true.", s.SandboxNamespaceUID, s.SessionName, s.UID)
}

func destructionSchema(s Session) map[string]any {
	description := "Confirm the session UID only after the user chooses to discard unsaved work and terminate this session."
	if s.UID != "" {
		description = destructionNotice(s)
	}
	return schema(map[string]any{
		"confirmSessionUID": stringProp(description),
		"cancel":            map[string]any{"type": "boolean", "description": "True cancels the operation even with a matching UID."},
	}, []string{"confirmSessionUID"})
}

func proposalExamples() []any {
	return []any{map[string]any{"changeSet": "<validated sandbox change set>", "summary": "Update workload", "idempotencyKey": "<unique key>"}}
}

type guidance struct {
	Summary string           `json:"summary"`
	Next    []map[string]any `json:"next,omitempty"`
	Details map[string]any   `json:"details,omitempty"`
}

// Preserve the original JSON in content[0], including raw Kubernetes objects.
// A second text block works for clients that do not render MCP metadata.
func guidedResult(s Session, params callParams, raw []byte) map[string]any {
	result := toolResult(string(raw), false)
	var data, args map[string]any
	if err := json.Unmarshal(raw, &data); err != nil || data == nil {
		return result
	}
	_ = json.Unmarshal(params.Arguments, &args)
	info := describeOutcome(s, params.Name, args, data)
	if info.Summary == "" {
		return result
	}
	encoded, err := json.Marshal(info)
	if err != nil {
		return result
	}
	result["_meta"] = map[string]any{"kubecube.io/guide": info}
	result["content"] = append(result["content"].([]map[string]any), map[string]any{"type": "text", "text": string(encoded)})
	return result
}

func (g *guidance) add(s Session, name string, args map[string]any) bool {
	tool, ok := s.platformTool(name)
	if !ok || s.Authorize(tool) != nil {
		return false
	}
	g.Next = append(g.Next, map[string]any{"name": name, "arguments": args})
	return true
}
func value(data map[string]any, k string) string          { v, _ := data[k].(string); return v }
func object(data map[string]any, k string) map[string]any { v, _ := data[k].(map[string]any); return v }
func array(data map[string]any, k string) []any           { v, _ := data[k].([]any); return v }

func describeOutcome(s Session, name string, args, data map[string]any) guidance {
	var g guidance
	if id := value(data, "requestId"); id != "" && (name == "get_request" || name == "await_request" || name == "cancel_request" || name == "propose_change" || name == "run_smoke_test" || strings.HasPrefix(name, "request_") || strings.HasPrefix(name, "helm_")) {
		phase := value(data, "phase")
		g.Summary = fmt.Sprintf("Request %s, phase %s.", id, phase)
		g.Details = map[string]any{"requestId": id, "phase": phase, "waitingOn": data["waitingOn"], "links": data["links"]}
		if phase == "Pending" && (data["kind"] == "PermissionRequest" || name == "request_permission") {
			if waiting := array(data, "waitingOn"); len(waiting) == 1 {
				switch waiting[0] {
				case "owner":
					g.Summary += " Waiting for the session owner to decide privately."
				case "reviewer":
					g.Summary += " The owner requested help. Waiting for an authorized reviewer."
				case "platform":
					g.Summary += " Approved. Wait for the platform to issue the temporary grant before reading."
				}
			}
		}
		if data["kind"] == "SmokeTest" || name == "run_smoke_test" {
			g.Summary += " This is a smoke test ID. Keep the separate changeSet from sandbox_apply for rollback."
		}
		if data["kind"] == "ChangeRequest" || strings.HasPrefix(name, "helm_") || name == "propose_change" {
			switch phase {
			case "Applied":
				g.Summary += " Application recorded. Verify the target."
			case "Accepted":
				g.Summary += " Approved. Check the execution status and target before retrying. Only Applied confirms completion."
			case "Rejected", "Cancelled":
				g.Summary += " Closed. No application was confirmed."
			default:
				if name == "propose_change" || s.Mode == ModeSandbox && !strings.HasPrefix(name, "helm_") {
					g.Summary += " Final approval starts platform execution. Check for Applied or a recorded failure before taking further action."
				} else {
					g.Summary += " Submission is separate from application. Follow reviewer and executor steps and verify the Applied phase."
				}
			}
			if name == "helm_rollback" {
				g.Details["targetRevision"] = args["revision"]
			}
		}
		if data["kind"] == "ModificationRequest" || strings.HasPrefix(name, "request_") && name != "request_permission" {
			if target := object(data, "target"); target != nil {
				g.Details["target"] = target
			} else if value(args, "name") != "" {
				g.Details["target"] = map[string]any{"namespace": args["namespace"], "kind": args["kind"], "name": args["name"]}
			}
			g.Details["executor"] = "No executor recorded."
			if mode := value(data, "approvalMode"); mode != "" {
				g.Details["approvalMode"] = mode
			}
			if actor := value(data, "executor"); actor != "" {
				g.Details["executor"] = actor
				g.Summary += " Executor " + actor + "."
			}
			switch phase {
			case "PendingUser":
				g.Summary += " Waiting for the session owner to consent."
			case "PendingAuthority":
				g.Summary += " Waiting for an authorized reviewer to approve this request."
			case "Executing":
				g.Summary += " Await the execution result before retrying."
			case "Applied":
				g.Summary += " Already executed. Verify the result before any further change."
			case "Rejected", "TimedOut", "Cancelled":
				g.Summary += " Closed without approval to proceed."
			case "Failed", "Unknown":
				g.Summary += " Inspect the target and audit record before retrying."
			default:
				g.Summary += " Human review or automatic execution may follow session policy."
			}
		}
		if data["nextAction"] != "done" {
			poll := map[string]any{"id": id}
			read := g.add(s, "get_request", poll)
			wait := g.add(s, "await_request", poll)
			if !read && !wait {
				if !g.add(s, "list_requests", map[string]any{}) {
					g.Summary += " Ask the issuer to track this ID in " + consoleSessions + " or the linked approval record."
				}
			}
			if retry, ok := data["retryAfterSeconds"]; ok {
				g.Details["retryAfterSeconds"] = retry
			}
		}
		return g
	}
	switch name {
	case "describe_group":
		phase, reason := value(data, "phase"), ""
		for _, item := range array(data, "conditions") {
			condition, _ := item.(map[string]any)
			if condition["type"] == "Ready" {
				reason = value(condition, "reason")
				break
			}
		}
		g.Summary = fmt.Sprintf("Group %s: %s (%s).", value(data, "group"), phase, reason)
		switch reason {
		case "NoMembers":
			g.Summary += " Group owner: add a declared member."
		case "InventoryDegraded":
			g.Summary += " Platform operator: inspect inventory reconciliation and cluster access."
		default:
			if phase == "Pending" {
				g.Summary += " Check the Ready condition with the group owner or inventory operator."
			}
		}
		link := "/control/agent/resource-groups"
		ns := value(data, "groupNamespace")
		if ns == "" {
			ns = s.SessionNamespace
		}
		if ns != "" && value(data, "group") != "" {
			link += "/" + url.PathEscape(ns) + "/" + url.PathEscape(value(data, "group"))
		}
		g.Details = map[string]any{"groupPath": link}
	case "get_resource", "list_resources":
		if metadataOnly, _ := data["metadataOnly"].(bool); metadataOnly && name == "get_resource" {
			g.Summary = "Only basic metadata is visible. A full manifest needs a matching get_resource grant."
			return g
		}
		objects := array(data, "items")
		if name == "get_resource" {
			objects = []any{data}
		} else if s.namespaceScope() && objects != nil && len(objects) == 0 {
			g.Summary = "No objects visible to this session matched the query. Check the namespace, kind and selector."
			g.add(s, describeSessionTool, map[string]any{})
			return g
		}
		for i, item := range objects {
			if i >= 20 {
				break
			}
			obj, _ := item.(map[string]any)
			meta := object(obj, "metadata")
			if name == "list_resources" {
				meta = obj
			}
			ns, id := value(meta, "namespace"), value(meta, "name")
			if id == "" || ns == "" {
				continue
			}
			version, kind := value(obj, "apiVersion"), value(obj, "kind")
			if version == "" {
				version = value(args, "apiVersion")
			}
			if kind == "" {
				kind = value(args, "kind")
			}
			target := map[string]any{"namespace": ns, "apiVersion": version, "kind": kind, "name": id}
			if name == "list_resources" {
				g.add(s, "get_resource", target)
			}
			g.add(s, "get_events", target)
			if kind == "Pod" {
				var names []string
				for _, container := range array(object(obj, "spec"), "containers") {
					c, _ := container.(map[string]any)
					if n := value(c, "name"); n != "" {
						names = append(names, n)
						g.add(s, "get_logs", map[string]any{"namespace": ns, "apiVersion": version, "pod": id, "container": n})
					}
				}
				if name == "get_resource" && len(names) > 0 {
					g.Details = map[string]any{"containers": names}
				}
			}
		}
		if len(g.Next) > 0 || g.Details != nil {
			g.Summary = "Available read calls for up to 20 returned objects. Select a named container for logs."
		}
	case "get_logs":
		logs := value(data, "logs")
		count := strings.Count(logs, "\n")
		if logs != "" && !strings.HasSuffix(logs, "\n") {
			count++
		}
		g.Summary = fmt.Sprintf("Returned %d lines from %s. The tail limit does not establish that earlier logs are available.", count, value(data, "pod"))
		g.Details = map[string]any{"returnedLines": count, "tailLimit": data["tailLines"]}
	case "render_member":
		if manifests := array(data, "manifests"); len(manifests) > 0 {
			g.Summary = "Rendered only. Review the output before proposing changes."
			if g.add(s, "validate_change", map[string]any{"manifests": manifests}) {
				g.Summary = "Rendered only. Review the output and use the manifests array as validate_change input."
			}
		}
	case "validate_change":
		if _, logs := data["logs"]; logs {
			g.Summary = "Recent sandbox pod logs only. This is not a validation result."
			break
		}
		if _, inspect := data["resources"]; inspect {
			g.Summary = "Review the sandbox resources and formal changes. Restore unrelated edits, run run_smoke_test with selected Kind/name keys, then validate_change with that same selection."
			break
		}
		if digest := value(data, "changeSet"); digest != "" && value(object(data, "evidence"), "digest") == digest && len(array(data, "changes")) > 0 {
			g.Summary = "Selected changes verified. Pass this exact changeSet, a summary and a stable idempotencyKey to propose_change. Revalidate after any further edit."
			break
		}
		answer := object(data, "answer")
		g.Summary = fmt.Sprintf("Dry run %s, policy %s. Review violations and dryRunError, then validate the corrected manifests again.", value(answer, "dryRun"), value(answer, "policy"))
		g.Details = map[string]any{"violations": data["violations"], "dryRunError": data["dryRunError"], "digest": object(data, "evidence")["digest"]}
	case "sandbox_apply", "sandbox_rollback":
		if value(data, "status") == "Deleted" {
			g.Summary = "Deleted in the sandbox only. This does not propose deletion on the formal target."
			break
		}
		id := value(data, "name")
		if id == "" {
			id = value(data, "changeSet")
		}
		if id != "" {
			g.Summary = "Recorded change set " + id + ". Save this ID to reapply these manifests later. To undo this change use a previously saved change set. Smoke tests use requestId."
			g.add(s, "sandbox_rollback", map[string]any{"changeSet": id})
		}
	case "helm_render_release", "helm_release_diff":
		plan := object(data, "plan")
		binding := object(plan, "binding")
		base := data["baseRevision"]
		g.Summary = fmt.Sprintf("Release %s/%s, base revision %v, %d object changes and %d hook changes. Compare the plan digest before submission.", value(binding, "namespace"), value(binding, "name"), base, len(array(plan, "changes")), len(array(plan, "hookChanges")))
		g.Details = map[string]any{"baseRevision": base, "boundRevision": binding["revision"], "changedObjects": len(array(plan, "changes")), "changedHooks": len(array(plan, "hookChanges")), "planDigest": plan["digest"]}
		if base == nil {
			g.Summary = fmt.Sprintf("Release %s/%s did not report a live base revision. Check the live release revision.", value(binding, "namespace"), value(binding, "name"))
		}
	case "helm_list_releases":
		g.Summary = "Only explicitly bound releases are listed. Check refused entries for inaccessible bindings."
	case "helm_release_values":
		g.Summary = "Values are redacted. Hidden credential fields cannot be reconstructed from this output."
	}
	return g
}
