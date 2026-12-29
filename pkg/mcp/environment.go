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
	"net/http"
	"strings"
	"time"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// Environment tool names. They are the tools the optional agentenv component
// serves, but they are exposed through the resource MCP entry so a session has
// one token and one tools/list surface. A group session can grant individual
// names or the entire family through agent_environment, subject to the same
// capability checks.
const (
	EnvToolDescribe           = "env_describe"
	EnvToolEndpoints          = "env_endpoints"
	EnvToolReset              = "env_reset"
	EnvToolDelete             = "env_delete"
	EnvToolExpose             = "env_expose"
	EnvToolShellExec          = "shell_exec"
	EnvToolProcessStart       = "process_start"
	EnvToolProcessList        = "process_list"
	EnvToolProcessStop        = "process_stop"
	EnvToolServiceLogs        = "service_logs"
	EnvToolFileList           = "file_list"
	EnvToolFileRead           = "file_read"
	EnvToolFileWrite          = "file_write"
	EnvToolBrowserNavigate    = "browser_navigate"
	EnvToolBrowserClick       = "browser_click"
	EnvToolBrowserType        = "browser_type"
	EnvToolBrowserSnapshot    = "browser_snapshot"
	EnvToolBrowserScreenshot  = "browser_screenshot"
	EnvToolBrowserConsole     = "browser_console"
	EnvToolBrowserNetwork     = "browser_network"
	EnvToolBrowserEval        = "browser_eval"
	EnvToolMiddlewareStatus   = "middleware_status"
	EnvToolMiddlewareQuery    = "middleware_query"
	EnvToolMiddlewareReset    = "middleware_reset_seed"
	EnvToolMiddlewareMount    = "middleware_mount"
	environmentToolPathPrefix = "/environment/tools/"

	EnvToolBrowserTargets        = "browser_targets"
	EnvToolBrowserSwitch         = "browser_switch"
	EnvToolBrowserDownloads      = "browser_downloads"
	EnvToolBrowserCancelDownload = "browser_cancel_download"
	EnvToolBrowserUpload         = "browser_upload"
	browserTargetHint            = "Page ID from browser_targets. An unavailable ID fails without selecting another page."
)

// environmentToolNames is the catalogue in a stable order.
func environmentToolNames() []string {
	return []string{
		EnvToolDescribe, EnvToolEndpoints, EnvToolReset, EnvToolDelete, EnvToolExpose,
		EnvToolShellExec, EnvToolProcessStart, EnvToolProcessList, EnvToolProcessStop,
		EnvToolServiceLogs, EnvToolFileList, EnvToolFileRead, EnvToolFileWrite,
		EnvToolBrowserNavigate, EnvToolBrowserClick, EnvToolBrowserType,
		EnvToolBrowserSnapshot, EnvToolBrowserScreenshot, EnvToolBrowserConsole,
		EnvToolBrowserNetwork, EnvToolBrowserEval, EnvToolBrowserTargets, EnvToolBrowserSwitch,
		EnvToolBrowserDownloads, EnvToolBrowserCancelDownload, EnvToolBrowserUpload, EnvToolMiddlewareStatus,
		EnvToolMiddlewareQuery, EnvToolMiddlewareReset, EnvToolMiddlewareMount,
		"verification_start", "verification_status", "verification_cancel",
	}
}

// EnvironmentToolNames returns every environment tool name.
func EnvironmentToolNames() []string {
	return append([]string(nil), environmentToolNames()...)
}

// EnvironmentCapabilityForTool maps an environment tool to the capability a
// session must hold for it. The mapping is the same table the agentenv internal
// execution handler enforces, so a capability cannot be checked at one end and
// forgotten at the other.
func EnvironmentCapabilityForTool(tool string) (appv1.EnvironmentCapability, bool) {
	return scope.EnvironmentCapabilityForTool(tool)
}

// EnvironmentTools is the environment slice of the resource MCP catalogue.
// A deployment merges it into Catalogue so tools/list and tools/call name the
// same tools. Every schema carries an optional env_id locator; when the caller
// omits it the platform selects the session's only bound environment.
//
// The tier is derived from the tool rather than written beside each entry, so a
// tool cannot be filed as a read while it runs a command: the environment
// family is one runtime, and a mislabelled tier would let a read-only session
// reach a write.
func EnvironmentTools() []Tool {
	tools := environmentToolCatalogue()
	for _, qa := range []struct{ name, description string }{
		{"verification_start", "Run the approved QA suite against the selected read-only source."},
		{"verification_status", "Read the status and evidence of this session's verification."},
		{"verification_cancel", "Cancel this session's verification."},
	} {
		schema := environmentSchema(nil, nil)
		if qa.name != "verification_start" {
			schema = environmentSchema(map[string]any{"run_id": environmentStringProp("Run issued to this verification session")}, []string{"run_id"})
		}
		tools = append(tools, Tool{Name: qa.name, Class: ClassSession, Description: qa.description, InputSchema: schema})
	}
	for i := range tools {
		tools[i].Tier = environmentToolTier(tools[i].Name)
	}
	return tools
}

// environmentToolTier is the tier one environment tool belongs to.
func environmentToolTier(tool string) Tier {
	if environmentToolIsReadOnly(tool) {
		return TierRead
	}
	return TierEnvironmentWrite
}

// EnvironmentToolWritesState reports whether one environment tool changes the
// environment rather than only observing it. It is the same classification the
// catalogue's tier uses, exported so the platform's approval gate and the tool
// listing cannot disagree about which calls are side effects.
func EnvironmentToolWritesState(tool string) bool {
	return environmentToolTier(tool) == TierEnvironmentWrite
}

// environmentToolCatalogue is the family's schema table. It carries no tier:
// EnvironmentTools derives each tier from the tool's own name, so the
// classification cannot drift from the schema beside it.
func environmentToolCatalogue() []Tool {
	return []Tool{
		{
			Name:        EnvToolDescribe,
			Class:       ClassSession,
			Description: "Describe status, placement and bindings. Use the same /mcp session for environment tools. Exposed application endpoints are for debugging only.",
			InputSchema: environmentSchema(nil, nil),
		},
		{
			Name:        EnvToolEndpoints,
			Class:       ClassSession,
			Description: "List application debugging URLs. Keep calling tools through /mcp with your current session. Do not send a session token to a debugging URL.",
			InputSchema: environmentSchema(nil, nil),
		},
		{
			Name:        EnvToolReset,
			Class:       ClassSession,
			Description: "Reset only the selected parts of an environment. Choose at least one action. All actions are off by default.",
			InputSchema: environmentSchema(map[string]interface{}{
				"preview":                environmentBoolProp("Set true to inspect the selected actions, repositories, seed aliases, hooks and revision without running them. Confirm scope before executing."),
				"reset_git":              resetFlag("Discard uncommitted changes and remove untracked, non-ignored files in every configured Git checkout."),
				"reset_middlewares":      resetFlag("Re-run all eligible dedicated SQL seeds. This never runs reset hooks."),
				"reset_browser":          resetFlag("Clear cookies, cache and storage in the browser sidecar."),
				"reset_hooks":            environmentStringArrayProp("Run reset hooks only for the listed binding aliases. Shared hooks can change data used by other environments."),
				"reset_script":           resetFlag("Run the environment template's reset script."),
				"reapply_network_policy": resetFlag("Re-render the environment NetworkPolicy from its record and template."),
				"preview_revision":       environmentStringProp("Optional revision from a reset preview. If it changed, review a fresh preview before retrying."),
			}, nil),
		},
		{
			Name:        EnvToolDelete,
			Class:       ClassSession,
			Description: "Delete the environment, remove runtime resources and revoke scoped credentials. Review preview=true first.",
			InputSchema: environmentSchema(map[string]interface{}{"preview": environmentBoolProp("Return the target, resource inventory and bindings without deleting them.")}, nil),
		},
		{
			Name:        EnvToolExpose,
			Class:       ClassSession,
			Description: "Expose a runtime port or dedicated middleware through a gateway.",
			InputSchema: environmentSchema(map[string]interface{}{
				"preview":            environmentBoolProp("Review the target, gateway type and requested access before exposing it."),
				"target_type":        environmentStringProp("runtime_port or middleware"),
				"target":             environmentStringProp("runtime port or middleware alias"),
				"gateway_type":       environmentStringProp("nodeport (default) or ingress"),
				"node_port":          environmentIntegerProp("optional fixed NodePort"),
				"ingress_host":       environmentStringProp("ingress host"),
				"ingress_class":      environmentStringProp("ingress class"),
				"ingress_tls_secret": environmentStringProp("ingress TLS secret"),
			}, []string{"target_type", "target"}),
		},
		{
			Name:        EnvToolShellExec,
			Class:       ClassSession,
			Description: "Run a shell command in the selected environment's runtime Pod and return exit code, stdout and stderr.",
			InputSchema: environmentSchema(map[string]interface{}{
				"command": map[string]interface{}{
					"description": `Use an argv array for both shell_exec and process_start, e.g. ["go","version"]. Only shell_exec also accepts a shell string.`,
					"oneOf":       []interface{}{environmentStringArrayProp(""), environmentStringProp("")},
				},
				"cwd":             environmentStringProp("workspace-relative working directory"),
				"timeout_seconds": map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 300, "description": "default 60, at most 300"},
				"env":             environmentStringMapProp("extra environment variables"),
			}, []string{"command"}),
		},
		{
			Name:        EnvToolProcessStart,
			Class:       ClassSession,
			Description: `Start a background process, e.g. {"name":"app","command":["npm","start"]}. Copy process_id into service_logs or process_stop. Names can repeat.`,
			InputSchema: environmentSchema(map[string]interface{}{
				"name":    environmentStringProp("label for the process"),
				"command": environmentStringArrayProp("argv array"),
				"cwd":     environmentStringProp("workspace-relative working directory"),
				"env":     environmentStringMapProp("extra environment variables"),
			}, []string{"name", "command"}),
		},
		{
			Name:        EnvToolProcessList,
			Class:       ClassSession,
			Description: "List managed background processes and their status in the selected environment.",
			InputSchema: environmentSchema(nil, nil),
		},
		{
			Name:        EnvToolProcessStop,
			Class:       ClassSession,
			Description: "Stop a managed background process in the selected environment.",
			InputSchema: environmentSchema(map[string]interface{}{
				"process_id":    environmentStringProp("process id from process_list"),
				"signal":        environmentStringProp("TERM (default), INT, HUP, KILL"),
				"grace_seconds": environmentIntegerProp("default 5"),
			}, []string{"process_id"}),
		},
		{
			Name:        EnvToolServiceLogs,
			Class:       ClassSession,
			Description: "Return the last lines of a managed process's combined stdout/stderr.",
			InputSchema: environmentSchema(map[string]interface{}{
				"process_id": environmentStringProp("process id from process_list"),
				"tail":       environmentIntegerProp("number of trailing lines, default 200"),
			}, []string{"process_id"}),
		},
		{
			Name:        EnvToolFileList,
			Class:       ClassSession,
			Description: "List workspace files in the selected environment up to a depth.",
			InputSchema: environmentSchema(map[string]interface{}{
				"path":       environmentStringProp("workspace-relative directory, default the workspace root"),
				"depth":      environmentIntegerProp("levels below the directory, default 1"),
				"ignore_git": environmentBoolProp("skip .git"),
			}, nil),
		},
		{
			Name:        EnvToolFileRead,
			Class:       ClassSession,
			Description: "Read a workspace file. The complete encoded JSON response must fit within 4 MiB, including escaping and metadata. Base64 adds about one third. Read smaller portions using shell_exec for larger files.",
			InputSchema: environmentSchema(map[string]interface{}{
				"path":     environmentStringProp("workspace-relative file path"),
				"encoding": map[string]interface{}{"type": "string", "enum": []string{"utf8", "base64"}, "description": "default auto-detect"},
			}, []string{"path"}),
		},
		{
			Name:        EnvToolFileWrite,
			Class:       ClassSession,
			Description: "Write a workspace file in the selected environment atomically.",
			InputSchema: environmentSchema(map[string]interface{}{
				"path":          environmentStringProp("workspace-relative file path"),
				"content":       environmentStringProp("file content"),
				"encoding":      map[string]interface{}{"type": "string", "enum": []string{"utf8", "base64"}},
				"mkdir_parents": environmentBoolProp("create parent directories"),
			}, []string{"path", "content"}),
		},
		{
			Name:        EnvToolBrowserNavigate,
			Class:       ClassSession,
			Description: "Navigate the selected environment's browser sidecar to a URL and wait for load.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id":  environmentStringProp(browserTargetHint),
				"url":        environmentStringProp("absolute URL, e.g. http://127.0.0.1:5173"),
				"wait_until": environmentStringProp("load (default) or none"),
				"timeout_ms": environmentIntegerProp("default 15000"),
			}, []string{"url"}),
		},
		{
			Name:        EnvToolBrowserClick,
			Class:       ClassSession,
			Description: "Click an element in the selected environment's browser sidecar by CSS selector or viewport coordinates.",
			InputSchema: clickSchema(map[string]interface{}{
				"target_id":  environmentStringProp(browserTargetHint),
				"draft_only": environmentBoolProp("Restrict actions to draft preparation. Always enforced in Work."),
				"selector":   environmentStringProp("CSS selector"),
				"x":          map[string]interface{}{"type": "number", "description": "viewport x"},
				"y":          map[string]interface{}{"type": "number", "description": "viewport y"},
			}),
		},
		{
			Name:        EnvToolBrowserType,
			Class:       ClassSession,
			Description: "Type text into an element of the selected environment's browser sidecar.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id":   environmentStringProp(browserTargetHint),
				"draft_only":  environmentBoolProp("Restrict actions to draft preparation. Always enforced in Work."),
				"selector":    environmentStringProp("CSS selector of an input or textarea"),
				"text":        environmentStringProp("text to type"),
				"clear":       map[string]interface{}{"type": "boolean", "default": true, "description": "Clear before typing. Pass false to append without clearing the field."},
				"press_enter": environmentBoolProp("press Enter afterwards"),
			}, []string{"selector", "text"}),
		},
		{
			Name:        EnvToolBrowserSnapshot,
			Class:       ClassSession,
			Description: "Return page URL, title, interactive elements, accessibility tree and truncated flag.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id": environmentStringProp(browserTargetHint),
				"max_chars": environmentIntegerProp("maximum outline size, default 32000"),
			}, nil),
		},
		{
			Name:        EnvToolBrowserScreenshot,
			Class:       ClassSession,
			Description: "Capture a PNG image with its artifact path and page details. Full-page captures may be slower and larger.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id": environmentStringProp(browserTargetHint),
				"run_id":    environmentStringProp("Active Run started by this user in this environment"),
				"full_page": environmentBoolProp("capture the whole page"),
				"save_as":   environmentStringProp("file name for the artifact"),
			}, nil),
		},
		{
			Name:        EnvToolBrowserConsole,
			Class:       ClassSession,
			Description: "Return recent console messages, page information and truncation state. Set clear=true to discard buffered messages.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id": environmentStringProp(browserTargetHint),
				"limit":     environmentIntegerProp("default 50"),
				"clear":     environmentBoolProp("Discard buffered messages and return the cleared status."),
			}, nil),
		},
		{
			Name:        EnvToolBrowserNetwork,
			Class:       ClassSession,
			Description: "Return recent requests for the browser, the current page and truncation flag. Use only_errors=true for failed requests.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id":   environmentStringProp(browserTargetHint),
				"limit":       environmentIntegerProp("default 50"),
				"only_errors": environmentBoolProp("only 4xx/5xx and failed requests"),
			}, nil),
		},
		{
			Name:        EnvToolBrowserEval,
			Class:       ClassSession,
			Description: "Evaluate a JavaScript expression and return its JSON value, page URL and title.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id":  environmentStringProp(browserTargetHint),
				"expression": environmentStringProp("JavaScript expression"),
			}, []string{"expression"}),
		},
		{
			Name:        EnvToolBrowserTargets,
			Class:       ClassSession,
			Description: "List browser pages with target_id, title, URL and active state.",
			InputSchema: environmentSchema(nil, nil),
		},
		{
			Name:        EnvToolBrowserSwitch,
			Class:       ClassSession,
			Description: "Activate one browser page by ID.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id": environmentStringProp(browserTargetHint),
			}, []string{"target_id"}),
		},
		{
			Name:        EnvToolBrowserDownloads,
			Class:       ClassSession,
			Description: "Start tracking before triggering a page download. Poll by GUID until completed, canceled or failed. Only completed files have a verified path and SHA-256.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id": environmentStringProp(browserTargetHint),
				"guid":      environmentStringProp("Optional download ID from this page"),
			}, []string{"target_id"}),
		},
		{
			Name:        EnvToolBrowserCancelDownload,
			Class:       ClassSession,
			Description: "Request cancellation of one active download. Poll browser_downloads for its terminal state.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id": environmentStringProp(browserTargetHint),
				"guid":      environmentStringProp("Download ID from this page"),
			}, []string{"target_id", "guid"}),
		},
		{
			Name:        EnvToolBrowserUpload,
			Class:       ClassSession,
			Description: "Select one allowed file in an input. Verify receipt separately and wait for human confirmation before final submission.",
			InputSchema: environmentSchema(map[string]interface{}{
				"target_id": environmentStringProp(browserTargetHint),
				"selector":  environmentStringProp("CSS selector of a file input"),
				"path":      environmentStringProp("Completed .agentenv/browser/downloads/<guid> for this page or a prepared .agentenv/browser/uploads/<name> file"),
			}, []string{"target_id", "selector", "path"}),
		},
		{
			Name:        EnvToolMiddlewareStatus,
			Class:       ClassSession,
			Description: "Report liveness of every middleware instance bound to the selected environment.",
			InputSchema: environmentSchema(nil, nil),
		},
		{
			Name:        EnvToolMiddlewareQuery,
			Class:       ClassSession,
			Description: "Run a statement against a middleware bound to the selected environment. Credentials come from the environment, never from the arguments.",
			InputSchema: environmentSchema(map[string]interface{}{
				"alias": environmentStringProp("binding alias, e.g. mysql or cache"),
				"query": environmentStringProp("SQL statement(s) or a Redis command"),
			}, []string{"alias", "query"}),
		},
		{
			Name:        EnvToolMiddlewareReset,
			Class:       ClassSession,
			Description: "Re-run the SQL seed for one dedicated middleware binding. For reset hooks, select aliases in env_reset.reset_hooks.",
			InputSchema: environmentSchema(map[string]interface{}{
				"alias": map[string]interface{}{
					"type":        "string",
					"pattern":     `\S`,
					"description": "Non-empty alias of a dedicated binding with a SQL seed.",
				},
			}, []string{"alias"}),
		},
		{
			Name:        EnvToolMiddlewareMount,
			Class:       ClassSession,
			Description: "Use catalog or list to inspect choices, create with template, attach with shared_instance_id, or detach with alias. A mount can be accepted, ready, or timed out while still provisioned. Check list before retrying.",
			InputSchema: mountSchema(map[string]interface{}{
				"action": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"catalog", "list", "create", "attach", "detach"},
					"description": "catalog, list, create, attach or detach",
				},
				"template":           environmentStringProp("middleware template name for create"),
				"alias":              environmentStringProp("Required for detach. Automatically generated when omitted for create or attach."),
				"shared_instance_id": environmentIntegerProp("shared middleware instance ID for attach"),
				"spec_override": map[string]interface{}{
					"type":                 "object",
					"description":          "template spec overrides for create",
					"additionalProperties": true,
				},
				"wait_ready":       environmentBoolProp("wait for readiness (default true)"),
				"wait_timeout_sec": environmentIntegerProp("readiness timeout in seconds"),
				"reset_hook":       environmentStringProp("optional reset hook for attach"),
			}),
		},
	}
}

// EnvironmentRoutes maps the environment tools to the platform's agent API.
// A deployment merges this into RoutesFor so a tool call and its endpoint are
// one table.
func EnvironmentRoutes() map[string]Route {
	routes := make(map[string]Route, len(environmentToolNames()))
	add := func(tool string) {
		routes[tool] = Route{
			Method: http.MethodPost,
			Path: func(_ Session, _ json.RawMessage) (string, error) {
				return agentapi.Prefix + environmentToolPathPrefix + tool, nil
			},
		}
	}
	for _, name := range environmentToolNames() {
		add(name)
	}
	for _, table := range gatewayCatalogues {
		for name := range table {
			add(name)
		}
	}
	return routes
}

// EnvironmentTarget is one environment anchor as the resource MCP decision
// sees it. It is read live from the member cluster for each call: a target
// whose anchor lost its group label is no longer a GroupMember and is refused.
type EnvironmentTarget struct {
	AnchorUID           string
	ResourceVersion     string
	Namespace           string
	Name                string
	EnvironmentID       string
	EnvironmentName     string
	TemplateName        string
	MiddlewareTemplates []string
	Labels              map[string]string
	GroupMember         bool
}

// EnvironmentDecision is the result of resolving one environment tool call.
//
// It carries the unified outcome rather than a bare boolean because a tool
// refused by a group's operation ceiling is not the same answer as a tool the
// session may not use at all: the first can be approved and the second cannot.
// A caller that only reads Allowed therefore never runs a side effect the
// ceiling withheld.
type EnvironmentDecision struct {
	Allowed    bool
	Reason     string
	Target     EnvironmentTarget
	Capability appv1.EnvironmentCapability

	// Outcome is the unified answer a preview, a call and an approval flow all
	// quote. It is Denied when no flow could ever allow the call, and
	// ApprovalRequired or ChangeRequired when a group ceiling demands one.
	Outcome scope.Outcome
}

// Executable reports whether the call may run now. A decision whose outcome
// names a flow is not executable, so a caller cannot mistake "wait for a
// person" for "allowed to write".
func (d EnvironmentDecision) Executable() bool {
	return d.Allowed && d.Outcome.Executable()
}

// environmentToolIsReadOnly reports whether one environment tool only observes:
// it runs no command, writes no file, starts or stops no process and changes no
// runtime or middleware state, so a session that may only read inside its
// environments can call it. Everything else in the family is a side effect and
// is classified as TierEnvironmentWrite.
func environmentToolIsReadOnly(tool string) bool {
	switch tool {
	case EnvToolDescribe, EnvToolEndpoints,
		EnvToolProcessList, EnvToolServiceLogs,
		EnvToolFileList, EnvToolFileRead,
		EnvToolBrowserSnapshot, EnvToolBrowserScreenshot, EnvToolBrowserConsole, EnvToolBrowserNetwork, EnvToolBrowserTargets,
		EnvToolMiddlewareStatus, "verification_status":
		return true
	default:
		return false
	}
}

// DecideEnvironmentCall answers whether one session may run one environment
// tool against one selected environment. It is deliberately pure: the caller
// reads the live session, group and anchor inventory and passes them in, which
// keeps the policy testable without a cluster.
//
// The order is the design's: session identity and scope, the environment
// capability, the session tool allowlist, the selected environment (including
// current group membership), the group's template policy and finally the
// group/session environment capability ceiling.
func DecideEnvironmentCall(session *appv1.AgentSession, group *appv1.ResourceGroup, tool, envID string, targets []EnvironmentTarget, now time.Time) (EnvironmentDecision, error) {
	decision := EnvironmentDecision{}
	// Every early return below is a refusal that no flow can satisfy. Setting
	// the unified outcome through one helper keeps a refusal readable: a caller
	// that quoted an empty outcome would be describing a refusal it cannot name.
	refuse := func(reason string) {
		decision.Allowed = false
		decision.Outcome = scope.OutcomeDenied
		decision.Reason = reason
	}
	capability, known := EnvironmentCapabilityForTool(tool)
	if !known {
		refuse(fmt.Sprintf("%s is not an environment tool", tool))
		return decision, nil
	}
	decision.Capability = capability
	if session == nil {
		refuse("no session was established")
		return decision, nil
	}
	if session.Status.Phase != appv1.SessionPhaseReady {
		refuse(fmt.Sprintf("the session is %s, and an environment tool needs a Ready session", session.Status.Phase))
		return decision, nil
	}
	if session.Status.ExpiresAt == nil || session.Status.ExpiresAt.IsZero() {
		refuse("the session has no expiry, and a session without one is not trusted")
		return decision, nil
	}
	if !now.Before(session.Status.ExpiresAt.Time) {
		refuse("the session has expired")
		return decision, nil
	}
	facts, err := scope.FactsOf(session)
	if err != nil {
		return decision, err
	}
	if !facts.Scoped {
		refuse("legacy resource-group sessions do not receive the unified environment surface; migrate the session to an explicit scope")
		return decision, nil
	}
	if facts.Scope.Kind != scope.KindResourceGroup {
		refuse(fmt.Sprintf("a %s session cannot execute environment tools; an environment is a resource-group resource", facts.Scope.Kind))
		return decision, nil
	}
	if !scope.HasCapability(facts.Capabilities, scope.CapabilityEnvironment) {
		refuse("the session is not granted the environment capability")
		return decision, nil
	}
	if group == nil {
		refuse("the session's resource group could not be read")
		return decision, nil
	}
	if groupUID := string(group.UID); groupUID != "" && groupUID != facts.Scope.Ref.UID {
		refuse("the session's resource group has been replaced")
		return decision, nil
	}
	if !sessionAllowsEnvironmentTool(session, tool) {
		refuse(fmt.Sprintf("the session tool allowlist does not include %s", tool))
		return decision, nil
	}

	permissions := permissionsOf(session, facts)
	cluster := permissionCluster(session, facts, group)
	operation := EnvironmentSessionOperation(permissions, tool)
	permissionRefused := false
	allowed := make([]EnvironmentTarget, 0, len(targets))
	for _, target := range targets {
		if !target.GroupMember {
			continue
		}
		permitted, added := scope.SessionOperationAllowed(permissions, cluster, appv1.GroupVersion.Group,
			resourcegroup.AnchorKind, target.Namespace, target.Name, target.AnchorUID, operation)
		if !permitted {
			permissionRefused = true
			continue
		}
		if !selectionAllowsEnvironment(facts.Selection.Normalized(), target) && !added {
			continue
		}
		allowed = append(allowed, target)
	}
	if envID == "" {
		switch len(allowed) {
		case 0:
			if permissionRefused {
				refuse(fmt.Sprintf("the session permissions do not allow %s on the selected environments", tool))
				return decision, nil
			}
			refuse("the session selects no environment that is currently bound to its resource group")
			return decision, nil
		case 1:
		default:
			refuse("the session selects more than one environment, so env_id is required. " + environmentChoices(allowed, group))
			return decision, nil
		}
	}
	chosen := EnvironmentTarget{}
	found := false
	for _, target := range allowed {
		if envID == "" || target.EnvironmentID == envID || target.AnchorUID == envID || target.Name == envID {
			if found {
				refuse("ambiguous environment alias. Use a unique env_id. " + environmentChoices(allowed, group))
				return decision, nil
			}
			chosen = target
			found = true
		}
	}
	if !found {
		if envID == "" {
			refuse("the session selects no environment that is currently bound to its resource group")
		} else if permissionRefused {
			refuse(fmt.Sprintf("environment %q is not selected by this session, is no longer bound to its resource group, or is not allowed by the session permissions", envID))
		} else {
			refuse(fmt.Sprintf("environment %q is not selected by this session or is no longer bound to its resource group", envID))
		}
		return decision, nil
	}
	if chosen.EnvironmentID == "" {
		refuse("the environment anchor records no environment id, so the platform cannot address its runtime")
		return decision, nil
	}
	if !group.Spec.TemplatePolicy.AllowsEnvironmentTemplate(chosen.TemplateName) {
		refuse(fmt.Sprintf("environment template %q is not allowed by the resource group's current template policy", chosen.TemplateName))
		return decision, nil
	}
	for _, template := range chosen.MiddlewareTemplates {
		if !group.Spec.TemplatePolicy.AllowsMiddlewareTemplate(template) {
			refuse(fmt.Sprintf("middleware template %q is not allowed by the resource group's current template policy", template))
			return decision, nil
		}
	}
	if capability == appv1.EnvironmentCapabilityVerifyReadonlySource && !verificationAllowed(session, group) {
		refuse("verification requires an explicit group policy and an isolated QA session")
		return decision, nil
	}
	if !group.Spec.EnvironmentPolicy.Allows(capability) {
		refuse(fmt.Sprintf("the resource group's environment policy does not allow %s", capability))
		return decision, nil
	}
	if len(session.Spec.EnvironmentCapabilities) > 0 && !environmentCapabilitiesContain(session.Spec.EnvironmentCapabilities, capability) {
		refuse(fmt.Sprintf("the session is not granted the environment capability %s", capability))
		return decision, nil
	}
	if outcome, reason := environmentOperationLimitOutcome(group, tool); !outcome.Executable() {
		// A ceiling that demands a person or a change request is a state the
		// caller has to see, not a silent refusal: the environment handler
		// forwards nothing while the outcome is not executable, and the
		// preview names the flow the same way.
		if outcome == scope.OutcomeDenied {
			// A prohibition names no target. Naming one would read as a
			// partial allow, and a caller could act on the environment it
			// was just told it may not touch.
			refuse(reason)
			return decision, nil
		}
		decision.Allowed = false
		decision.Outcome = outcome
		decision.Reason = reason
		// A flow needs the target: the approval or the change request has to
		// say which environment it is about.
		decision.Target = chosen
		return decision, nil
	}

	decision.Allowed = true
	decision.Outcome = scope.OutcomeAllowed
	decision.Target = chosen
	return decision, nil
}

// EffectiveEnvironmentCapabilities lists the environment capabilities a
// scoped session can use under its group's ceiling. The grant issued to
// agentenv carries this list, so the execution service can refuse a tool whose
// capability was never effective even if the signed tool name were wrong.
func EffectiveEnvironmentCapabilities(session *appv1.AgentSession, group *appv1.ResourceGroup) []appv1.EnvironmentCapability {
	if session == nil || group == nil {
		return nil
	}
	all := []appv1.EnvironmentCapability{
		appv1.EnvironmentCapabilityStatus,
		appv1.EnvironmentCapabilityAccess,
		appv1.EnvironmentCapabilityFileRead,
		appv1.EnvironmentCapabilityFileWrite,
		appv1.EnvironmentCapabilityShell,
		appv1.EnvironmentCapabilityProcess,
		appv1.EnvironmentCapabilityBrowser,
		appv1.EnvironmentCapabilityMiddlewareStatus,
		appv1.EnvironmentCapabilityMiddlewareQuery,
		appv1.EnvironmentCapabilityMiddlewareMount,
		appv1.EnvironmentCapabilityReset,
		appv1.EnvironmentCapabilityDelete,
		appv1.EnvironmentCapabilityExposePort,
	}
	if verificationAllowed(session, group) {
		all = append(all, appv1.EnvironmentCapabilityVerifyReadonlySource)
	}
	out := make([]appv1.EnvironmentCapability, 0, len(all))
	for _, capability := range all {
		if !group.Spec.EnvironmentPolicy.Allows(capability) {
			continue
		}
		if len(session.Spec.EnvironmentCapabilities) > 0 && !environmentCapabilitiesContain(session.Spec.EnvironmentCapabilities, capability) {
			continue
		}
		out = append(out, capability)
	}
	return out
}

// EnvironmentToolsForSession is the discovery half: the environment tools a
// session may be offered. The call half still re-resolves the target and
// capabilities, because a discovered tool is not an authorization.
func EnvironmentToolsForSession(session *appv1.AgentSession, group *appv1.ResourceGroup) []Tool {
	if session == nil {
		return nil
	}
	facts, err := scope.FactsOf(session)
	if err != nil || !facts.Scoped || facts.Scope.Kind != scope.KindResourceGroup || !scope.HasCapability(facts.Capabilities, scope.CapabilityEnvironment) {
		return nil
	}
	allowedCaps := EffectiveEnvironmentCapabilities(session, group)
	allowed := make(map[appv1.EnvironmentCapability]bool, len(allowedCaps))
	for _, capability := range allowedCaps {
		allowed[capability] = true
	}
	tools := EnvironmentTools()
	out := make([]Tool, 0, len(tools))
	for _, tool := range tools {
		if !sessionAllowsEnvironmentTool(session, tool.Name) {
			continue
		}
		capability, ok := EnvironmentCapabilityForTool(tool.Name)
		if !ok || !sessionAllowsEnvironmentTool(session, tool.Name) {
			continue
		}
		if group == nil && capability == appv1.EnvironmentCapabilityVerifyReadonlySource || group != nil && !allowed[capability] {
			continue
		}
		if len(session.Spec.EnvironmentCapabilities) > 0 && !environmentCapabilitiesContain(session.Spec.EnvironmentCapabilities, capability) {
			continue
		}
		// A tool the group's ceiling withholds from direct execution is not
		// offered: this surface never performs an unapproved side effect, and
		// offering a tool whose every call would be refused is a promise the
		// catalogue cannot keep.
		if group != nil {
			if outcome, _ := environmentOperationLimitOutcome(group, tool.Name); !outcome.Executable() {
				continue
			}
		}
		if !environmentToolPermissionAllows(permissionsOf(session, facts), permissionCluster(session, facts, group), tool.Name) {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// environmentOperationLimitOutcome applies the group's operation ceilings to
// one environment tool. Environment tools execute directly, so a Manual or
// ChangeRequest ceiling cannot be satisfied by this call; it is reported as
// the flow it demands rather than executed, and the caller refuses to forward
// the side effect until that flow has completed. The combination rule is the
// shared permission vocabulary's, so the preview and the call cannot disagree.
func environmentOperationLimitOutcome(group *appv1.ResourceGroup, tool string) (scope.Outcome, string) {
	if group == nil {
		return scope.OutcomeAllowed, ""
	}
	capability, ok := EnvironmentCapabilityForTool(tool)
	if !ok {
		return scope.OutcomeAllowed, ""
	}
	operation, ok := scope.ApprovalOperationForEnvironmentCapability(capability)
	if !ok {
		return scope.OutcomeAllowed, ""
	}
	return scope.OutcomeForOperationLimits(operation, group.Spec.OperationLimits)
}

func verificationAllowed(session *appv1.AgentSession, group *appv1.ResourceGroup) bool {
	return session.IsVerificationSession() && session.DeletionTimestamp == nil && group != nil && group.UID != "" &&
		group.DeletionTimestamp == nil && group.Status.Phase == appv1.GroupPhaseReady &&
		group.Spec.EnvironmentPolicy.Allows(appv1.EnvironmentCapabilityVerifyReadonlySource)
}

func sessionAllowsEnvironmentTool(session *appv1.AgentSession, tool string) bool {
	if appv1.IsVerificationTool(appv1.ToolName(tool)) || appv1.HasVerificationTool(session.Spec.Tools) {
		return session.IsVerificationSession() && appv1.IsVerificationTool(appv1.ToolName(tool))
	}
	for _, allowed := range session.Spec.Tools {
		if allowed == appv1.ToolAgentEnvironment {
			return true
		}
		if tool != "" && string(allowed) == tool {
			return true
		}
	}
	return false
}

func environmentCapabilitiesContain(capabilities []appv1.EnvironmentCapability, want appv1.EnvironmentCapability) bool {
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}

func selectionAllowsEnvironment(selection scope.Selection, target EnvironmentTarget) bool {
	switch selection.Normalized().Mode {
	case scope.SelectionAll:
		return true
	case scope.SelectionExplicit:
		for _, selected := range selection.Resources {
			// An explicit selection is bound by UID. A name-only entry is not
			// allowed to follow a deleted and recreated object.
			if selected.UID == "" || selected.UID != target.AnchorUID {
				continue
			}
			if selected.Kind != "" && selected.Kind != resourcegroup.AnchorKind {
				continue
			}
			if selected.APIVersion != "" && !strings.HasPrefix(selected.APIVersion, appv1.GroupVersion.Group+"/") {
				continue
			}
			if selected.Name != "" && selected.Name != target.Name && selected.Name != target.EnvironmentID {
				continue
			}
			if selected.Namespace != "" && selected.Namespace != target.Namespace {
				continue
			}
			return true
		}
		return false
	case scope.SelectionDynamic:
		if len(selection.Kinds) == 0 && len(selection.MatchLabels) == 0 {
			return false
		}
		if len(selection.Kinds) > 0 {
			matched := false
			for _, kind := range selection.Kinds {
				switch kind {
				case resourcegroup.AnchorKind:
					matched = true
				case appv1.GroupVersion.Group + "/" + appv1.GroupVersion.Version + "/" + resourcegroup.AnchorKind:
					matched = true
				}
				if matched {
					break
				}
			}
			if !matched {
				return false
			}
		}
		for key, value := range selection.MatchLabels {
			if target.Labels[key] != value {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func environmentChoices(targets []EnvironmentTarget, group *appv1.ResourceGroup) string {
	choices := []string{}
	for _, target := range targets {
		if target.EnvironmentID == "" || !group.Spec.TemplatePolicy.AllowsEnvironmentTemplate(target.TemplateName) {
			continue
		}
		choices = append(choices, fmt.Sprintf("%s/%s (env_id=%s)", target.Namespace, target.Name, target.EnvironmentID))
	}
	if len(choices) == 0 {
		return "No eligible target is available."
	}
	return "Available targets: " + strings.Join(choices, ", ")
}

func clickSchema(properties map[string]interface{}) map[string]interface{} {
	s := environmentSchema(properties, nil)
	s["oneOf"] = []any{
		map[string]any{"required": []string{"selector"}, "not": map[string]any{"anyOf": []any{map[string]any{"required": []string{"x"}}, map[string]any{"required": []string{"y"}}}}},
		map[string]any{"required": []string{"x", "y"}, "not": map[string]any{"required": []string{"selector"}}},
	}
	return s
}

func mountSchema(properties map[string]interface{}) map[string]interface{} {
	s := environmentSchema(properties, []string{"action"})
	options := []any{}
	examples := []any{}
	for _, item := range []struct {
		action, required string
		example          any
	}{{"catalog", "", nil}, {"list", "", nil}, {"create", "template", "mysql"}, {"attach", "shared_instance_id", 42}, {"detach", "alias", "cache"}} {
		clause := map[string]any{"properties": map[string]any{"action": map[string]any{"const": item.action}}}
		example := map[string]any{"action": item.action}
		if item.required != "" {
			clause["required"] = []string{item.required}
			example[item.required] = item.example
		}
		options = append(options, clause)
		examples = append(examples, example)
	}
	s["oneOf"] = options
	s["examples"] = examples
	return s
}

func environmentSchema(properties map[string]interface{}, required []string) map[string]interface{} {
	if properties == nil {
		properties = map[string]interface{}{}
	}
	properties["env_id"] = environmentStringProp("Environment selected by this session. Optional when the session selects exactly one environment; required when it selects more than one.")
	return schema(properties, required)
}

func environmentStringProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": description}
}

func environmentIntegerProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "integer", "description": description}
}

func environmentBoolProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "boolean", "description": description}
}

func resetFlag(description string) map[string]interface{} {
	return map[string]interface{}{"type": "boolean", "description": description, "default": false}
}

func environmentStringArrayProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":        "array",
		"description": description,
		"items":       map[string]interface{}{"type": "string"},
	}
}

func environmentStringMapProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":                 "object",
		"description":          description,
		"additionalProperties": map[string]interface{}{"type": "string"},
	}
}
