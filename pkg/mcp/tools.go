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

// Package mcp is the surface an external agent reaches the platform through:
// the tools the server advertises, the scope a session's token carries, and the
// JSON-RPC dispatch between them.
//
// It holds no cluster credential and makes no authorization decision of its
// own. The scope gate below narrows what a session may ask for; the platform
// decides what may happen, and the sandbox decides where it may happen. That
// division is the point: a surface that could widen a scope would be the whole
// boundary, and one that only narrows it can be replaced without moving the
// boundary.
package mcp

// Tier is what a tool does, and therefore who may call it. The tiers exist so
// that a session's mode can be enforced without the server knowing what each
// tool is for.
type Tier string

const (
	// TierRead reads what the group holds.
	TierRead Tier = "read"

	// TierPropose renders and validates a change without applying it.
	TierPropose Tier = "propose"

	// TierSandboxWrite applies inside the session's sandbox. There is no tier
	// that writes to a production group: a change reaches one only when a human
	// lands it through the channel that already owns those resources.
	TierSandboxWrite Tier = "sandbox-write"

	// TierEnvironmentWrite runs a side effect inside a selected agent
	// environment: a file write, a shell command, a process, a browser action,
	// a middleware change or an environment lifecycle change.
	//
	// It is deliberately not TierRead. The environment family is one catalogue
	// served by one runtime, so a write tool filed under read would be callable
	// by a session that can only read, which is exactly the overreach the tier
	// vocabulary exists to prevent. It is not TierSandboxWrite either: a sandbox
	// is where a session drafts its own changes, while an environment is a
	// selected group resource that a sandbox-less session may hold, so the gate
	// is the session's environment capability and the group's environment
	// policy rather than a sandbox identity.
	TierEnvironmentWrite Tier = "environment-write"

	// TierSubmit hands a validated change to a human.
	TierSubmit Tier = "submit"

	// TierOperation calls a direct resource operation (apply, delete or exec)
	// that an operation authorization permits. A readonly session never reaches
	// this tier; a sandbox session still needs the authorization itself.
	TierOperation Tier = "operation"
)

// Class is which of the four decision rules a tool falls under.
//
// The tier says what a tool does; the class says what has to be checked before
// it may be called, and the two are deliberately not the same table. Session
// control spans two tiers (a read and two submissions), and the resource class
// spans two as well, so a check that read the tier alone would either miss a
// submission or refuse a render.
type Class string

const (
	// ClassSession is session control: the call acts on the session and its own
	// requests, and is never checked against an object-level authorization.
	ClassSession Class = "S"

	// ClassResource is a resource access: the call is checked against the
	// group's membership for the target it names.
	ClassResource Class = "R"

	// ClassSandbox is a sandbox write: the mode is the gate, and there is no
	// authorization object that could grant it.
	ClassSandbox Class = "W"

	// ClassSubmit is a submission: it produces a record a person decides, and
	// writes nothing to the members itself.
	ClassSubmit Class = "T"

	// ClassOperation is a direct resource operation: apply, delete or exec.
	// Its authority is an operation authorization with the direct execution
	// mode, never the session mode alone.
	ClassOperation Class = "O"
)

// Tool is one tool the server advertises.
type Tool struct {
	Name        string
	Class       Class
	Tier        Tier
	Description string
	InputSchema map[string]interface{}
}

// Catalogue holds the resource tool vocabulary. Sessions with an explicit
// AgentEnv gateway grant separately select a scope-specific native catalogue.
//
// The order is the API's own tool list (pkg/apis/app/v1's ToolNames), so the
// catalogue a client reads and the allowlist a session records cannot disagree
// about which tools exist.
//
// The names, classes and tiers are the design's; the input schemas are the
// initial shape of the contract. Every schema closes itself with
// additionalProperties: false, because an argument the server silently ignores
// is an argument the caller believed had an effect.
func Catalogue() []Tool {
	tools := []Tool{
		{
			Name:        "list_group_resources",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "List the objects in this session's group, declared and derived.",
			InputSchema: schema(nil, nil),
		},
		{
			Name:        "list_permissions",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "List the authorizations in force for this session, active and absorbed.",
			InputSchema: schema(nil, nil),
		},
		{
			Name:        "describe_group",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "Describe the group: its phase, its members, the environment it sits in, the scope and template policy that bound it and what a session may do with it. Read the conditions, not the phase word: a Pending phase does not move on its own — the ready condition's reason and message say what state the group is in and what makes it usable (NoMembers means someone has to declare a member; InventoryDegraded means the inventory is untrustworthy).",
			InputSchema: schema(nil, nil),
		},
		{
			Name:        "request_permission",
			Class:       ClassSession,
			Tier:        TierSubmit,
			Description: "Request temporary read access. The session owner decides privately and may ask an administrator for help if access is missing. Check the receipt before reading.",
			InputSchema: schema(map[string]interface{}{
				"namespaces": stringArrayProp("Namespaces the requested scope covers."),
				"target":     targetProp("What the requested scope selects inside those namespaces."),
				"tools":      stringArrayProp("Select from get_resource, list_resources, get_logs, get_events and render_member within the session's tools."),
				"reason":     stringProp("Explain to the session owner why the session needs this scope."),
				"ttl":        stringProp("How long the requested scope should last, for example 1h."),
				"idempotencyKey": stringProp(
					"The caller's key for this submission, so a retry is answered with the same request."),
			}, []string{"reason", "idempotencyKey"}),
		},
		{
			Name:        "get_request",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "Read one receipt: its phase, what it waits on and what to do next.",
			InputSchema: schema(map[string]interface{}{
				"id": stringProp("Request id, as returned by a tool that answers with a receipt."),
			}, []string{"id"}),
		},
		{
			Name:        "list_requests",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "List the requests this session has left behind, newest first.",
			InputSchema: schema(map[string]interface{}{
				"phase": stringProp("Only return requests in this phase."),
				"kind":  stringProp("Only return requests of this kind: PermissionRequest, ChangeRequest or SmokeTest."),
			}, nil),
		},
		{
			Name:        "await_request",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "Wait, bounded, for one request to reach a state it can act on. A timeout answers Pending rather than an error.",
			InputSchema: schema(map[string]interface{}{
				"id":             stringProp("Request id, as returned by a tool that answers with a receipt."),
				"timeoutSeconds": integerProp("How long to wait. The server clamps it to its own maximum."),
			}, []string{"id"}),
		},
		{
			Name:        "cancel_request",
			Class:       ClassSession,
			Tier:        TierSubmit,
			Description: "Withdraw a request that has not been decided yet.",
			InputSchema: schema(map[string]interface{}{
				"id": stringProp("Request id to withdraw."),
			}, []string{"id"}),
		},
		{
			Name:        "get_resource",
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Read one object within the session scope.",
			InputSchema: schema(map[string]interface{}{
				"namespace":  stringProp("Namespace of the object."),
				"apiVersion": stringProp("API version of the object, for example apps/v1."),
				"kind":       stringProp("Kubernetes kind, for example Deployment."),
				"name":       stringProp("Name of the object."),
			}, []string{"namespace", "apiVersion", "kind", "name"}),
		},
		{
			Name:        "list_resources",
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "List visible objects of one kind in a namespace within the session scope. A namespace is required. Cluster-scoped kinds such as Namespace are unsupported.",
			InputSchema: schema(map[string]interface{}{
				"namespace":     stringProp("Namespace of the objects."),
				"apiVersion":    stringProp("API version of the kind, for example apps/v1."),
				"kind":          stringProp("Kubernetes kind, for example Deployment."),
				"labelSelector": stringProp("Optional Kubernetes label selector."),
			}, []string{"namespace", "apiVersion", "kind"}),
		},
		{
			Name:        "get_events",
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Read the events recorded for one object within the session scope.",
			InputSchema: schema(map[string]interface{}{
				"namespace":  stringProp("Namespace of the object."),
				"apiVersion": stringProp("API version of the object, for example apps/v1."),
				"kind":       stringProp("Kubernetes kind of the object."),
				"name":       stringProp("Name of the object."),
			}, []string{"namespace", "apiVersion", "kind", "name"}),
		},
		{
			Name:        "get_logs",
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Read one container's logs from a Pod within the session scope.",
			InputSchema: schema(map[string]interface{}{
				"namespace":  stringProp("Namespace of the pod."),
				"apiVersion": stringProp("API version of the pod, normally v1."),
				"pod":        stringProp("Name of the pod."),
				"container":  stringProp("Container name. The pod's only container is used when it is omitted."),
				"tailLines":  integerProp("How many lines to return from the end, at most 2000."),
			}, []string{"namespace", "apiVersion", "pod"}),
		},
		{
			Name:        "render_member",
			Class:       ClassResource,
			Tier:        TierPropose,
			Description: "Render a readable namespace/kind/name with proposed values, including values.apiVersion, without applying anything.",
			InputSchema: schema(map[string]interface{}{
				"member": stringProp("Member to render."),
				"values": objectProp("Values to render it with."),
			}, []string{"member"}),
		},
		{
			Name:        "validate_change",
			Class:       ClassResource,
			Tier:        TierPropose,
			Description: "Validate manifests in this session's live sandbox with a server-side dry run, policy check, quota estimate and diff.",
			InputSchema: schema(map[string]interface{}{
				"manifests": arrayProp("The manifests to validate, as YAML documents."),
			}, []string{"manifests"}),
		},
		{
			Name:        "list_chart_versions",
			Class:       ClassResource,
			Tier:        TierPropose,
			Description: "List the versions of a chart this group may use.",
			InputSchema: schema(map[string]interface{}{
				"chart": stringProp("Chart name."),
			}, []string{"chart"}),
		},
		{
			Name:        "resource_apply",
			Class:       ClassOperation,
			Tier:        TierOperation,
			Description: "Apply one object with server-side apply. This is a direct operation: it needs an authorization naming the apply operation on the target and the direct execution mode.",
			InputSchema: schema(map[string]interface{}{
				"namespace":  stringProp("Namespace of the object."),
				"apiVersion": stringProp("API version of the object, for example apps/v1 or example.com/v1."),
				"kind":       stringProp("Kubernetes kind of the object."),
				"name":       stringProp("Name of the object."),
				"manifest":   objectPropWithAnyFields("The full object manifest to apply."),
			}, []string{"namespace", "apiVersion", "kind", "name", "manifest"}),
		},
		{
			Name:        "resource_delete",
			Class:       ClassOperation,
			Tier:        TierOperation,
			Description: "Delete one object. This is a direct operation: it needs an authorization naming the delete operation on the target and the direct execution mode.",
			InputSchema: schema(map[string]interface{}{
				"namespace":  stringProp("Namespace of the object."),
				"apiVersion": stringProp("API version of the object."),
				"kind":       stringProp("Kubernetes kind of the object."),
				"name":       stringProp("Name of the object."),
			}, []string{"namespace", "apiVersion", "kind", "name"}),
		},
		{
			Name:        "pod_exec",
			Class:       ClassOperation,
			Tier:        TierOperation,
			Description: "Run one non-interactive command in a container of a Pod. It needs the exec operation on that Pod with the direct execution mode; it never returns the Pod manifest.",
			InputSchema: schema(map[string]interface{}{
				"namespace":      stringProp("Namespace of the pod."),
				"apiVersion":     stringProp("API version of the pod, normally v1."),
				"pod":            stringProp("Name of the pod."),
				"container":      stringProp("Container name; required when the pod has more than one container."),
				"command":        arrayProp("Command and arguments to run."),
				"timeoutSeconds": integerProp("How long the command may run, bounded by the authorization."),
				"interactive":    map[string]interface{}{"type": "boolean", "description": "Whether an interactive stdin is requested."},
			}, []string{"namespace", "apiVersion", "pod", "command"}),
		},
		{
			Name:        "sandbox_apply",
			Class:       ClassSandbox,
			Tier:        TierSandboxWrite,
			Description: "Apply manifests into this session's sandbox. It never reaches a production group.",
			InputSchema: schema(map[string]interface{}{
				"manifests": arrayProp("The manifests to apply, as YAML documents."),
			}, []string{"manifests"}),
		},
		{
			Name:        "sandbox_rollback",
			Class:       ClassSandbox,
			Tier:        TierSandboxWrite,
			Description: "Return the sandbox to a change set it applied earlier.",
			InputSchema: schema(map[string]interface{}{
				"changeSet": stringProp("Change set to return to, as returned by sandbox_apply."),
			}, []string{"changeSet"}),
		},
		{
			Name:        "run_smoke_test",
			Class:       ClassSandbox,
			Tier:        TierSandboxWrite,
			Description: "Run a command in the sandbox as a Job and answer with a receipt for its result.",
			InputSchema: schema(map[string]interface{}{
				"image":   stringProp("Image to run the command in."),
				"command": arrayProp("Command to run."),
				"idempotencyKey": stringProp(
					"The caller's key for this submission, so a retry is answered with the same smoke test."),
			}, []string{"command", "idempotencyKey"}),
		},
		{
			Name:        "destroy_sandbox",
			Class:       ClassSandbox,
			Tier:        TierSandboxWrite,
			Description: "Delete the sandbox and end the session. Export unsaved work first. Cancel by omitting confirmation.",
			InputSchema: destructionSchema(Session{}),
		},
		{
			Name:        "propose_change",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Hand a validated change to a human. The platform never lands it itself. Sandbox requires changeSet. Helm, Session and Manual require complete targets and validation evidence. Check the receipt before external execution.",
			InputSchema: schema(map[string]interface{}{
				"summary":   stringProp("What the change does, for the person reviewing it."),
				"changeSet": stringProp("The sandbox change set the evidence was gathered for, as returned by sandbox_apply. Sandbox proposals need it; non-sandbox proposals use targets and evidence instead."),
				"idempotencyKey": stringProp(
					"The caller's key for this submission, so a retry is answered with the same request."),
				"source": map[string]interface{}{
					"type":        "string",
					"description": "Where the change comes from: Sandbox, Helm, Session or Manual. An omitted source is inferred by the platform from changeSet and evidence.",
					"enum":        []string{"Sandbox", "Helm", "Session", "Manual"},
				},
				"targets": map[string]interface{}{
					"type":        "array",
					"description": "The complete object set a non-sandbox change touches.",
					"items":       changeTargetSchema(),
				},
				"evidence": evidenceSchema(),
			}, []string{"summary", "idempotencyKey"}),
		},
		{
			Name:        "request_scale_workload",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to scale one Deployment or StatefulSet to the requested replicas, subject to session policy. A human may review it or automatic approval may execute it immediately. This request does not grant permission for later calls. Check the returned phase before retrying.",
			InputSchema: modificationRequestSchema(map[string]interface{}{
				"replicas": integerProp("Desired replica count for the workload."),
			}, "replicas"),
		},
		{
			Name:        "request_set_container_image",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to set one existing container's image on one Deployment, StatefulSet or DaemonSet, subject to session policy. A human may review it or automatic approval may execute it immediately. This request does not grant permission for later calls. Check the returned phase before retrying.",
			InputSchema: modificationRequestSchema(map[string]interface{}{
				"container": stringProp("Name of an existing container in the workload."),
				"image":     stringProp("Validated image reference to set on the container."),
			}, "container", "image"),
		},
		{
			Name:        "request_restart_workload",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to restart one Deployment, StatefulSet or DaemonSet, subject to session policy. A human may review it or automatic approval may execute it immediately. This request does not grant permission for later calls. Check the returned phase before retrying.",
			InputSchema: modificationRequestSchema(nil),
		},
		{
			Name:        "request_delete_workload",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to delete one allowlisted workload. Tenant sessions can request deletion only of an apps/v1 Deployment, always with human review. In a resource-group sandbox, automatic approval may execute it immediately. This request does not grant permission for later calls. Check the returned phase before retrying.",
			InputSchema: modificationRequestSchema(nil),
		},
		{
			Name:        "request_create_deployment",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Submit a single atomic modification request for a new apps/v1 Deployment in the session's tenant. A human must approve before creation. The server builds a restricted single-container template. This request never updates an existing Deployment and does not grant permission for later calls. Track requestId with get_request.",
			InputSchema: modificationRequestSchema(map[string]interface{}{
				"replicas":  integerProp("Initial replica count. Use zero for an approval test without starting Pods."),
				"container": stringProp("Name of the single container."),
				"image":     stringProp("Container image including its tag or digest."),
			}, "replicas", "container", "image"),
		},
		{
			Name:        "agent_environment",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "Describe how to use selected resource-group environments. Use the current /mcp endpoint and session token. Only environments selected by the session can be addressed.",
			InputSchema: schema(nil, nil),
		},
	}
	for i := range tools {
		switch tools[i].Name {
		case "propose_change":
			tools[i].InputSchema["examples"] = proposalExamples()
		case "resource_apply", "resource_delete", "pod_exec":
			tools[i].Description += " Select this exact tool in the session wizard and check its scope, capability and direct execution grant first. An approval request alone is insufficient."
		case "request_permission", "run_smoke_test":
			tools[i].Description += " Keep requestId for get_request or await_request. If neither is selected, track the record in the session console."
		case "get_logs":
			tools[i].Description += " For a multi-container Pod use get_resource to see available container names."
		}
	}
	tools = append(tools, HelmTools()...)
	tools = append(tools, EnvironmentTools()...)
	tools = append(tools, DeliveryTools()...)
	return tools
}

// Lookup finds a tool by name.
func Lookup(name string) (Tool, bool) {
	for _, tool := range Catalogue() {
		if tool.Name == name {
			return tool, true
		}
	}
	return Tool{}, false
}

func schema(properties map[string]interface{}, required []string) map[string]interface{} {
	if properties == nil {
		properties = map[string]interface{}{}
	}

	s := map[string]interface{}{
		"type":                 "object",
		"properties":           properties,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// modificationRequestSchema is the contract every modification request tool
// shares: which workload is targeted, the caller's reason and idempotency key,
// and an optional shorter decision window, plus the tool's own typed operation
// arguments. The schema closes itself with additionalProperties: false through
// schema, so an argument the platform reads cannot be omitted and one it would
// ignore cannot be sent.
func modificationRequestSchema(operation map[string]interface{}, operationRequired ...string) map[string]interface{} {
	properties := map[string]interface{}{
		"namespace":        stringProp("Namespace of the target workload."),
		"apiVersion":       stringProp("API version of the target workload, for example apps/v1."),
		"kind":             stringProp("Kubernetes kind of the target workload, for example Deployment."),
		"name":             stringProp("Name of the target workload."),
		"reason":           stringProp("Why the change is requested. A reviewer reads it as the agent's claim, not as a verified fact."),
		"idempotencyKey":   stringProp("The caller's key for this submission, so a retry is answered with the same request."),
		"requestedTimeout": stringProp("Optional shorter decision window, for example 10m. The policy deadline still bounds it."),
	}
	for name, property := range operation {
		properties[name] = property
	}
	required := append([]string{"namespace", "apiVersion", "kind", "name", "reason", "idempotencyKey"}, operationRequired...)
	return schema(properties, required)
}

// targetProp is the selector a permission asks for: which fully qualified
// kinds, which labels and annotations, and which explicit objects. It is
// spelled out rather than left open because a field the platform ignores would
// be a scope the caller believed was requested.
func targetProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":        "object",
		"description": description,
		"properties": map[string]interface{}{
			"kinds": stringArrayProp("Fully qualified types, for example apps/v1/Deployment."),
			"matchLabels": map[string]interface{}{
				"type":        "object",
				"description": "Label selector narrowing the scope.",
			},
			"matchAnnotations": map[string]interface{}{
				"type":        "object",
				"description": "Annotation selector narrowing the scope.",
			},
			"objects": map[string]interface{}{
				"type":        "array",
				"description": "Explicit objects the scope covers.",
				"items":       targetObjectSchema(),
			},
		},
		"additionalProperties": false,
	}
}

func changeTargetSchema() map[string]interface{} {
	return map[string]interface{}{
		"type":        "object",
		"description": "One object a change creates, updates or deletes.",
		"properties": map[string]interface{}{
			"cluster":    stringProp("Cluster the object lives in."),
			"apiVersion": stringProp("API version of the object."),
			"kind":       stringProp("Kind of the object."),
			"namespace":  stringProp("Namespace of the object. Cluster-scoped targets are not supported by a session change."),
			"name":       stringProp("Name of the object."),
			"uid":        stringProp("Current object UID for an update or delete; empty for a create."),
			"operation": map[string]interface{}{
				"type": "string",
				"enum": []string{"create", "update", "delete"},
			},
		},
		"required":             []string{"cluster", "apiVersion", "kind", "namespace", "name"},
		"additionalProperties": false,
	}
}

func evidenceSchema() map[string]interface{} {
	return map[string]interface{}{
		"type":        "object",
		"description": "Validation evidence bound to the change, its source and its target set.",
		"properties": map[string]interface{}{
			"source": map[string]interface{}{
				"type": "string",
				"enum": []string{"Sandbox", "Helm", "Session", "Manual"},
			},
			"digest":     stringProp("Digest of the validated content."),
			"sandboxUID": stringProp("Sandbox namespace UID the evidence was gathered in."),
			"changeRef": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"namespace": stringProp("Namespace of the object."),
					"name":      stringProp("Name of the object."),
					"uid":       stringProp("UID of the object."),
				},
				"required":             []string{"namespace", "name", "uid"},
				"additionalProperties": false,
			},
			"dryRun": map[string]interface{}{
				"type": "string",
				"enum": []string{"passed", "failed", "not-run"},
			},
			"policy": map[string]interface{}{
				"type": "string",
				"enum": []string{"passed", "failed", "not-run"},
			},
			"smokeTest": map[string]interface{}{
				"type": "string",
				"enum": []string{"passed", "failed", "not-run"},
			},
			"quota": map[string]interface{}{
				"type":        "object",
				"description": "Estimated quota delta and remaining capacity.",
				"properties": map[string]interface{}{
					"delta":     map[string]interface{}{"type": "object", "additionalProperties": true},
					"remaining": map[string]interface{}{"type": "object", "additionalProperties": true},
				},
				"additionalProperties": false,
			},
			"checks": map[string]interface{}{
				"type": "array",
				"items": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"name":    stringProp("Name of the check."),
						"result":  map[string]interface{}{"type": "string", "enum": []string{"passed", "failed", "not-run"}},
						"source":  stringProp("Where the check ran."),
						"digest":  stringProp("Digest of the checked content."),
						"message": stringProp("Short human-readable result."),
					},
					"required":             []string{"name", "result"},
					"additionalProperties": false,
				},
			},
			"helm": helmEvidenceSchema(),
		},
		"additionalProperties": false,
	}
}

func helmEvidenceSchema() map[string]interface{} {
	return map[string]interface{}{
		"type":        "object",
		"description": "Evidence for a Helm proposal: the bound release, its current and desired objects, and any hooks.",
		"properties": map[string]interface{}{
			"release": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"cluster":      stringProp("Cluster the release lives in."),
					"namespace":    stringProp("Namespace the release lives in."),
					"name":         stringProp("Release name."),
					"uid":          stringProp("Release instance UID."),
					"chartVersion": stringProp("Chart version currently installed."),
					"revision":     integerProp("Release revision the binding was confirmed against."),
					"resources": map[string]interface{}{
						"type":  "array",
						"items": targetObjectSchema(),
					},
				},
				"required":             []string{"cluster", "namespace", "name"},
				"additionalProperties": false,
			},
			"current":  changeTargetsProp("Objects the release currently owns."),
			"desired":  changeTargetsProp("Objects the next revision would own."),
			"added":    changeTargetsProp("Objects the next revision creates."),
			"modified": changeTargetsProp("Objects the next revision changes."),
			"removed":  changeTargetsProp("Objects the next revision deletes."),
			"hooks":    changeTargetsProp("Objects Helm hooks would create or change outside the release."),
			"digest":   stringProp("Digest of the rendered revision the evidence describes."),
		},
		"additionalProperties": false,
	}
}

func changeTargetsProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":        "array",
		"description": description,
		"items":       changeTargetSchema(),
	}
}

func targetObjectSchema() map[string]interface{} {
	return map[string]interface{}{
		"type": "object",
		"properties": map[string]interface{}{
			"namespace":  stringProp("Namespace of the object."),
			"apiVersion": stringProp("API version of the object."),
			"kind":       stringProp("Kind of the object."),
			"name":       stringProp("Name of the object."),
		},
		"required":             []string{"namespace", "apiVersion", "kind", "name"},
		"additionalProperties": false,
	}
}

func stringProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": description}
}

func integerProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "integer", "description": description}
}

func objectProp(description string) map[string]interface{} {
	return map[string]interface{}{"type": "object", "description": description}
}

func objectPropWithAnyFields(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":                 "object",
		"description":          description,
		"additionalProperties": true,
	}
}

func arrayProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":        "array",
		"description": description,
		"items":       map[string]interface{}{"type": "string"},
	}
}

func stringArrayProp(description string) map[string]interface{} {
	return map[string]interface{}{
		"type":        "array",
		"description": description,
		"items":       map[string]interface{}{"type": "string"},
	}
}
