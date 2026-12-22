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

// Catalogue is every tool, in the order a client sees them.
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
	return []Tool{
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
			Description: "Describe the group: its phase, its members, the environment it sits in, the scope and template policy that bound it and what a session may do with it. Read the conditions, not the phase word: a Pending phase does not move on its own — the ready condition's reason and message say what state the group is in and what makes it usable (NoMembers means someone has to bind an environment anchor; InventoryDegraded means the inventory is untrustworthy).",
			InputSchema: schema(nil, nil),
		},
		{
			Name:        "request_permission",
			Class:       ClassSession,
			Tier:        TierSubmit,
			Description: "Ask for scope this session does not hold. A person decides it; the receipt is the answer.",
			InputSchema: schema(map[string]interface{}{
				"namespaces": stringArrayProp("Namespaces the requested scope covers."),
				"target":     targetProp("What the requested scope selects inside those namespaces."),
				"tools":      stringArrayProp("Tools the requested scope would allow, a subset of the group-reading tools."),
				"reason":     stringProp("Why the session needs this scope. A reviewer reads it first."),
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
			Description: "Read one object in the group.",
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
			Description: "List objects of one fully qualified kind in a namespace that an authorization reaches. Results are filtered by the same rule a single get uses.",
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
			Description: "Read the events recorded for one object in the group.",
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
			Description: "Read the logs of one container of a pod in the group.",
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
			Description: "Render one member with proposed values, without applying anything.",
			InputSchema: schema(map[string]interface{}{
				"member": stringProp("Member to render."),
				"values": objectProp("Values to render it with."),
			}, []string{"member"}),
		},
		{
			Name:        "validate_change",
			Class:       ClassResource,
			Tier:        TierPropose,
			Description: "Validate a change: server-side dry-run, the policy check, a quota estimate and a diff against what is deployed.",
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
			Description: "Delete this session's sandbox. The session ends with it.",
			InputSchema: schema(nil, nil),
		},
		{
			Name:        "propose_change",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Hand a validated change to a human. The platform never lands it itself.",
			InputSchema: schema(map[string]interface{}{
				"summary":   stringProp("What the change does, for the person reviewing it."),
				"changeSet": stringProp("The change set the evidence was gathered for, as returned by sandbox_apply."),
				"idempotencyKey": stringProp(
					"The caller's key for this submission, so a retry is answered with the same request."),
			}, []string{"summary", "changeSet", "idempotencyKey"}),
		},
		{
			Name:        "request_scale_workload",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to scale one Deployment or StatefulSet to the requested replicas, for a human to approve and execute. It does not execute the change and does not grant permission for any later call.",
			InputSchema: modificationRequestSchema(map[string]interface{}{
				"replicas": integerProp("Desired replica count for the workload."),
			}, "replicas"),
		},
		{
			Name:        "request_set_container_image",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to set one existing container's image on one Deployment, StatefulSet or DaemonSet, for a human to approve and execute. It does not execute the change and does not grant permission for any later call.",
			InputSchema: modificationRequestSchema(map[string]interface{}{
				"container": stringProp("Name of an existing container in the workload."),
				"image":     stringProp("Validated image reference to set on the container."),
			}, "container", "image"),
		},
		{
			Name:        "request_restart_workload",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to restart one Deployment, StatefulSet or DaemonSet, for a human to approve and execute. It does not execute the change and does not grant permission for any later call.",
			InputSchema: modificationRequestSchema(nil),
		},
		{
			Name:        "request_delete_workload",
			Class:       ClassSubmit,
			Tier:        TierSubmit,
			Description: "Create a single atomic modification request to delete one allowlisted workload, for a human to approve and execute. It does not execute the change and does not grant permission for any later call.",
			InputSchema: modificationRequestSchema(nil),
		},
		{
			Name:        "agent_environment",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "Describe the isolated AI agent environment attached to this resource group and how to connect to its MCP endpoint with this session's token. The environment's composite record is not a group member; an anchor is created beside it and joins a group only when a person binds it. Its tools run only inside the isolated runtime; using it also needs this tool in the session's allowlist.",
			InputSchema: schema(nil, nil),
		},
	}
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
