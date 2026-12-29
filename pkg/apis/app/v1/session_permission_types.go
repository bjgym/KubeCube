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

package v1

// SessionKindPermission is one resource type's operation table in a session.
// The group and kind identify the type; the operation strings reuse the
// ApprovalOperation spelling, and a finer runtime subdivision may name a
// native MCP tool instead.
type SessionKindPermission struct {
	// Group is the API group. The core group is the empty string.
	// +optional
	Group string `json:"group,omitempty"`

	// Kind is the resource kind.
	// +optional
	Kind string `json:"kind,omitempty"`

	// Operations are the operations this type allows. An omitted list allows
	// none; the type switch itself is controlled by the presence of the parent
	// operations table.
	// +optional
	Operations []string `json:"operations,omitempty"`
}

// SessionObjectPermission is an explicit object rule, used either to add
// operations beyond the session's normal resource range or to prohibit
// operations on one object. The UID binds the rule to one object instance:
// a recreated object with the same name inherits nothing.
type SessionObjectPermission struct {
	// Cluster the object lives in.
	// +optional
	Cluster string `json:"cluster,omitempty"`

	// Target identifies the concrete object, including its UID.
	// +optional
	Target TargetObject `json:"target,omitempty"`

	// Operations are the operations the rule names. An empty set is invalid
	// because it would say nothing about the object.
	// +optional
	Operations []string `json:"operations,omitempty"`
}

// SessionPermissions is the session's own operation policy.
//
// Operations is a pointer so an omitted table keeps the legacy authorization
// behavior while an explicit empty table denies every operation and must not
// collapse into omission. Additions and restrictions are explicit object
// rules; an omitted list adds or restricts nothing, an explicit empty list
// clears the existing entries, and a restriction wins over an addition for
// the same object and operation. The session permission core still bounds
// every allowed operation by the delegable authority of the session owner.
type SessionPermissions struct {
	// Operations is the per-type operation switch table. A nil pointer keeps
	// the legacy behavior; a non-nil pointer to an empty slice denies every
	// operation.
	// +optional
	Operations *[]SessionKindPermission `json:"operations,omitempty"`

	// Additions names objects and operations the session may use beyond its
	// normal resource range. An omitted list equals an empty one.
	// +optional
	Additions []SessionObjectPermission `json:"additions,omitempty"`

	// Restrictions names objects and operations the session may not use. A
	// restriction wins over an addition for the same object and operation.
	// +optional
	Restrictions []SessionObjectPermission `json:"restrictions,omitempty"`
}
