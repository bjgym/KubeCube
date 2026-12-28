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

// ReadContent is one class of read a group allows its sessions by default.
// Each class is a separate grant: allowing logs does not imply the full YAML.
// +kubebuilder:validation:Enum=basic;events;logs;yaml
type ReadContent string

const (
	ReadContentBasic  ReadContent = "basic"
	ReadContentEvents ReadContent = "events"
	ReadContentLogs   ReadContent = "logs"
	ReadContentYAML   ReadContent = "yaml"
)

// ReadPolicy is what a group allows sessions to read by default. It is the
// group's baseline policy, and a session can only narrow it.
type ReadPolicy struct {
	// AllowMembers allows a session to read declared and derived members of
	// the group. An explicit empty selection still denies everything.
	// +optional
	AllowMembers bool `json:"allowMembers,omitempty"`

	// Contents are the read classes the baseline grant carries. An empty list
	// keeps the legacy baseline, which grants basic reads, events and logs but
	// not full YAML. New groups should name every class they want.
	// +optional
	Contents []ReadContent `json:"contents,omitempty"`
}

// OperationLimit is one group-level ceiling on an operation. It governs every
// session in the group and can only be tightened by a session, never relaxed:
// Deny forbids the operation, Manual and ChangeRequest force that approval
// level, and Auto is the ordinary allow the session may still narrow.
type OperationLimit struct {
	// Operation is the action name, for example scale, delete or exec.
	Operation ApprovalOperation `json:"operation"`

	// Action is Auto, Manual, ChangeRequest or Deny. It is a ceiling: a
	// session cannot downgrade Manual or ChangeRequest to Auto, and cannot
	// override Deny.
	Action ApprovalAction `json:"action"`
}

// EnvironmentCapability is one thing a session may do inside an agent
// environment. The environment is managed as a whole resource, so these are
// the operations that reach its files, shell, processes, browser, middleware
// and lifecycle.
// +kubebuilder:validation:Enum=status;access;file_read;file_write;shell;process;browser;middleware_status;middleware_query;middleware_mount;reset;delete;expose_port;verify_readonly_source
type EnvironmentCapability string

const (
	EnvironmentCapabilityStatus               EnvironmentCapability = "status"
	EnvironmentCapabilityAccess               EnvironmentCapability = "access"
	EnvironmentCapabilityFileRead             EnvironmentCapability = "file_read"
	EnvironmentCapabilityFileWrite            EnvironmentCapability = "file_write"
	EnvironmentCapabilityShell                EnvironmentCapability = "shell"
	EnvironmentCapabilityProcess              EnvironmentCapability = "process"
	EnvironmentCapabilityBrowser              EnvironmentCapability = "browser"
	EnvironmentCapabilityMiddlewareStatus     EnvironmentCapability = "middleware_status"
	EnvironmentCapabilityMiddlewareQuery      EnvironmentCapability = "middleware_query"
	EnvironmentCapabilityMiddlewareMount      EnvironmentCapability = "middleware_mount"
	EnvironmentCapabilityReset                EnvironmentCapability = "reset"
	EnvironmentCapabilityDelete               EnvironmentCapability = "delete"
	EnvironmentCapabilityExposePort           EnvironmentCapability = "expose_port"
	EnvironmentCapabilityVerifyReadonlySource EnvironmentCapability = "verify_readonly_source"
)

// EnvironmentPolicy is the group's ceiling on environment use. TemplatePolicy
// limits which templates may be instantiated; this limits what a session may
// then do inside an environment. Source verification always requires explicit
// opt-in. For other capabilities an empty allow list admits all except denied.
type EnvironmentPolicy struct {
	// AllowedCapabilities, when set, is the only set of environment
	// capabilities a session in this group may hold.
	// +optional
	AllowedCapabilities []EnvironmentCapability `json:"allowedCapabilities,omitempty"`

	// DeniedCapabilities is refused even when the allow list is empty.
	// +optional
	DeniedCapabilities []EnvironmentCapability `json:"deniedCapabilities,omitempty"`
}

// Allows reports whether the group allows one environment capability.
func (p EnvironmentPolicy) Allows(capability EnvironmentCapability) bool {
	for _, denied := range p.DeniedCapabilities {
		if denied == capability {
			return false
		}
	}
	if len(p.AllowedCapabilities) == 0 {
		return capability != EnvironmentCapabilityVerifyReadonlySource
	}
	for _, allowed := range p.AllowedCapabilities {
		if allowed == capability {
			return true
		}
	}
	return false
}

// HelmReleaseBinding is a Helm release explicitly associated with a resource
// group. A release is a release record over a set of objects, so the group
// records both the release identity and the object set it currently owns; the
// release's storage Secret is never exposed as a member.
type HelmReleaseBinding struct {
	// Cluster the release lives in.
	Cluster string `json:"cluster"`

	// Namespace the release lives in.
	Namespace string `json:"namespace"`

	// Name of the release.
	Name string `json:"name"`

	// UID is the instance identity recorded when the binding was made. A
	// release recreated with the same name is a different instance.
	// +optional
	UID string `json:"uid,omitempty"`

	// ChartVersion is the chart version currently installed.
	// +optional
	ChartVersion string `json:"chartVersion,omitempty"`

	// Revision is the release revision the binding was last confirmed
	// against.
	// +optional
	Revision int `json:"revision,omitempty"`

	// Resources is the set of objects the release currently manages. It is
	// recorded so an upgrade or rollback can be checked against the group
	// before the chart is rendered, including objects that are not members
	// themselves.
	// +optional
	Resources []TargetObject `json:"resources,omitempty"`
}
