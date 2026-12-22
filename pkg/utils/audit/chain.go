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

package audit

import (
	"encoding/json"

	"github.com/gin-gonic/gin"
)

// The optional chain is the structured connection between one audited action
// and the record it belongs to. The generic audit middleware copies its scalar
// fields onto the audit Event so an operator can filter by session, request,
// tool, decision and digests; the full chain (including Details) is what an
// agent tool call writes into RequestParameters. The chain never carries raw
// object content or credentials.
const chainContextKey = "kubecube.audit.chain"

// Target is the exact object an event acts on, as the approval or operation
// pinned it. UID and ResourceVersion are kept so the audit record cannot be
// confused with a later object of the same name.
type Target struct {
	Cluster         string `json:"cluster,omitempty"`
	APIVersion      string `json:"apiVersion,omitempty"`
	Kind            string `json:"kind,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name,omitempty"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

// Chain is the optional structured audit context of one request or action.
//
// SessionUID, GroupUID, PermissionUID, RequestID, Tool, Decision, ArgsHash and
// Result correspond to the Event fields of the same names. Owner, session and
// group names, Target, PermissionGrant, ResultDigest and Details travel in
// RequestParameters so the audit service can store the full chain without
// adding fields to the event schema shared with kubecube-audit.
type Chain struct {
	SessionUID       string      `json:"sessionUID,omitempty"`
	GroupUID         string      `json:"groupUID,omitempty"`
	PermissionUID    string      `json:"permissionUID,omitempty"`
	RequestID        string      `json:"requestID,omitempty"`
	SessionName      string      `json:"sessionName,omitempty"`
	SessionNamespace string      `json:"sessionNamespace,omitempty"`
	GroupName        string      `json:"groupName,omitempty"`
	GroupNamespace   string      `json:"groupNamespace,omitempty"`
	Cluster          string      `json:"cluster,omitempty"`
	Owner            string      `json:"owner,omitempty"`
	PermissionGrant  string      `json:"permissionGrant,omitempty"`
	Tool             string      `json:"tool,omitempty"`
	Decision         string      `json:"decision,omitempty"`
	ArgsHash         string      `json:"argsHash,omitempty"`
	Result           string      `json:"result,omitempty"`
	ResultDigest     string      `json:"resultDigest,omitempty"`
	Target           *Target     `json:"target,omitempty"`
	Details          interface{} `json:"details,omitempty"`
}

// Merge overlays non-empty fields of next on current. Details is replaced only
// when next supplies one. It lets a handler set what it knows early (tool,
// session, owner) and refine the chain as the action resolves its target and
// outcome.
func (c Chain) Merge(next Chain) Chain {
	out := c
	if next.SessionUID != "" {
		out.SessionUID = next.SessionUID
	}
	if next.GroupUID != "" {
		out.GroupUID = next.GroupUID
	}
	if next.PermissionUID != "" {
		out.PermissionUID = next.PermissionUID
	}
	if next.RequestID != "" {
		out.RequestID = next.RequestID
	}
	if next.SessionName != "" {
		out.SessionName = next.SessionName
	}
	if next.SessionNamespace != "" {
		out.SessionNamespace = next.SessionNamespace
	}
	if next.GroupName != "" {
		out.GroupName = next.GroupName
	}
	if next.GroupNamespace != "" {
		out.GroupNamespace = next.GroupNamespace
	}
	if next.Cluster != "" {
		out.Cluster = next.Cluster
	}
	if next.Owner != "" {
		out.Owner = next.Owner
	}
	if next.PermissionGrant != "" {
		out.PermissionGrant = next.PermissionGrant
	}
	if next.Tool != "" {
		out.Tool = next.Tool
	}
	if next.Decision != "" {
		out.Decision = next.Decision
	}
	if next.ArgsHash != "" {
		out.ArgsHash = next.ArgsHash
	}
	if next.Result != "" {
		out.Result = next.Result
	}
	if next.ResultDigest != "" {
		out.ResultDigest = next.ResultDigest
	}
	if next.Target != nil {
		out.Target = next.Target
	}
	if next.Details != nil {
		out.Details = next.Details
	}
	return out
}

// SetChain merges chain into the request's audit context. It returns the
// context so callers can chain the gin-style setters.
func SetChain(c *gin.Context, chain Chain) *gin.Context {
	if c == nil {
		return c
	}
	c.Set(chainContextKey, ChainFrom(c).Merge(chain))
	return c
}

// ChainFrom reads the request's audit chain. A request with none has a zero
// Chain so callers do not need a nil check.
func ChainFrom(c *gin.Context) Chain {
	if c == nil {
		return Chain{}
	}
	if value, ok := c.Get(chainContextKey); ok {
		if chain, ok := value.(Chain); ok {
			return chain
		}
	}
	return Chain{}
}

// ParametersJSON renders the chain as the structured body of RequestParameters.
// It contains only metadata and digests, never raw request bodies or object
// content, so an audit reader can correlate records without leaking secrets.
func (c Chain) ParametersJSON() string {
	encoded, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return string(encoded)
}
