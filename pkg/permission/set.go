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

package permission

import (
	"context"
	"fmt"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// Membership answers whether one object is a member of a group.
//
// A baseline authorization is not a stored list of objects: it names the group,
// and the group's membership is read when the question is asked. Storing the
// members instead would make the authorization a snapshot that goes stale the
// moment a member loses its label.
type Membership interface {
	Contains(ctx context.Context, groupUID string, target Target) bool
}

// Grant is one authorization, assembled for a decision.
type Grant struct {
	// Name is the object the grant came from, so a refusal can name it.
	Name string

	// UID is the UID of the AgentPermission object the grant came from. It is
	// carried into a Decision so the audit record can name the exact
	// authorization, even if an object of the same name is later recreated.
	UID string

	// Effect is Allow or Deny.
	Effect appv1.PermissionEffect

	// Scope is which objects it reaches. A baseline carries no scope: it
	// delegates to Membership instead.
	Scope Scope

	// Tools are the group-reading tools it allows. A baseline carries all of
	// them; a manual authorization carries the subset a person chose.
	Tools []appv1.ToolName

	// Operations are the actions the authorization grants. A grant that names
	// operations is evaluated by action; one that names only legacy tools keeps
	// its tool spelling.
	Operations []appv1.PermissionOperation

	// Execution is where a mutating operation may run. Only direct is accepted
	// by the direct operation tools; the sandbox and change-request paths keep
	// their existing tools.
	Execution appv1.PermissionExecutionMode

	// Constraints carry per-operation limits for the allowed call.
	Constraints appv1.PermissionConstraints

	// ExpiresAt is when it stops applying. A zero value means no expiry.
	ExpiresAt time.Time

	// Baseline marks the authorization a session gets from its group. It is
	// evaluated against live membership rather than against Scope.
	Baseline bool

	// GroupUID is the group a baseline belongs to.
	GroupUID string
}

// grants reports whether this grant covers one tool.
func (g Grant) grants(tool appv1.ToolName) bool {
	if g.Baseline {
		return IsAuthorizable(tool)
	}
	for _, name := range g.Tools {
		if name == tool {
			return true
		}
	}
	return false
}

// grantsOperation reports whether the grant names an operation. A legacy grant
// with no operation list keeps its original tool spelling; the mapping makes
// that spelling readable as an operation without widening it.
func (g Grant) grantsOperation(operation appv1.PermissionOperation) bool {
	if g.Baseline {
		return IsReadOperation(operation)
	}
	if len(g.Operations) == 0 {
		for _, tool := range ToolsForOperation(operation) {
			for _, granted := range g.Tools {
				if granted == tool {
					return true
				}
			}
		}
		return false
	}
	for _, granted := range g.Operations {
		if granted == operation {
			return true
		}
	}
	return false
}

// expired reports whether the grant has run out at one instant.
func (g Grant) expired(now time.Time) bool {
	return !g.ExpiresAt.IsZero() && now.After(g.ExpiresAt)
}

// Set is the authorization state of one request.
type Set struct {
	// Grants are the authorizations in force.
	Grants []Grant

	// Members answers membership for baselines. A nil one refuses every
	// baseline: a baseline whose membership cannot be read is not a baseline
	// that allows everything.
	Members Membership

	// Kinds is the group's resource-type policy. It bounds every operation in
	// the session, including an explicit grant.
	Kinds KindPolicy
}

// Decide answers whether one resource tool may act on one target.
//
// The order is the one the design fixes: a deny that matches is a refusal
// wherever it sits, then any allow that matches grants the call, and a baseline
// is consulted last because it is the widest and least specific authorization a
// session has.
func (s Set) Decide(ctx context.Context, tool appv1.ToolName, target Target) Decision {
	class := ClassOf(tool)
	if class != ClassResource && class != ClassOperation {
		return Decision{
			Reason: fmt.Sprintf("%s is decided by the session rather than by an authorization, so no grant applies to it", tool),
		}
	}
	operation, ok := OperationForTool(tool)
	if !ok {
		return Decision{Reason: fmt.Sprintf("%s names no authorization operation", tool)}
	}
	return s.DecideOperation(ctx, operation, target)
}

// DecideOperation answers whether one operation may act on one target.
//
// The order is the one the design fixes: a deny that matches is a refusal
// wherever it sits, then any allow that matches grants the call, and a baseline
// is consulted last because it is the widest and least specific authorization a
// session has. A mutating allow must name the direct execution mode; the
// sandbox and change-request paths keep their own tools.
func (s Set) DecideOperation(ctx context.Context, operation appv1.PermissionOperation, target Target) Decision {
	if target.Secret {
		return Decision{Reason: "a Secret's content is never readable by an agent, in a sandbox or out of one"}
	}
	if !resourcegroup.IsAnchor(target.GVK.GroupKind()) && s.Kinds.Refuses(target.GVK) {
		kind := target.GVK.Kind
		if target.GVK.Group != "" {
			kind = target.GVK.Group + "/" + kind
		}
		return Decision{Reason: fmt.Sprintf("the group's kind policy does not allow %s", kind)}
	}

	now := time.Now()

	for _, grant := range s.Grants {
		if grant.Effect != appv1.PermissionEffectDeny || !grant.grantsOperation(operation) || grant.expired(now) {
			continue
		}
		if grant.Baseline {
			// A baseline is assembled from the group's own members and is always
			// an Allow; a Deny that claims to be one is refused rather than
			// guessed at.
			continue
		}
		if grant.Scope.Matches(target) {
			return Decision{
				Reason:   fmt.Sprintf("the authorization %s refuses this object", grant.Name),
				Grant:    grant.Name,
				GrantUID: grant.UID,
			}
		}
	}

	best := Decision{}
	bestRank := -2
	found := false

	for _, grant := range s.Grants {
		if grant.Effect != appv1.PermissionEffectAllow || !grant.grantsOperation(operation) || grant.expired(now) {
			continue
		}
		if IsMutatingOperation(operation) && grant.Execution != appv1.ExecutionDirect {
			continue
		}

		rank := grant.Scope.Specificity()
		if grant.Baseline {
			// A baseline is the widest authorization a session has, so it is
			// named only when nothing narrower matched.
			rank = -1
		}
		if found && rank <= bestRank {
			continue
		}

		if grant.Baseline {
			if s.Members == nil || !s.Members.Contains(ctx, grant.GroupUID, target) {
				continue
			}
			best = Decision{
				Allowed:     true,
				Reason:      fmt.Sprintf("the object is a member of the group %s", grant.GroupUID),
				Grant:       grant.Name,
				GrantUID:    grant.UID,
				Constraints: constraintsOf(grant),
			}
			bestRank = rank
			found = true
			continue
		}

		if !grant.Scope.Matches(target) {
			continue
		}
		best = Decision{
			Allowed:     true,
			Reason:      fmt.Sprintf("the authorization %s reaches this object", grant.Name),
			Grant:       grant.Name,
			GrantUID:    grant.UID,
			Constraints: constraintsOf(grant),
		}
		bestRank = rank
		found = true
	}

	if found {
		return best
	}

	return Decision{
		Reason: "no authorization of this session reaches the object, so it can be asked for",
		Hint:   true,
	}
}

func constraintsOf(grant Grant) *appv1.PermissionConstraints {
	if grant.Constraints.Exec == nil {
		return nil
	}
	constraints := grant.Constraints
	constraints.Exec = grant.Constraints.Exec.DeepCopy()
	return &constraints
}
