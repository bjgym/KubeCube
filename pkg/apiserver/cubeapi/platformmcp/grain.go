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
	"net/http"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
)

// Grain is the namespace-grain boundary the platform MCP reuses from the
// console and the agent human API. A namespace-grain workspace lives in a
// derived pivot storage namespace and is only available to platform
// administrators; the member credential cannot answer user RBAC.
type Grain interface {
	ManagedNamespace(cluster string) (string, bool)
	Resolve(cluster, namespace string) (agentgrain.Address, error)
	IsAllowed(cluster, user string) bool
}

type realGrain struct{}

func newRealGrain() Grain { return realGrain{} }

func (realGrain) ManagedNamespace(cluster string) (string, bool) {
	return agentgrain.GrainManagedNamespace(cluster)
}

func (realGrain) Resolve(cluster, namespace string) (agentgrain.Address, error) {
	return agentgrain.Resolve(cluster, namespace)
}

func (realGrain) IsAllowed(cluster, user string) bool {
	_, allowed := access.NamespaceGrainUserAllowed(cluster, user)
	return allowed
}

// grainPivot is the optional part of Pivot that addresses a namespace-grain
// workspace through its logical (cluster, member namespace). The base Pivot
// interface stays the common contract so a simple fake need not implement it;
// the real pivot does.
type grainPivot interface {
	ListResourceGroupsIn(ctx context.Context, cluster string) ([]ResourceGroupSummary, error)
	GetResourceGroupIn(ctx context.Context, cluster, namespace, name string) (ResourceGroupSummary, error)
	ListAgentSessionsIn(ctx context.Context, cluster, namespace, group string) ([]AgentSessionSummary, error)
	GetAgentSessionIn(ctx context.Context, cluster, namespace, name string) (AgentSessionSummary, error)
}

func (h *Handler) grainManaged(cluster string) (string, bool) {
	if h == nil || h.Grain == nil || cluster == "" {
		return "", false
	}
	return h.Grain.ManagedNamespace(cluster)
}

func (h *Handler) requireGrainUser(identity Identity, cluster string) error {
	if h.Grain == nil || !h.Grain.IsAllowed(cluster, identity.User) {
		return &Refusal{
			Status:  http.StatusForbidden,
			Message: "namespace-grain workspace " + cluster + " can only be used by a platform administrator",
			Data:    map[string]interface{}{"user": identity.User, "cluster": cluster},
		}
	}
	return nil
}

func (h *Handler) asGrainPivot() (grainPivot, bool) {
	if h.Pivot == nil {
		return nil, false
	}
	gp, ok := h.Pivot.(grainPivot)
	return gp, ok
}
