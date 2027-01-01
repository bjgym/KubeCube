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
	"fmt"
	"time"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
)

// Resolve checks the session a token established against the session the
// platform recorded, and answers with the scope the request runs as.
//
// It is the second half of the predicate. The verifier proves the token is the
// platform's; this proves it is still that session's. A token is a photograph
// of a session at the moment it was issued, so everything the platform may have
// changed since is read from the session and not from the token: the phase, the
// mode, the tool list, the expiry, and which token is the current one. A tool
// taken away, a mode downgraded or a session ended therefore takes effect on
// the next request rather than when the token happens to expire.
func Resolve(recorded *appv1.AgentSession, established Session) (Session, error) {
	if recorded == nil {
		return Session{}, fmt.Errorf("the token names a session that does not exist")
	}
	facts, err := scope.FactsOf(recorded)
	if err != nil {
		return Session{}, err
	}
	return ResolveWith(recorded, established, facts)
}

// ResolveWith resolves a token against the session and the three-level facts a
// handler reads from the API. A scoped session's scope is compared with the
// token. Ordinary scoped sessions take their tools and permissions from the
// live session; dedicated verification, delivery observation and AgentEnv
// gateway sessions still refuse an expansion the token was not issued for.
func ResolveWith(recorded *appv1.AgentSession, established Session, facts scope.Facts) (Session, error) {
	if recorded == nil {
		return Session{}, fmt.Errorf("the token names a session that does not exist")
	}
	if established.UID != string(recorded.UID) {
		return Session{}, fmt.Errorf("the token names session %s, not %s", established.UID, recorded.UID)
	}
	if recorded.DeletionTimestamp != nil || recorded.Status.Phase != appv1.SessionPhaseReady {
		return Session{}, fmt.Errorf("the session is %s", recorded.Status.Phase)
	}
	if recorded.Status.TokenJTI == "" || recorded.Status.TokenJTI != established.TokenJTI {
		return Session{}, fmt.Errorf("the token is no longer the session's current one")
	}
	if recorded.Status.ExpiresAt == nil || recorded.Status.ExpiresAt.IsZero() {
		return Session{}, fmt.Errorf("the session has no expiry, and a session without one is not trusted")
	}
	mode := effectiveMode(recorded, facts)
	if !facts.Scoped && mode != established.Mode {
		return Session{}, fmt.Errorf("the session's mode is now %q, and the token carries %q",
			mode, established.Mode)
	}
	if err := facts.Valid(); err != nil {
		return Session{}, err
	}
	if err := ValidateGatewaySpec(&recorded.Spec); err != nil {
		return Session{}, err
	}
	if err := resolveGateway(recorded.Spec.AgentEnvGateway, established.AgentEnvGateway); err != nil {
		return Session{}, err
	}
	if facts.Scoped {
		if !established.Scoped {
			return Session{}, fmt.Errorf("the session is now scoped to %s %s, and the token was issued for an old session", facts.Scope.Kind, facts.Scope.Ref.Name)
		}
		if !facts.Scope.Equal(established.Scope) {
			return Session{}, fmt.Errorf("the session is scoped to %s %s, and the token carries %s %s",
				facts.Scope.Kind, facts.Scope.Ref.UID, established.Scope.Kind, established.Scope.Ref.UID)
		}
		if sessionKeepsTokenPolicy(recorded) || established.VerificationSession() || established.DeliveryObserver() || established.AgentEnvGateway != nil {
			for _, capability := range facts.Capabilities {
				if !scope.HasCapability(established.Capabilities, capability) {
					return Session{}, fmt.Errorf("the session now has the %s capability, which the token was not issued for", capability)
				}
			}
			for _, capability := range recorded.Spec.EnvironmentCapabilities {
				if !environmentCapabilityContains(established.EnvironmentCapabilities, capability) {
					return Session{}, fmt.Errorf("the session now has the %s environment capability, which the token was not issued for", capability)
				}
			}
		}
	} else {
		if established.Scoped {
			return Session{}, fmt.Errorf("the token was issued for a scoped session, and the session no longer has one")
		}
		if recorded.Spec.GroupRef.UID != established.GroupUID {
			return Session{}, fmt.Errorf("the session is scoped to group %s, and the token carries %s",
				recorded.Spec.GroupRef.UID, established.GroupUID)
		}
	}
	sandboxAuthorized := established.SandboxNamespaceUID != "" &&
		recorded.Status.SandboxNamespaceUID == established.SandboxNamespaceUID
	if recorded.WantsSandbox() || established.Mode == ModeSandbox || established.SandboxNamespaceUID != "" {
		if !recorded.WantsSandbox() || !sandboxAuthorized || !time.Now().Before(earlierTime(established.SandboxExpiresAt, sandboxExpiryOf(recorded))) || !time.Now().Before(recorded.Status.ExpiresAt.Time) {
			return Session{}, fmt.Errorf("sandbox access has ended or its identity changed")
		}
	}
	// The owner is compared rather than trusted: the token's subject is the
	// identity every action is attributed to — on a cluster-grain member it is
	// also what the platform impersonates, while a namespace-grain request runs
	// as the stored credential under this owner's session — so a token whose
	// subject is not the session's owner would act as somebody the session was
	// never issued to.
	if established.Owner != "" && recorded.Spec.Owner.User != established.Owner {
		return Session{}, fmt.Errorf("the token names %q as its owner, and the session belongs to %q",
			established.Owner, recorded.Spec.Owner.User)
	}

	tools := make([]string, 0, len(recorded.Spec.Tools))
	for _, tool := range recorded.Spec.Tools {
		if recorded.WantsSandbox() && !SandboxToolAllowed(tool, SandboxExternalRead(&recorded.Spec)) {
			continue
		}
		tools = append(tools, string(tool))
	}

	resolved := Session{
		UID:              string(recorded.UID),
		Owner:            recorded.Spec.Owner.User,
		SessionNamespace: recorded.Namespace,
		SessionName:      recorded.Name,
		TokenJTI:         recorded.Status.TokenJTI,
		GroupUID:         recorded.Spec.GroupRef.UID,
		Mode:             mode,
		Tools:            tools,
		ExpiresAt:        recorded.Status.ExpiresAt.Time,
	}
	if sandboxAuthorized {
		resolved.SandboxNamespaceUID = established.SandboxNamespaceUID
		resolved.SandboxExpiresAt = earlierTime(established.SandboxExpiresAt, sandboxExpiryOf(recorded))
	}
	if facts.Scoped {
		resolved.Scoped = true
		resolved.business = EffectiveBusinessTools(&recorded.Spec)
		resolved.Scope = facts.Scope
		resolved.Permissions = facts.Permissions.DeepCopy()
		resolved.AgentEnvGateway = recorded.Spec.AgentEnvGateway.DeepCopy()
		resolved.Capabilities = append([]scope.Capability(nil), facts.Capabilities...)
		resolved.EnvironmentCapabilities = append([]appv1.EnvironmentCapability(nil), recorded.Spec.EnvironmentCapabilities...)
		if facts.Scope.Kind == scope.KindResourceGroup {
			resolved.GroupUID = facts.Scope.Ref.UID
		}
	}
	return resolved, nil
}

// earlierTime keeps the tighter of a token's sandbox deadline and the live
// sandbox deadline. A token issued for a shorter sandbox cannot be extended by
// editing the session; a shortened sandbox stops the token earlier too.
func earlierTime(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case a.Before(b):
		return a
	default:
		return b
	}
}
