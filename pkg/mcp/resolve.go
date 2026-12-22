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

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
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
	if established.UID != string(recorded.UID) {
		return Session{}, fmt.Errorf("the token names session %s, not %s", established.UID, recorded.UID)
	}
	if recorded.Status.Phase != appv1.SessionPhaseReady {
		return Session{}, fmt.Errorf("the session is %s", recorded.Status.Phase)
	}
	if recorded.Status.TokenJTI == "" || recorded.Status.TokenJTI != established.TokenJTI {
		return Session{}, fmt.Errorf("the token is no longer the session's current one")
	}
	if recorded.Status.ExpiresAt == nil || recorded.Status.ExpiresAt.IsZero() {
		return Session{}, fmt.Errorf("the session has no expiry, and a session without one is not trusted")
	}
	if recorded.Spec.Mode != established.Mode {
		return Session{}, fmt.Errorf("the session's mode is now %q, and the token carries %q",
			recorded.Spec.Mode, established.Mode)
	}
	if recorded.Spec.GroupRef.UID != established.GroupUID {
		return Session{}, fmt.Errorf("the session is scoped to group %s, and the token carries %s",
			recorded.Spec.GroupRef.UID, established.GroupUID)
	}
	if recorded.Spec.Mode == appv1.SessionModeSandbox &&
		recorded.Status.SandboxNamespaceUID != established.SandboxNamespaceUID {
		return Session{}, fmt.Errorf("the session's sandbox is no longer the one the token was issued for")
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
		tools = append(tools, string(tool))
	}

	return Session{
		UID:                 string(recorded.UID),
		Owner:               recorded.Spec.Owner.User,
		SessionNamespace:    recorded.Namespace,
		SessionName:         recorded.Name,
		TokenJTI:            recorded.Status.TokenJTI,
		GroupUID:            recorded.Spec.GroupRef.UID,
		SandboxNamespaceUID: recorded.Status.SandboxNamespaceUID,
		Mode:                recorded.Spec.Mode,
		Tools:               tools,
		ExpiresAt:           recorded.Status.ExpiresAt.Time,
	}, nil
}
