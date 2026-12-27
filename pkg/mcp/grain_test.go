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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	grainMCPCluster   = "sit-98"
	grainMCPClusterID = "cluster-uid-sit-98"
	grainMCPMemberNS  = "gym"
	grainMCPGroupUID  = "group-uid-grain"
)

func grainMCPStorage() string {
	return agentgrain.StorageNamespaceFor(grainMCPClusterID, grainMCPMemberNS)
}

func grainMCPSession() *appv1.AgentSession {
	storage := grainMCPStorage()
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sess-grain",
			Namespace: storage,
			UID:       types.UID("uid-grain"),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "root", Client: "claude-code"},
			GroupRef: appv1.GroupRef{
				Name:      "shop-web",
				UID:       grainMCPGroupUID,
				Cluster:   grainMCPCluster,
				Namespace: storage,
			},
			Mode:  appv1.SessionModeReadOnly,
			Tools: agentgrain.GrainSessionTools(),
		},
		Status: appv1.AgentSessionStatus{
			Phase:     appv1.SessionPhaseReady,
			ExpiresAt: &metav1.Time{Time: time.Now().Add(time.Hour)},
			TokenJTI:  "jti-grain",
		},
	}
}

// A namespace-grain token carries the stored session's synthetic namespace and
// name so the platform can find the session record, while Resolve returns the
// recorded scope: the readonly grain mode and the grain tool set.
func TestGrainTokenCarriesStoredSessionAndResolvesItsFacts(t *testing.T) {
	session := grainMCPSession()
	storage := grainMCPStorage()

	established := establishedFrom(t, session)
	if established.SessionNamespace != storage {
		t.Errorf("token session namespace = %q, want the stored namespace %q", established.SessionNamespace, storage)
	}
	if established.SessionName != session.Name {
		t.Errorf("token session name = %q, want %q", established.SessionName, session.Name)
	}

	resolved, err := Resolve(session, established)
	if err != nil {
		t.Fatalf("Resolve for a grain session: %v", err)
	}
	if resolved.SessionNamespace != storage || resolved.SessionName != session.Name {
		t.Errorf("resolved session address = %s/%s, want the stored %s/%s",
			resolved.SessionNamespace, resolved.SessionName, storage, session.Name)
	}
	if resolved.Owner != session.Spec.Owner.User || resolved.GroupUID != grainMCPGroupUID {
		t.Errorf("resolved identity = owner %q group %q, want the recorded session's", resolved.Owner, resolved.GroupUID)
	}
	if resolved.Mode != ModeReadOnly {
		t.Errorf("resolved mode = %q, want readonly", resolved.Mode)
	}
	if len(resolved.Tools) != len(agentgrain.GrainSessionTools()) {
		t.Errorf("resolved tools = %v, want the grain readonly set", resolved.Tools)
	}

	// Every grain tool is reachable in readonly mode; the write and request
	// tools a grain workspace does not have are refused.
	for _, tool := range agentgrain.GrainSessionTools() {
		if err := resolved.Authorize(mustTool(t, string(tool))); err != nil {
			t.Errorf("Authorize(%s) for a grain session = %v, want it allowed", tool, err)
		}
	}
	for _, tool := range []string{
		string(appv1.ToolSandboxApply),
		string(appv1.ToolProposeChange),
		string(appv1.ToolRequestPermission),
		string(appv1.ToolValidateChange),
		string(appv1.ToolRequestScaleWorkload),
		string(appv1.ToolRequestSetContainerImage),
		string(appv1.ToolRequestRestartWorkload),
		string(appv1.ToolRequestDeleteWorkload),
		string(appv1.ToolRequestCreateDeployment),
	} {
		if err := resolved.Authorize(mustTool(t, tool)); err == nil {
			t.Errorf("Authorize(%s) for a grain readonly session = nil, want a refusal", tool)
		}
	}
}

// Resolve still compares the recorded session's facts for a grain token: a
// session whose group changed is refused even though the token verifies.
func TestGrainResolveRefusesAChangedGroup(t *testing.T) {
	recorded := grainMCPSession()
	established := establishedFrom(t, recorded)

	recorded.Spec.GroupRef.UID = "another-group-uid"
	if resolved, err := Resolve(recorded, established); err == nil {
		t.Fatalf("Resolve = %+v, want a refusal for a session moved to another group", resolved)
	}
}
