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

package agent

import (
	"context"
	"fmt"
	"time"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/modification"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// loadChangeApprovalPolicy reads the platform's singleton change approval
// policy. A missing policy means the documented defaults: dev 0, staging 1,
// prod 2. Any other object name is ignored here and refused at admission; the
// resolver only accepts the singleton.
var loadChangeApprovalPolicy = func(ctx context.Context) (*appv1.ChangeApprovalPolicy, error) {
	cli, err := pivot()
	if err != nil {
		return nil, nil
	}
	list := &appv1.ChangeApprovalPolicyList{}
	if err := cli.Direct().List(ctx, list, client.InNamespace(env.CubeNamespace())); err != nil {
		if apimeta.IsNoMatchError(err) || isNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("listing change approval policies: %w", err)
	}
	for i := range list.Items {
		policy := &list.Items[i]
		if policy.Name != appv1.ChangeApprovalPolicyName {
			continue
		}
		if err := resourcegroup.ValidateChangeApprovalPolicy(policy); err != nil {
			return nil, err
		}
		return policy, nil
	}
	return nil, nil
}

// effectiveSessionApproval builds the session's rule set from the API's own
// fields. It is the explicit layer the shared decision applies above the
// session default and the inherited administrator default.
func effectiveSessionApproval(session *appv1.AgentSession) *appv1.SessionApproval {
	if session == nil || session.Spec.Approval == nil {
		return nil
	}
	copied := *session.Spec.Approval
	copied.KindRules = append([]appv1.KindApprovalRule(nil), session.Spec.Approval.KindRules...)
	copied.ResourceRules = append([]appv1.ResourceApprovalRule(nil), session.Spec.Approval.ResourceRules...)
	return &copied
}

// modificationApprovalSnapshot freezes the session policy basis onto one
// modification request. The request's own digest is filled in once the
// immutable request digest is known.
func modificationApprovalSnapshot(session *appv1.AgentSession, environment appv1.Environment, required int, resolution modification.PolicyResolution, capturedAt time.Time) *appv1.ApprovalSnapshot {
	snapshot := &appv1.ApprovalSnapshot{
		Kind:              appv1.ApprovalSnapshotKindModificationRequest,
		Environment:       environment,
		RequiredApprovers: required,
		CapturedAt:        metav1.NewTime(capturedAt),
		DefaultAction:     appv1.ApprovalActionManual,
	}
	if session != nil {
		if session.Spec.Approval != nil && session.Spec.Approval.DefaultAction != "" {
			snapshot.DefaultAction = session.Spec.Approval.DefaultAction
		}
		snapshot.PolicyRef = &appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)}
		snapshot.PolicyGeneration = session.Generation
		snapshot.Rules = sessionApprovalRuleSnapshots(session)
	}
	if resolution.RejectedBy != nil {
		snapshot.PolicyRef = resolution.RejectedBy
	}
	return snapshot
}

func sessionApprovalRuleSnapshots(session *appv1.AgentSession) []appv1.ApprovalRuleSnapshot {
	if session == nil {
		return nil
	}
	snapshots := make([]appv1.ApprovalRuleSnapshot, 0)
	if session.Spec.Approval == nil {
		return snapshots
	}
	for _, rule := range session.Spec.Approval.KindRules {
		snapshots = append(snapshots, appv1.ApprovalRuleSnapshot{
			Source:     "session",
			Kind:       rule.Kind,
			Operations: rule.Operations,
			Action:     rule.Action,
		})
	}
	for _, rule := range session.Spec.Approval.ResourceRules {
		snapshots = append(snapshots, appv1.ApprovalRuleSnapshot{
			Source:      "session",
			Kind:        rule.Kind,
			ResourceUID: rule.UID,
			Operations:  rule.Operations,
			Action:      rule.Action,
		})
	}
	return snapshots
}
