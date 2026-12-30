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

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
)

const (
	// landingConditionType is the condition a landing adds to a change request.
	landingConditionType = "Landed"
	// landingClaimReason marks the one in-flight landing attempt. A claim is
	// written before a member write and replaced by the final Landed condition.
	landingClaimReason = "Landing"
	// landingUncertainReason keeps the claim after a runner error because the
	// write may or may not have happened; a person must verify before retry.
	landingUncertainReason = "LandingUncertain"
)

func helmLandingReleaseLabel(outcome *helmLandingOutcome) string {
	if outcome == nil || outcome.Release.Name == "" {
		return ""
	}
	if outcome.Release.Namespace == "" {
		return outcome.Release.Name
	}
	return outcome.Release.String()
}

// message is the change request's status message after a landing.
func (o *helmLandingOutcome) message(user string) string {
	if o == nil || o.Release.Name == "" {
		return fmt.Sprintf("landed by %s", user)
	}
	executor := o.Executor
	if executor == "" {
		executor = user
	}
	label := helmLandingReleaseLabel(o)
	operation := o.Operation
	if operation == "" {
		return fmt.Sprintf("landed by %s", executor)
	}
	base := fmt.Sprintf("landed Helm %s of %s by %s", operation, label, executor)
	if !o.ResultVerified {
		if o.ResultStatus != "" {
			return fmt.Sprintf("%s; the result could not be verified: %s", base, o.ResultStatus)
		}
		return base + "; the result could not be verified"
	}
	if o.Operation == agenthelm.OperationUninstall {
		return base + "; the release was removed and verified"
	}
	return fmt.Sprintf("%s at revision %d", base, o.ResultRevision)
}

// reason is the Landed condition reason for this outcome.
func (o *helmLandingOutcome) reason() string {
	if o == nil || o.Release.Name == "" {
		return "Landed"
	}
	if o.ResultVerified {
		return "HelmExecuted"
	}
	return "HelmResultUnverified"
}

// condition is the Landed condition message for this outcome.
func (o *helmLandingOutcome) condition(user string) string {
	if o == nil || o.Release.Name == "" {
		return fmt.Sprintf("landed by %s", user)
	}
	executor := o.Executor
	if executor == "" {
		executor = user
	}
	label := helmLandingReleaseLabel(o)
	base := fmt.Sprintf("Helm %s of %s landed by %s", o.Operation, label, executor)
	if !o.ResultVerified {
		if o.ResultStatus != "" {
			return fmt.Sprintf("%s; the result could not be verified: %s", base, o.ResultStatus)
		}
		return base + "; the result could not be verified"
	}
	if o.Operation == agenthelm.OperationUninstall {
		return base + "; the release was removed and verified"
	}
	return fmt.Sprintf("%s at revision %d", base, o.ResultRevision)
}

// changeLandingAuditRecord is the actual landing outcome recorded as the
// ChangeRequest.Land event body. It carries metadata and digests, never Helm
// values or rendered manifests.
type changeLandingAuditRecord struct {
	ChangeRequest string                  `json:"changeRequest"`
	Namespace     string                  `json:"namespace"`
	Phase         string                  `json:"phase"`
	Source        string                  `json:"source,omitempty"`
	LandedBy      string                  `json:"landedBy"`
	Outcome       string                  `json:"outcome,omitempty"`
	Helm          *helmLandingAuditRecord `json:"helm,omitempty"`
}

type helmLandingAuditRecord struct {
	Operation        string `json:"operation,omitempty"`
	Release          string `json:"release,omitempty"`
	ReleaseCluster   string `json:"releaseCluster,omitempty"`
	ReleaseNamespace string `json:"releaseNamespace,omitempty"`
	ReleaseName      string `json:"releaseName,omitempty"`
	ReviewedDigest   string `json:"reviewedDigest,omitempty"`
	ContentName      string `json:"contentName,omitempty"`
	ContentUID       string `json:"contentUID,omitempty"`
	TargetRevision   int    `json:"targetRevision,omitempty"`
	ResultRevision   int    `json:"resultRevision,omitempty"`
	ResultStatus     string `json:"resultStatus,omitempty"`
	ResultVerified   bool   `json:"resultVerified"`
	Executor         string `json:"executor,omitempty"`
	Message          string `json:"message,omitempty"`
}

func helmLandingAuditOf(outcome *helmLandingOutcome, user string) *helmLandingAuditRecord {
	if outcome == nil || (outcome.Release.Name == "" && outcome.Operation == "") {
		return nil
	}
	executor := outcome.Executor
	if executor == "" {
		executor = user
	}
	return &helmLandingAuditRecord{
		Operation:        string(outcome.Operation),
		Release:          helmLandingReleaseLabel(outcome),
		ReleaseCluster:   outcome.Release.Cluster,
		ReleaseNamespace: outcome.Release.Namespace,
		ReleaseName:      outcome.Release.Name,
		ReviewedDigest:   outcome.ReviewedDigest,
		ContentName:      outcome.ContentName,
		ContentUID:       outcome.ContentUID,
		TargetRevision:   outcome.TargetRevision,
		ResultRevision:   outcome.ResultRevision,
		ResultStatus:     outcome.ResultStatus,
		ResultVerified:   outcome.ResultVerified,
		Executor:         executor,
		Message:          outcome.condition(user),
	}
}

// setChangeLandingAudit records the landing event and its audit chain. A Helm
// landing is audited from the outcome the executor actually observed; the
// other sources record the decision with no Helm outcome.
func setChangeLandingAudit(c *gin.Context, change *appv1.ChangeRequest, user string, outcome *helmLandingOutcome) {
	if c == nil || change == nil {
		return
	}
	result := "landed"
	if outcome != nil && !outcome.ResultVerified {
		result = "landed-unverified"
	}
	record := changeLandingAuditRecord{
		ChangeRequest: change.Name,
		Namespace:     change.Namespace,
		Phase:         string(appv1.ChangeRequestPhaseApplied),
		Source:        string(change.Spec.Source),
		LandedBy:      user,
		Outcome:       result,
		Helm:          helmLandingAuditOf(outcome, user),
	}
	auditutils.SetAuditInfo(c, auditutils.LandChangeRequest, change.Name, record)
	chain := auditutils.Chain{
		SessionUID:       change.Spec.SessionRef.UID,
		GroupUID:         change.Spec.GroupRef.UID,
		RequestID:        change.Name,
		SessionName:      change.Spec.SessionRef.Name,
		SessionNamespace: change.Spec.SessionRef.Namespace,
		GroupName:        change.Spec.GroupRef.Name,
		GroupNamespace:   change.Spec.GroupRef.Namespace,
		Cluster:          change.Spec.GroupRef.Cluster,
		Owner:            change.Status.Requester,
		Decision:         "allow",
		Result:           result,
		ResultDigest:     change.Spec.Evidence.Digest,
		Details:          record,
	}
	if outcome != nil {
		if outcome.ReviewedDigest != "" {
			chain.ResultDigest = outcome.ReviewedDigest
		}
		if outcome.Release.Name != "" {
			chain.Target = &auditutils.Target{
				Cluster:   outcome.Release.Cluster,
				Namespace: outcome.Release.Namespace,
				Kind:      "HelmRelease",
				Name:      outcome.Release.Name,
			}
		}
	}
	auditutils.SetChain(c, chain)
}

// helmSetLandingAudit records one performed Helm landing with its actual
// operation, revisions, content identity and verification result.
func helmSetLandingAudit(c *gin.Context, change *appv1.ChangeRequest, user string, outcome helmLandingOutcome) {
	setChangeLandingAudit(c, change, user, &outcome)
}

// landingUncertainMessage says the runner was entered and its result is
// unknown, so the record must keep a claim and direct a person to verify the
// member state before any retry.
func landingUncertainMessage(outcome helmLandingOutcome, user string) string {
	executor := outcome.Executor
	if executor == "" {
		executor = user
	}
	label := helmLandingReleaseLabel(&outcome)
	if label == "" {
		return fmt.Sprintf("the Helm runner started as %s but returned an error; the result is unknown and requires manual verification before retry", executor)
	}
	return fmt.Sprintf("the Helm %s of %s run by %s started but returned an error; the result is unknown and requires manual verification before retry", outcome.Operation, label, executor)
}

// settleFailedHelmLanding chooses between the two failures that look alike in
// the route: a pre-runner refusal (the member write never started) releases the
// claim; a runner error may have changed the member, so the claim stays and the
// record requires manual verification. A second land cannot execute in either
// case until the condition is resolved.
func settleFailedHelmLanding(c *gin.Context, change *appv1.ChangeRequest, user string, outcome helmLandingOutcome) {
	ctx := context.Background()
	if c != nil && c.Request != nil {
		ctx = c.Request.Context()
	}
	if outcome.RunnerStarted {
		markChangeLandingUncertain(ctx, c, change, user, outcome)
		return
	}
	releaseChangeLandingClaim(ctx, change, user)
}

// markChangeLandingUncertain rewrites the claim as an uncertain attempt. It
// only touches the claim this caller wrote and leaves Phase Accepted, so the
// change is neither replayed nor recorded as landed.
func markChangeLandingUncertain(ctx context.Context, c *gin.Context, change *appv1.ChangeRequest, user string, outcome helmLandingOutcome) {
	if change == nil {
		return
	}
	pivotClient, err := pivot()
	if err != nil {
		return
	}
	message := landingUncertainMessage(outcome, user)
	expected := fmt.Sprintf("landing by %s", user)
	updated := false
	_ = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.ChangeRequest{}
		if err := pivotClient.Direct().Get(ctx, types.NamespacedName{Namespace: change.Namespace, Name: change.Name}, current); err != nil {
			return err
		}
		if current.Status.LandedBy != "" {
			return nil
		}
		claim := meta.FindStatusCondition(current.Status.Conditions, landingConditionType)
		if current.Status.Phase != appv1.ChangeRequestPhaseAccepted || claim == nil || claim.Reason != landingClaimReason || claim.Message != expected {
			return nil
		}
		current.Status.Message = message
		meta.SetStatusCondition(&current.Status.Conditions, metav1.Condition{
			Type:               landingConditionType,
			Status:             metav1.ConditionFalse,
			Reason:             landingUncertainReason,
			Message:            message,
			ObservedGeneration: current.Generation,
		})
		if err := pivotClient.Direct().Status().Update(ctx, current); err != nil {
			return err
		}
		updated = true
		return nil
	})
	if updated && c != nil {
		helmSetLandingUncertainAudit(c, change, user, outcome)
	}
}

// helmSetLandingUncertainAudit records an attempted landing whose runner
// error left the result unknown. It does not claim the change was applied.
func helmSetLandingUncertainAudit(c *gin.Context, change *appv1.ChangeRequest, user string, outcome helmLandingOutcome) {
	if c == nil || change == nil {
		return
	}
	record := changeLandingAuditRecord{
		ChangeRequest: change.Name,
		Namespace:     change.Namespace,
		Phase:         string(appv1.ChangeRequestPhaseAccepted),
		Source:        string(change.Spec.Source),
		Outcome:       "runner-result-uncertain",
		Helm:          helmLandingAuditOf(&outcome, user),
	}
	auditutils.SetAuditInfo(c, auditutils.LandChangeRequest, change.Name, record)
	chain := auditutils.Chain{
		SessionUID:       change.Spec.SessionRef.UID,
		GroupUID:         change.Spec.GroupRef.UID,
		RequestID:        change.Name,
		SessionName:      change.Spec.SessionRef.Name,
		SessionNamespace: change.Spec.SessionRef.Namespace,
		GroupName:        change.Spec.GroupRef.Name,
		GroupNamespace:   change.Spec.GroupRef.Namespace,
		Cluster:          change.Spec.GroupRef.Cluster,
		Owner:            change.Status.Requester,
		Decision:         "uncertain",
		Result:           "runner-result-uncertain",
		ResultDigest:     change.Spec.Evidence.Digest,
		Details:          record,
	}
	if outcome.ReviewedDigest != "" {
		chain.ResultDigest = outcome.ReviewedDigest
	}
	if outcome.Release.Name != "" {
		chain.Target = &auditutils.Target{
			Cluster:   outcome.Release.Cluster,
			Namespace: outcome.Release.Namespace,
			Kind:      "HelmRelease",
			Name:      outcome.Release.Name,
		}
	}
	auditutils.SetChain(c, chain)
}

// helmWriteBackBinding updates the resource group's explicit Helm binding to
// the revision the executed release actually reached. An uninstall removes the
// binding because the release it named is gone. If the result was not verified
// (or the group/binding can no longer be updated), the caller leaves the change
// recorded as Applied and surfaces the writeback warning instead of claiming
// the binding moved.
func helmWriteBackBinding(ctx context.Context, change *appv1.ChangeRequest, outcome helmLandingOutcome) error {
	if change == nil || change.Spec.Source != appv1.ChangeSourceHelm {
		return nil
	}
	return helmWriteBackGroup(ctx, change.Spec.GroupRef, outcome)
}
func helmWriteBackGroup(ctx context.Context, groupRef appv1.GroupRef, outcome helmLandingOutcome) error {
	if !outcome.ResultVerified {
		return fmt.Errorf("the Helm landing result was not verified, so the group binding was left unchanged")
	}

	if groupRef.Name == "" || groupRef.Namespace == "" || groupRef.UID == "" || groupRef.Cluster == "" {
		return fmt.Errorf("the change names no complete resource group reference for binding writeback")
	}
	if outcome.Release.Name == "" || outcome.Release.Cluster == "" || outcome.Release.Namespace == "" {
		return fmt.Errorf("the Helm landing names no complete release reference for binding writeback")
	}

	var release *agenthelm.Release
	if outcome.Operation != agenthelm.OperationUninstall {
		loader, err := helmLoaderOf(outcome.Release.Cluster, outcome.Release.Namespace)
		if err != nil {
			return fmt.Errorf("opening the Helm release for binding writeback: %w", err)
		}
		release, err = loader.Get(ctx, outcome.Release.Name, 0)
		if err != nil {
			return fmt.Errorf("reading the landed release %s for binding writeback: %w", outcome.Release.String(), err)
		}
		if release.Version <= 0 {
			return fmt.Errorf("the landed release %s has no revision to write back", outcome.Release.String())
		}
	}

	pivotClient, err := pivot()
	if err != nil {
		return err
	}
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		group := &appv1.ResourceGroup{}
		if err := pivotClient.Direct().Get(ctx, types.NamespacedName{Namespace: groupRef.Namespace, Name: groupRef.Name}, group); err != nil {
			return err
		}
		if string(group.UID) != groupRef.UID {
			return fmt.Errorf("the change's resource group was replaced before binding writeback")
		}
		index := -1
		for i, binding := range group.Spec.HelmBindings {
			if binding.Cluster == outcome.Release.Cluster && binding.Namespace == outcome.Release.Namespace && binding.Name == outcome.Release.Name {
				index = i
				break
			}
		}
		if index < 0 {
			return fmt.Errorf("the landed Helm release %s is no longer bound to group %s", outcome.Release.String(), group.Name)
		}
		if outcome.Operation == agenthelm.OperationUninstall {
			remaining := make([]appv1.HelmReleaseBinding, 0, len(group.Spec.HelmBindings)-1)
			remaining = append(remaining, group.Spec.HelmBindings[:index]...)
			remaining = append(remaining, group.Spec.HelmBindings[index+1:]...)
			group.Spec.HelmBindings = remaining
		} else {
			binding := group.Spec.HelmBindings[index]
			binding.UID = release.StorageUID
			binding.Revision = release.Version
			binding.ChartVersion = release.ChartVersion
			binding.Resources = make([]appv1.TargetObject, 0, len(release.Resources))
			for _, resource := range release.Resources {
				binding.Resources = append(binding.Resources, appv1.TargetObject{
					Namespace:  resource.Namespace,
					UID:        resource.UID,
					APIVersion: resource.APIVersion,
					Kind:       resource.Kind,
					Name:       resource.Name,
				})
			}
			group.Spec.HelmBindings[index] = binding
		}
		return pivotClient.Direct().Update(ctx, group)
	})
	if err != nil {
		return fmt.Errorf("updating the resource group Helm binding: %w", err)
	}
	return nil
}
