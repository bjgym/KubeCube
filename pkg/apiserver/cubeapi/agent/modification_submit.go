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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/util/retry"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/modification"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	maxModificationReasonBytes = 500
	maxModificationBodyBytes   = 64 << 10
	maxModificationKeyLength   = 128
)

type modificationSubmission struct {
	Cluster          string           `json:"cluster,omitempty"`
	Namespace        string           `json:"namespace"`
	APIVersion       string           `json:"apiVersion"`
	Kind             string           `json:"kind"`
	Name             string           `json:"name"`
	Replicas         *int32           `json:"replicas,omitempty"`
	Container        string           `json:"container,omitempty"`
	Image            string           `json:"image,omitempty"`
	Reason           string           `json:"reason"`
	RequestedTimeout *metav1.Duration `json:"requestedTimeout,omitempty"`
	IdempotencyKey   string           `json:"idempotencyKey"`
}

type modificationSubmissionDigest struct {
	Tool             appv1.ToolName   `json:"tool"`
	Cluster          string           `json:"cluster,omitempty"`
	Namespace        string           `json:"namespace"`
	APIVersion       string           `json:"apiVersion"`
	Kind             string           `json:"kind"`
	Name             string           `json:"name"`
	Replicas         *int32           `json:"replicas,omitempty"`
	Container        string           `json:"container,omitempty"`
	Image            string           `json:"image,omitempty"`
	Reason           string           `json:"reason"`
	RequestedTimeout *metav1.Duration `json:"requestedTimeout,omitempty"`
	IdempotencyKey   string           `json:"idempotencyKey"`
}

var modificationRoutes = []struct {
	action string
	tool   appv1.ToolName
}{
	{"scale", appv1.ToolRequestScaleWorkload},
	{"set-container-image", appv1.ToolRequestSetContainerImage},
	{"restart", appv1.ToolRequestRestartWorkload},
	{"delete", appv1.ToolRequestDeleteWorkload},
	{agentapi.ModificationActionCreateDeployment, appv1.ToolRequestCreateDeployment},
}

// AddModificationRequestApisTo registers the request-only tools. Each
// tool has its own route so the agent audit middleware attributes the exact tool
// without trusting a body field.
func AddModificationRequestApisTo(group *gin.RouterGroup) {
	for _, route := range modificationRoutes {
		path, err := agentapi.ModificationRequestAction(route.action)
		if err != nil {
			continue
		}
		tool := route.tool
		group.POST(relative(path), func(c *gin.Context) {
			submitModificationRequest(c, tool)
		})
	}
}

func decodeModificationSubmission(c *gin.Context, into *modificationSubmission) error {
	decoder := json.NewDecoder(io.LimitReader(c.Request.Body, maxModificationBodyBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return fmt.Errorf("the body carries more than one JSON value")
		}
		return err
	}
	return nil
}

// requestGroupKindRefusal applies the same rule at execution, where only the
// request's group reference is at hand: an approval that was given while a kind
// was allowed must not execute after the group's policy took it away.
func requestGroupKindRefusal(ctx context.Context, ref appv1.GroupRef, apiVersion, kind string) (bool, string, error) {
	if ref.Name == "" {
		return false, "", nil
	}
	group, err := resourceGroupOf(ctx, ref.Namespace, ref.Name)
	if err != nil {
		return false, "", err
	}
	if group == nil {
		return false, "", nil
	}
	return scopeKindRefusal(group, apiVersion, kind)
}

func scopeKindRefusal(group *appv1.ResourceGroup, apiVersion, kind string) (bool, string, error) {
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		return false, "", err
	}
	gvk := gv.WithKind(kind)
	if resourcegroup.IsAnchor(gvk.GroupKind()) {
		return false, "", nil
	}
	if !permission.KindPolicyOf(group.Spec.Scope).Refuses(gvk) {
		return false, "", nil
	}
	name := gvk.Kind
	if gvk.Group != "" {
		name = gvk.Group + "/" + name
	}
	return true, name, nil
}

func validateModificationSubmission(tool appv1.ToolName, sub *modificationSubmission) (appv1.ModificationOperation, error) {
	if !modification.IsRequestTool(tool) {
		return appv1.ModificationOperation{}, fmt.Errorf("the tool %q is not a request-only modification tool", tool)
	}
	if sub.Namespace == "" || sub.Name == "" {
		return appv1.ModificationOperation{}, fmt.Errorf("the target must name a namespace and an object")
	}
	if errs := validation.IsDNS1123Label(sub.Namespace); len(errs) > 0 {
		return appv1.ModificationOperation{}, fmt.Errorf("the target namespace %q is not valid: %s", sub.Namespace, strings.Join(errs, "; "))
	}
	if errs := validation.IsDNS1123Subdomain(sub.Name); len(errs) > 0 {
		return appv1.ModificationOperation{}, fmt.Errorf("the target name %q is not valid: %s", sub.Name, strings.Join(errs, "; "))
	}
	if strings.TrimSpace(sub.Reason) == "" {
		return appv1.ModificationOperation{}, fmt.Errorf("a modification submission needs a reason")
	}
	if utf8.RuneCountInString(sub.Reason) > maxModificationReasonBytes {
		return appv1.ModificationOperation{}, fmt.Errorf("the reason is longer than %d characters", maxModificationReasonBytes)
	}
	if sub.IdempotencyKey == "" || len(sub.IdempotencyKey) > maxModificationKeyLength {
		return appv1.ModificationOperation{}, fmt.Errorf("an idempotencyKey between 1 and %d characters is required", maxModificationKeyLength)
	}
	if sub.RequestedTimeout != nil {
		if sub.RequestedTimeout.Duration <= 0 {
			return appv1.ModificationOperation{}, fmt.Errorf("requestedTimeout must be positive")
		}
		if sub.RequestedTimeout.Duration > modification.MaxDecisionTimeout {
			return appv1.ModificationOperation{}, fmt.Errorf("requestedTimeout must not exceed %s", modification.MaxDecisionTimeout)
		}
	}
	operation := appv1.ModificationOperation{
		Tool:      tool,
		Version:   modification.ToolVersion,
		Replicas:  sub.Replicas,
		Container: sub.Container,
		Image:     sub.Image,
	}
	if err := modification.ValidateOperation(operation); err != nil {
		return appv1.ModificationOperation{}, err
	}
	if err := modification.ValidateTargetRef(tool, appv1.ModificationTarget{
		Namespace:  sub.Namespace,
		APIVersion: sub.APIVersion,
		Kind:       sub.Kind,
		Name:       sub.Name,
	}); err != nil {
		return appv1.ModificationOperation{}, err
	}
	return operation, nil
}

func modificationArgsDigest(tool appv1.ToolName, sub *modificationSubmission) (string, error) {
	return agentapi.ArgsDigest(modificationSubmissionDigest{
		Tool: tool, Cluster: sub.Cluster, Namespace: sub.Namespace, APIVersion: sub.APIVersion, Kind: sub.Kind, Name: sub.Name,
		Replicas: sub.Replicas, Container: sub.Container, Image: sub.Image, Reason: sub.Reason,
		RequestedTimeout: sub.RequestedTimeout, IdempotencyKey: sub.IdempotencyKey,
	})
}

// modificationPreDecisionRefusal reports whether a refusal source is a guard the
// submission is checked against before the approval layer resolves any rule: the
// target shape, the session's scope, its selection and the group's own policy.
// Such a guard creates no modification request, so the tool-call chain keeps the
// session identity, the pinned target and the digests it has already accumulated
// and attaches no request record; the tool-call event's deny decision and its
// refusal message are the audit record of that attempt.
func modificationPreDecisionRefusal(source string) bool {
	switch source {
	case "input", "target", "scope", "selection", "group":
		return true
	default:
		return false
	}
}

// modificationRefusalDetails is the structured refusal record of an approval
// rule that actually resolved against the submission (an embedded session rule,
// a group operation ceiling, a forced level or the session's standing default
// approval). It names the actor, the owner, the tool and the rule family that
// refused; it carries no raw arguments and no object content.
func modificationRefusalDetails(c *gin.Context, session *appv1.AgentSession, owner string, tool appv1.ToolName, stage, reason string) map[string]interface{} {
	details := map[string]interface{}{
		"event":   "deny",
		"stage":   stage,
		"outcome": "refused",
		"actor":   "agent:" + session.Name,
		"owner":   owner,
		"tool":    string(tool),
		"reason":  reason,
	}
	if chain := audit.ChainFrom(c); chain.Target != nil {
		details["target"] = chain.Target
	}
	return details
}

// submitModificationRequest is the agent-facing path. It records one typed
// operation for a human; it never calls the member write API.
func submitModificationRequest(c *gin.Context, tool appv1.ToolName) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	// Seed the tool-call audit chain with the acting session, owner and tool
	// before any validation can refuse the call. The agent audit middleware
	// adds the argument hash, response digest and any refusal reason; success
	// adds the request identity, target pins and the structured creation record.
	c = audit.SetChain(c, audit.Chain{
		SessionUID:       string(session.UID),
		GroupUID:         session.Spec.GroupRef.UID,
		SessionName:      session.Name,
		SessionNamespace: session.Namespace,
		GroupName:        session.Spec.GroupRef.Name,
		GroupNamespace:   session.Spec.GroupRef.Namespace,
		Cluster:          sessionScopeCluster(&session),
		Owner:            session.Spec.Owner.User,
		Tool:             string(tool),
	})
	if session.Status.Phase != appv1.SessionPhaseReady {
		fail(c, http.StatusConflict, "the session is %s, and a modification is proposed from a %s session", session.Status.Phase, appv1.SessionPhaseReady)
		return
	}
	tenantRequest := tenantDeploymentTool(&session, tool)
	if !tenantRequest && (!session.WantsSandbox() && !explicitGroupRequestSession(&session) || tool == appv1.ToolRequestCreateDeployment) {
		fail(c, http.StatusForbidden, "this modification requires a sandbox session, an explicit resource-group session with the Kubernetes capability, or a tenant Deployment request")
		return
	}
	if !sessionHasTool(session, tool) {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", tool)
		return
	}
	if _, grain := agentgrain.GrainManagedNamespace(sessionScopeCluster(&session)); grain {
		fail(c, http.StatusBadRequest, "namespace-grain workspaces do not support modification requests")
		return
	}

	sub := &modificationSubmission{}
	if err := decodeModificationSubmission(c, sub); err != nil {
		fail(c, http.StatusBadRequest, "the modification request could not be read: %s", err.Error())
		return
	}
	operation, err := validateModificationSubmission(tool, sub)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	argsDigest, err := modificationArgsDigest(tool, sub)
	if err != nil {
		fail(c, http.StatusInternalServerError, "hashing the submission: %s", err.Error())
		return
	}
	name, err := agentapi.RequestName(constants.RequestIDPrefixModification, string(session.UID), sub.IdempotencyKey)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	c = audit.SetChain(c, audit.Chain{RequestID: name, ArgsHash: argsDigest})

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	// A retry must be answered from the record it reserved before any live
	// target read: the target may have moved on since the first submission.
	ctx := c.Request.Context()
	existing := &appv1.ModificationRequest{}
	if err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: name}, existing); err == nil {
		initialized, err := reconcileExistingModification(ctx, cli, &session, existing, argsDigest)
		if err != nil {
			failModificationSubmit(c, err)
			return
		}
		auditModificationReplay(c, initialized, &session)
		succeedAccepted(c, requestregistry.ReceiptOfModificationRequest(initialized))
		return
	} else if !apierrors.IsNotFound(err) {
		fail(c, http.StatusInternalServerError, "reading the idempotent modification record: %s", err.Error())
		return
	}

	cluster := sub.Cluster
	if cluster == "" {
		cluster = sessionScopeCluster(&session)
	}
	if cluster == "" {
		fail(c, http.StatusBadRequest, "the submission must name the target cluster for a session outside a resource group")
		return
	}
	target := appv1.ModificationTarget{
		Cluster:    cluster,
		APIVersion: sub.APIVersion,
		Kind:       sub.Kind,
		Namespace:  sub.Namespace,
		Name:       sub.Name,
	}
	c = audit.SetChain(c, audit.Chain{Target: &audit.Target{
		Cluster: target.Cluster, APIVersion: target.APIVersion, Kind: target.Kind,
		Namespace: target.Namespace, Name: target.Name,
	}})
	if err := modification.ValidateTargetRef(tool, target); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	if tenantRequest {
		if err := checkTenantDeploymentScope(ctx, &session, target); err != nil {
			failModificationSubmit(c, err)
			return
		}
	}
	targetNS, err := readMemberNamespace(ctx, target.Cluster, target.Namespace)
	if err != nil {
		failTargetRead(c, err)
		return
	}
	targetScope, err := scopeOfMemberNamespace(targetNS)
	if err != nil {
		fail(c, http.StatusForbidden, "%s", err.Error())
		return
	}
	policies, err := loadModificationPolicies(ctx)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	owner := session.Spec.Owner.User
	resolution := modification.ResolvePolicies(policies, modification.PolicyMatch{
		Owner: owner, SessionUID: string(session.UID), Tenant: targetScope.Tenant, Project: targetScope.Project,
	})
	if !modification.AllowedTool(tool, resolution) {
		// A policy that prohibits the tool refuses the submission before any
		// record exists. Put the policy identities and reason on the tool-call
		// audit chain so the refusal still names which policy applied.
		chain := audit.ChainFrom(c)
		details := map[string]interface{}{
			"event":    "deny",
			"stage":    "allowed-tools",
			"outcome":  "refused",
			"actor":    "agent:" + session.Name,
			"owner":    owner,
			"tool":     string(tool),
			"reason":   fmt.Sprintf("the tool %s is not allowed by the applicable modification approval policy", tool),
			"policies": resolution.Policies,
		}
		if chain.Target != nil {
			details["target"] = chain.Target
		}
		c = audit.SetChain(c, audit.Chain{Details: details})
		fail(c, http.StatusForbidden, "the tool %s is not allowed by the applicable modification approval policy", tool)
		return
	}

	object, err := resolveRequestObject(ctx, operation, &target, targetNS.UID)
	if err != nil {
		var failure *modificationFailure
		if errors.As(err, &failure) {
			failModificationSubmit(c, err)
		} else {
			failTargetRead(c, err)
		}
		return
	}
	c = audit.SetChain(c, audit.Chain{Target: &audit.Target{
		Cluster: target.Cluster, APIVersion: target.APIVersion, Kind: target.Kind,
		Namespace: target.Namespace, Name: target.Name,
		UID: target.UID, ResourceVersion: target.ResourceVersion,
	}})
	if target.UID == "" || target.ResourceVersion == "" {
		fail(c, http.StatusConflict, "the target object has no UID or resourceVersion, so it cannot be pinned")
		return
	}
	environment := modificationEnvironment(ctx, target.Cluster, target.Namespace, targetNS.Labels, targetScope)
	status := initialModificationStatus(time.Now(), &session, owner, environment, resolution)
	approvalDecision, err := DecideSessionModification(ctx, &session, requestImpact(tool, target, object))
	if err != nil {
		// The decision itself could not be reached (a scope, RBAC or policy read
		// failed). No rule refused the submission and no request exists, so the
		// chain keeps the identity, target and digests it already has; the HTTP
		// refusal and the tool-call event carry the failure.
		failModificationSubmit(c, err)
		return
	}
	var autoMatch *defaultApprovalMatch
	switch approvalDecision.Action {
	case appv1.ApprovalActionDeny:
		if resolution.Reject && resolution.RejectedBy != nil && approvalDecision.Source == "default" {
			// The inherited administrator default is Reject and no session rule
			// above it decided otherwise, so the refusal is the original
			// rejected-by-policy record: it is persisted, not leaked as pending.
			status.Phase = appv1.ModificationRequestPhaseRejected
			status.RejectedByPolicy = resolution.RejectedBy
			status.Message = fmt.Sprintf("rejected by modification approval policy %s/%s", resolution.RejectedBy.Namespace, resolution.RejectedBy.Name)
			autoMatch = nil
			break
		}
		// The shared decision is the only authority on a refusal: it resolves
		// the session's own rules above the inherited administrator default. A
		// refusal from a scope, selection or group guard short-circuits before
		// any rule resolves; only a rule or standing grant that actually
		// resolved against this submission attaches refusal details.
		stage := "session-approval"
		if approvalDecision.Source == "default-approval" {
			stage = "default-approval"
		}
		if !modificationPreDecisionRefusal(approvalDecision.Source) {
			c = audit.SetChain(c, audit.Chain{Details: modificationRefusalDetails(c, &session, owner, tool, stage, approvalDecision.Reason)})
		}
		refusalStatus := approvalDecision.Status
		if refusalStatus == 0 {
			refusalStatus = http.StatusForbidden
		}
		fail(c, refusalStatus, "%s", approvalDecision.Reason)
		return
	case appv1.ApprovalActionChangeRequest:
		fail(c, http.StatusConflict, "%s; submit a change request instead", approvalDecision.Reason)
		return
	case appv1.ApprovalActionAuto:
		autoMatch = approvalDecision.DefaultApproval
		if autoMatch == nil {
			autoMatch = &defaultApprovalMatch{
				Policy: appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
				Member: target,
			}
		}
	}
	preview, err := modification.BuildPreview(tool, operation, target, object, name)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	snapshot, err := modification.BuildSnapshot(tool, operation, target, object, name)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}

	// The snapshot ConfigMap is created before the request because its UID is
	// part of the immutable preview and therefore of the request digest. An
	// oversized target yields no ref and no ConfigMap; it never fails the
	// submission. A concurrent or earlier attempt that already created the
	// request is answered from that record.
	snapshotRef, err := storeModificationSnapshot(ctx, cli, &session, name, snapshot)
	if err != nil {
		if errors.Is(err, errModificationRequestAppeared) {
			existing = &appv1.ModificationRequest{}
			if getErr := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: name}, existing); getErr != nil {
				if apierrors.IsNotFound(getErr) {
					fail(c, http.StatusConflict, "the modification request is being created concurrently; refresh and retry")
					return
				}
				fail(c, http.StatusInternalServerError, "reading the modification record after a concurrent create: %s", getErr.Error())
				return
			}
			initialized, err := reconcileExistingModification(ctx, cli, &session, existing, argsDigest)
			if err != nil {
				failModificationSubmit(c, err)
				return
			}
			auditModificationReplay(c, initialized, &session)
			succeedAccepted(c, requestregistry.ReceiptOfModificationRequest(initialized))
			return
		}
		failModificationSnapshotStore(c, err)
		return
	}
	if snapshotRef != nil {
		preview.SnapshotRef = snapshotRef
	}
	requestDigest, err := modification.RequestDigest(name, target, operation, preview, sub.RequestedTimeout)
	if err != nil {
		cleanupModificationSnapshot(ctx, cli, snapshotRef, nil)
		fail(c, http.StatusInternalServerError, "hashing the modification request: %s", err.Error())
		return
	}
	if status.ApprovalSnapshot != nil {
		status.ApprovalSnapshot.Digest = requestDigest
	}
	if autoMatch != nil {
		applyDefaultApprovalStatus(&status, autoMatch, tool, owner, requestDigest, metav1.Now())
	}

	request := &appv1.ModificationRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: session.Namespace},
		Spec: appv1.ModificationRequestSpec{
			SessionRef:       appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
			GroupRef:         session.Spec.GroupRef,
			Target:           target,
			Operation:        operation,
			Preview:          preview,
			Reason:           sub.Reason,
			RequestDigest:    requestDigest,
			RequestedTimeout: sub.RequestedTimeout,
			IdempotencyKey:   sub.IdempotencyKey,
			ArgsDigest:       argsDigest,
		},
	}

	// A CRD with a status subresource ignores status on create. Create the
	// immutable record first, then write its initial status; a retry that finds
	// the empty-status record initializes it rather than creating a second one.
	if err := cli.Direct().Create(ctx, request); err != nil {
		if apierrors.IsAlreadyExists(err) {
			existing = &appv1.ModificationRequest{}
			if getErr := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: name}, existing); getErr != nil {
				cleanupModificationSnapshot(ctx, cli, snapshotRef, nil)
				fail(c, http.StatusInternalServerError, "reading the modification record after a concurrent create: %s", getErr.Error())
				return
			}
			cleanupModificationSnapshot(ctx, cli, snapshotRef, existing)
			initialized, err := reconcileExistingModification(ctx, cli, &session, existing, argsDigest)
			if err != nil {
				failModificationSubmit(c, err)
				return
			}
			auditModificationReplay(c, initialized, &session)
			succeedAccepted(c, requestregistry.ReceiptOfModificationRequest(initialized))
			return
		}
		cleanupModificationSnapshot(ctx, cli, snapshotRef, nil)
		fail(c, http.StatusInternalServerError, "creating the modification request: %s", err.Error())
		return
	}
	bindModificationSnapshot(ctx, cli, request)
	request.Status = status
	if err := cli.Direct().Status().Update(ctx, request); err != nil {
		// A concurrent initializer may have finished first. Answer from the
		// record if it now has a phase; otherwise fail closed.
		latest := &appv1.ModificationRequest{}
		if getErr := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: name}, latest); getErr == nil &&
			latest.Spec.SessionRef.UID == string(session.UID) && agentapi.SameSubmission(latest.Spec.ArgsDigest, argsDigest) && latest.Status.Phase != "" {
			auditModificationReplay(c, latest, &session)
			succeedAccepted(c, requestregistry.ReceiptOfModificationRequest(latest))
			return
		}
		fail(c, http.StatusInternalServerError, "writing the initial modification status: %s", err.Error())
		return
	}
	requestregistry.Notify(name)
	record := modificationCreationRecord(request, &session)
	setModificationSubmitChain(c, request, &session, record)
	sendModificationCreate(c, request, &session)
	if autoMatch != nil {
		result := executeModificationRequest(request)
		finished, finishErr := finishModificationExecution(request, result)
		if finishErr != nil {
			clog.Warn("modification request %s/%s: recording default-approved execution result: %v", request.Namespace, request.Name, finishErr)
			latest := &appv1.ModificationRequest{}
			if getErr := cli.Direct().Get(ctx, types.NamespacedName{Namespace: request.Namespace, Name: request.Name}, latest); getErr == nil {
				request = latest
			}
		} else if finished != nil {
			request = finished
		}
		requestregistry.Notify(request.Name)
		finalRecord := modificationCreationRecord(request, &session)
		setModificationSubmitChain(c, request, &session, finalRecord)
		sendModificationDefaultApprove(c, request, &session)
	}
	succeedAccepted(c, requestregistry.ReceiptOfModificationRequest(request))
}

// initialModificationStatus builds the one status the API writes immediately
// after creating the record. The base time lets a retry that completes an
// empty-status record keep a deadline derived from when the record was filed.
// The deadline comes from the session's explicit approval decision timeout, then
// the guardrail window, then the platform default; the submission's own
// requestedTimeout no longer influences it.
//
// A rejection is not stamped here: an administrator default action is inherited
// below the session's own rules, so only the shared decision knows whether this
// submission is refused. The status starts pending and the decision rewrites it.
func initialModificationStatus(base time.Time, session *appv1.AgentSession, owner string, environment appv1.Environment, resolution modification.PolicyResolution) appv1.ModificationRequestStatus {
	required := resourcegroup.ModificationApprovalFor(environment).Approvers
	if base.IsZero() {
		base = time.Now()
	}
	deadline := metav1.NewTime(modification.EffectiveDeadline(base, modification.SessionDecisionTimeout(session), resolution))
	return appv1.ModificationRequestStatus{
		Phase:                      appv1.ModificationRequestPhasePendingUser,
		Owner:                      owner,
		Environment:                environment,
		RequiredAuthorityApprovers: required,
		DecisionDeadline:           &deadline,
		Policies:                   resolution.Policies,
		ApprovalSnapshot:           modificationApprovalSnapshot(session, environment, required, resolution, base),
	}
}

// reconcileExistingModification answers a retry from the deterministic record.
// A record left with no status by a crashed initializer is completed in place;
// a record with a different session or arguments is a conflict.
func reconcileExistingModification(ctx context.Context, cli mgrclient.Client, session *appv1.AgentSession, existing *appv1.ModificationRequest, argsDigest string) (*appv1.ModificationRequest, error) {
	if existing.Spec.SessionRef.UID != string(session.UID) || !agentapi.SameSubmission(existing.Spec.ArgsDigest, argsDigest) {
		return nil, modFail(http.StatusConflict, "the idempotency key was already used for a different modification")
	}
	if existing.Status.Phase != "" {
		return existing, nil
	}
	return initializeUninitializedModification(ctx, cli, session, existing)
}

// initializeUninitializedModification completes a record whose status write
// did not land. The spec is already pinned and immutable, so only the initial
// policy/environment/deadline status is derived and written with optimistic
// concurrency. A competing initializer that wins first is the answer.
func initializeUninitializedModification(ctx context.Context, cli mgrclient.Client, session *appv1.AgentSession, existing *appv1.ModificationRequest) (*appv1.ModificationRequest, error) {
	target := existing.Spec.Target
	operation := existing.Spec.Operation
	typeName := operation.Tool
	targetNS, err := readMemberNamespace(ctx, target.Cluster, target.Namespace)
	if err != nil {
		return nil, modFail(http.StatusConflict, "the incomplete modification record's target namespace cannot be read: %v", err)
	}
	targetScope, err := scopeOfMemberNamespace(targetNS)
	if err != nil {
		return nil, modFail(http.StatusConflict, "the incomplete modification record's target scope cannot be read: %v", err)
	}
	policies, err := loadModificationPolicies(ctx)
	if err != nil {
		return nil, &modificationFailure{code: http.StatusInternalServerError, message: err.Error()}
	}
	owner := session.Spec.Owner.User
	resolution := modification.ResolvePolicies(policies, modification.PolicyMatch{
		Owner: owner, SessionUID: string(session.UID), Tenant: targetScope.Tenant, Project: targetScope.Project,
	})
	if !modification.AllowedTool(typeName, resolution) {
		return nil, modFail(http.StatusForbidden, "the tool %s is not allowed by the applicable modification approval policy", typeName)
	}
	environment := modificationEnvironment(ctx, target.Cluster, target.Namespace, targetNS.Labels, targetScope)
	status := initialModificationStatus(existing.CreationTimestamp.Time, session, owner, environment, resolution)
	if status.ApprovalSnapshot != nil {
		status.ApprovalSnapshot.Digest = existing.Spec.RequestDigest
	}
	if tenantDeploymentTool(session, typeName) {
		if err := checkTenantDeploymentScope(ctx, session, target); err != nil {
			return nil, err
		}
	}
	targetObject, err := resolveRequestObject(ctx, operation, &target, targetNS.UID)
	if err != nil {
		return nil, modFail(http.StatusConflict, "reading the target before initializing the request: %s", err.Error())
	}
	approvalDecision, err := DecideSessionModification(ctx, session, requestImpact(typeName, target, targetObject))
	if err != nil {
		return nil, err
	}
	switch approvalDecision.Action {
	case appv1.ApprovalActionDeny:
		if resolution.Reject && resolution.RejectedBy != nil && approvalDecision.Source == "default" {
			// The inherited administrator default refuses this recorded
			// submission: complete the record as rejected rather than leaving
			// it pending or refusing to initialize it.
			status.Phase = appv1.ModificationRequestPhaseRejected
			status.RejectedByPolicy = resolution.RejectedBy
			status.Message = fmt.Sprintf("rejected by modification approval policy %s/%s", resolution.RejectedBy.Namespace, resolution.RejectedBy.Name)
			break
		}
		status := approvalDecision.Status
		if status == 0 {
			status = http.StatusForbidden
		}
		return nil, modFail(status, "%s", approvalDecision.Reason)
	case appv1.ApprovalActionChangeRequest:
		return nil, modFail(http.StatusConflict, "%s; submit a change request instead", approvalDecision.Reason)
	case appv1.ApprovalActionAuto:
		autoMatch := approvalDecision.DefaultApproval
		if autoMatch == nil {
			autoMatch = &defaultApprovalMatch{
				Policy: appv1.ObjectRef{Namespace: session.Namespace, Name: session.Name, UID: string(session.UID)},
				Member: target,
			}
		}
		applyDefaultApprovalStatus(&status, autoMatch, typeName, owner, existing.Spec.RequestDigest, metav1.NewTime(time.Now()))
	}

	var initialized *appv1.ModificationRequest
	// owned is true only when this invocation wrote the status. An initializer
	// that adopted another invocation's Executing claim must not execute it:
	// the winner owns that attempt, and the controller lease covers a winner
	// that disappeared before recording a result.
	owned := false
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		owned = false
		current := &appv1.ModificationRequest{}
		if err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: existing.Namespace, Name: existing.Name}, current); err != nil {
			return err
		}
		if current.Spec.SessionRef.UID != string(session.UID) || !agentapi.SameSubmission(current.Spec.ArgsDigest, existing.Spec.ArgsDigest) {
			return modFail(http.StatusConflict, "the idempotency key was already used for a different modification")
		}
		if current.Status.Phase != "" {
			initialized = current
			return nil
		}
		current.Status = status
		if err := cli.Direct().Status().Update(ctx, current); err != nil {
			return err
		}
		initialized = current.DeepCopy()
		owned = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	// A default-approved request left without status by a crashed initializer
	// is recovered with its execution claim; perform that one execution now so
	// retry does not strand a valid standing approval in Executing.
	if owned && initialized != nil && initialized.Status.Phase == appv1.ModificationRequestPhaseExecuting &&
		initialized.Status.DefaultApproval != nil {
		result := executeModificationRequest(initialized)
		finished, finishErr := finishModificationExecution(initialized, result)
		if finishErr != nil {
			clog.Warn("recovering default-approved modification %s/%s: recording execution result: %v", initialized.Namespace, initialized.Name, finishErr)
			sendModificationDefaultApprove(nil, initialized, session)
			return initialized, nil
		}
		if finished != nil {
			sendModificationDefaultApprove(nil, finished, session)
			return finished, nil
		}
		sendModificationDefaultApprove(nil, initialized, session)
	}
	return initialized, nil
}

func failModificationSubmit(c *gin.Context, err error) {
	var failure *modificationFailure
	if errors.As(err, &failure) {
		fail(c, failure.code, "%s", failure.message)
		return
	}
	fail(c, http.StatusInternalServerError, "initializing the modification request: %s", err.Error())
}

func failTargetRead(c *gin.Context, err error) {
	if apierrors.IsNotFound(err) {
		fail(c, http.StatusNotFound, "the target object or namespace does not exist")
		return
	}
	fail(c, http.StatusBadGateway, "reading the target in its member cluster: %s", err.Error())
}
