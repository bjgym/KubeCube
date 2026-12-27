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
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	permscope "github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/requestregistry"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

const (
	// minAwaitSeconds and maxAwaitSeconds bound one bounded wait. The ceiling is
	// the design's: a longer wait outlives the proxy chain in front of the
	// platform, and a wait that is cut off by a proxy answers nothing.
	minAwaitSeconds = 1
	maxAwaitSeconds = 25

	// maxRequestListItems bounds one list of a session's requests, so a session
	// that has left thousands of records still answers.
	maxRequestListItems = 200

	// maxReasonLength is the limit the CRD puts on a request's reason. It is
	// checked here so the caller is told which field is too long rather than
	// receiving the API server's unreadable refusal.
	maxReasonLength = 500
)

// permissionRequestSubmission is what request_permission sends.
//
// It is the arguments rather than the object: the platform names the request, so
// that a retry with the same key lands on the same name, and it records the
// session from the token rather than from a field the caller could set.
type permissionRequestSubmission struct {
	Namespaces []string               `json:"namespaces"`
	Target     appv1.PermissionTarget `json:"target"`
	Tools      []appv1.ToolName       `json:"tools"`
	Reason     string                 `json:"reason"`
	TTL        *metav1.Duration       `json:"ttl,omitempty"`

	// IdempotencyKey is the caller's key. It is required: a submission that
	// cannot be retried safely is one a caller must not make over a network.
	IdempotencyKey string `json:"idempotencyKey"`
}

// awaitBody is what a bounded wait sends.
type awaitBody struct {
	TimeoutSeconds int `json:"timeoutSeconds"`
}

// awaitGuard counts the bounded waits of one session.
//
// One session may wait on one request at a time. The limit is not about capacity:
// a model that waits on several requests at once is a model that has lost track
// of what it asked for, and the second wait would hold a connection open for an
// answer the caller is not reading yet.
type awaitGuard struct {
	mu     sync.Mutex
	active map[string]bool
}

func newAwaitGuard() *awaitGuard {
	return &awaitGuard{active: make(map[string]bool)}
}

// acquire takes the one wait of a session, or reports that it is taken.
func (g *awaitGuard) acquire(sessionUID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active[sessionUID] {
		return false
	}
	g.active[sessionUID] = true
	return true
}

func (g *awaitGuard) release(sessionUID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.active, sessionUID)
}

// sessionWaits is the process-wide guard. A wait is a request being served by
// this process, so the count is process-wide: a second replica is a second
// process, and its waits are bounded by its own guard.
var sessionWaits = newAwaitGuard()

// createPermissionRequest answers request_permission: a session asking for scope
// it does not hold.
//
// The request is recorded, not decided: a person decides it, and the receipt is
// the handle the session polls meanwhile. The name is derived from the session and
// the caller's key, so a retry that reaches the platform twice creates one
// request rather than two: the API server's uniqueness is the reservation.
func createPermissionRequest(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if !sessionHasTool(session, appv1.ToolRequestPermission) {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", appv1.ToolRequestPermission)
		return
	}

	submission := &permissionRequestSubmission{}
	if err := decodeBody(c, submission); err != nil {
		fail(c, http.StatusBadRequest, "the request could not be read: %s", err.Error())
		return
	}
	if err := validatePermissionRequest(c.Request.Context(), session, submission); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	uid := string(session.UID)
	name, err := agentapi.RequestName(constants.RequestIDPrefixPermission, uid, submission.IdempotencyKey)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	digest, err := agentapi.ArgsDigest(submission)
	if err != nil {
		fail(c, http.StatusInternalServerError, "hashing the request's arguments: %s", err.Error())
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	request := &appv1.PermissionRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: session.Namespace,
			Labels:    map[string]string{constants.LabelSessionUID: uid},
		},
		Spec: appv1.PermissionRequestSpec{
			SessionRef: appv1.ObjectRef{
				Namespace: session.Namespace,
				Name:      session.Name,
				UID:       uid,
			},
			Namespaces:     submission.Namespaces,
			Target:         submission.Target,
			Tools:          submission.Tools,
			Reason:         submission.Reason,
			TTL:            submission.TTL,
			IdempotencyKey: submission.IdempotencyKey,
			ArgsDigest:     digest,
		},
	}

	if err := cli.Direct().Create(c.Request.Context(), request); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			fail(c, http.StatusInternalServerError, "recording the permission request: %s", err.Error())
			return
		}

		// The name is the caller's key's name, so an existing object is either the
		// record this submission made before or a key reused for other arguments.
		existing := &appv1.PermissionRequest{}
		if err := cli.Direct().Get(c.Request.Context(), clientKey(session.Namespace, name), existing); err != nil {
			fail(c, http.StatusInternalServerError, "reading the recorded permission request: %s", err.Error())
			return
		}
		if !agentapi.SameSubmission(existing.Spec.ArgsDigest, digest) {
			fail(c, http.StatusConflict, "%s", agentapi.ErrDigestMismatch.Error())
			return
		}
		succeed(c, requestregistry.ReceiptOfPermissionRequest(existing))
		return
	}

	requestregistry.Notify(name)
	c = audit.SetAuditInfo(c, audit.CreatePermissionRequest, name, submission)
	succeedAccepted(c, requestregistry.ReceiptOfPermissionRequest(request))
}

// validatePermissionRequest refuses a submission the platform will not record.
//
// The refusals are about the shape of the ask: a scope that constrains nothing
// would be a request for the whole cluster, a write tool is never granted by this
// path, and a reason is what an approver decides on. A request the platform
// cannot describe is not one a person should be asked to decide.
func validatePermissionRequest(ctx context.Context, session appv1.AgentSession, submission *permissionRequestSubmission) error {
	if strings.TrimSpace(submission.Reason) == "" {
		return fmt.Errorf("a permission request needs a reason, because that is what an approver decides on")
	}
	if len(submission.Reason) > maxReasonLength {
		return fmt.Errorf("the reason is %d characters long, and a request may carry at most %d",
			len(submission.Reason), maxReasonLength)
	}
	if submission.IdempotencyKey == "" {
		return fmt.Errorf("a permission request needs an idempotency key, because a retry must not ask twice")
	}
	if len(submission.Namespaces) == 0 {
		return fmt.Errorf("a permission request names at least one namespace: an empty scope reaches everything")
	}
	if len(submission.Tools) == 0 {
		return fmt.Errorf("a permission request names at least one tool")
	}
	if _, err := permission.ParseKinds(submission.Target.Kinds); err != nil {
		return fmt.Errorf("the requested kinds cannot be read: %w", err)
	}
	if submission.TTL != nil && submission.TTL.Duration <= 0 {
		return fmt.Errorf("the requested ttl is not positive")
	}

	for _, tool := range submission.Tools {
		if !permission.IsAuthorizable(tool) {
			return fmt.Errorf("the tool %s is never granted by a permission request: this path widens what a session reads, never what it writes",
				tool)
		}
		if !sessionHasTool(session, tool) {
			return fmt.Errorf("the requested tool %s is not one this session may call, so granting it would grant nothing", tool)
		}
	}

	return validatePermissionRequestBoundary(ctx, &session, submission)
}

// validatePermissionRequestBoundary keeps a temporary read request inside the
// session's own scope and selection.
//
// A tenant or project session has no resource-group reference; its boundary is
// the live set of namespaces that scope owns, resolved from the same scope
// facts every read uses. An explicit selection is narrower still: a request may
// name only the objects it selected, and an empty object list is not read as
// "all selected objects".
func validatePermissionRequestBoundary(ctx context.Context, session *appv1.AgentSession, submission *permissionRequestSubmission) error {
	if session == nil || submission == nil {
		return fmt.Errorf("a permission request needs a session and a target")
	}
	allowed, err := permissionRequestNamespaces(ctx, session)
	if err != nil {
		return err
	}
	if len(allowed) == 0 {
		return fmt.Errorf("the session's scope resolves to no namespace, so there is nothing a request may ask for")
	}
	for _, namespace := range submission.Namespaces {
		if !allowed[namespace] {
			return fmt.Errorf("the namespace %q is outside the session's scope", namespace)
		}
	}
	for _, object := range submission.Target.Objects {
		if object.Namespace != "" && !allowed[object.Namespace] {
			return fmt.Errorf("the object %s %s/%s is outside the session's scope", object.Kind, object.Namespace, object.Name)
		}
	}
	if err := validatePermissionRequestSelection(session, submission.Target); err != nil {
		return err
	}

	// A new scoped session names the capability families it may use. A request
	// for a tool outside those families would be granted by nobody who can
	// execute it, so it is refused at submission. A legacy session has no
	// capability list and keeps its tool-only rule.
	if sessionUsesExplicitScope(session) {
		effective, _ := session.EffectiveScope()
		for _, tool := range submission.Tools {
			capability, known := permscope.ToolCapability(tool)
			if !known {
				return fmt.Errorf("the tool %s names no capability", tool)
			}
			if !permscope.ScopeAllowsTool(permscope.Kind(effective.Kind), tool) {
				return fmt.Errorf("a %s session cannot use the tool %s", effective.Kind, tool)
			}
			if capability != "" && !sessionHasCapability(session.Spec.Capabilities, capability) {
				return fmt.Errorf("the tool %s needs the %s capability, which this session does not carry", tool, capability)
			}
		}
	}
	return nil
}

// permissionRequestNamespaces is the live namespace boundary of one session.
// A tenant or project scope resolves its namespaces through the shared scope
// resolver; a resource-group scope has the one group namespace.
func permissionRequestNamespaces(ctx context.Context, session *appv1.AgentSession) (map[string]bool, error) {
	effective, explicit := session.EffectiveScope()
	if explicit && effective.Kind != appv1.SessionScopeKindResourceGroup {
		loader := permission.Loader{Authorizations: func(context.Context, string) ([]appv1.AgentPermission, error) {
			return nil, nil
		}}
		resolver, err := loader.Resolve(ctx, session)
		if err != nil {
			return nil, fmt.Errorf("resolving the session's scope: %w", err)
		}
		set, ok := resolver.(permission.Set)
		if !ok {
			return nil, fmt.Errorf("the session's scope could not be resolved")
		}
		allowed := make(map[string]bool, len(set.Namespaces))
		for _, namespace := range set.Namespaces {
			allowed[namespace] = true
		}
		return allowed, nil
	}
	namespace := sessionAuthNamespace(session)
	if namespace == "" {
		return nil, fmt.Errorf("the session names no namespace, so a request has no boundary")
	}
	return map[string]bool{namespace: true}, nil
}

// validatePermissionRequestSelection enforces the session's explicit resource
// range. A request may only name selected objects; a kind- or namespace-wide
// ask cannot be proven to stay inside the selection and is refused.
func validatePermissionRequestSelection(session *appv1.AgentSession, target appv1.PermissionTarget) error {
	if session == nil || session.Spec.Selection == nil {
		return nil
	}
	selection := session.Spec.Selection
	switch selection.Mode {
	case "", appv1.SessionSelectionModeAll, "Inherit":
		return nil
	case appv1.SessionSelectionModeExplicit:
		if len(target.Objects) == 0 {
			return fmt.Errorf("this session's explicit selection allows requesting only the selected objects, and the request names none")
		}
		for _, object := range target.Objects {
			if !requestedObjectSelected(object, selection.Resources) {
				return fmt.Errorf("the requested object %s %s/%s is outside the session's explicit selection",
					object.Kind, object.Namespace, object.Name)
			}
		}
		return nil
	case appv1.SessionSelectionModeDynamic:
		// A dynamic selection is a predicate over live labels; the session's own
		// decision still applies it before any grant, so a request can only ask
		// within the namespace boundary checked above.
		return nil
	default:
		return fmt.Errorf("the session's selection mode %q is not understood", selection.Mode)
	}
}

// requestedObjectSelected reports whether one requested object is the object a
// selection names. A UID, when either side states it, has to agree; the type,
// namespace and name identify it otherwise.
func requestedObjectSelected(requested appv1.TargetObject, selected []appv1.TargetObject) bool {
	for _, candidate := range selected {
		if candidate.Name != "" && requested.Name != candidate.Name {
			continue
		}
		if candidate.Namespace != "" && requested.Namespace != candidate.Namespace {
			continue
		}
		if candidate.Kind != "" && requested.Kind != candidate.Kind {
			continue
		}
		if candidate.APIVersion != "" && requested.APIVersion != "" && candidate.APIVersion != requested.APIVersion {
			continue
		}
		if candidate.UID != "" && requested.UID != "" && candidate.UID != requested.UID {
			continue
		}
		return true
	}
	return false
}

// sessionUsesExplicitScope mirrors scope.FactsOf: a session that named a scope,
// selection or capability is governed by the three-level model.
func sessionUsesExplicitScope(session *appv1.AgentSession) bool {
	if session == nil {
		return false
	}
	return session.Spec.Scope != nil || session.Spec.Selection != nil || len(session.Spec.Capabilities) > 0
}

// sessionHasCapability reports whether a scoped session carries one capability.
func sessionHasCapability(capabilities []appv1.SessionCapability, want permscope.Capability) bool {
	for _, capability := range capabilities {
		if permscope.Capability(capability) == want {
			return true
		}
	}
	return false
}

// listAgentRequests answers the requests this session has left behind.
//
// The list is built from the session's own records rather than from a label
// selector over every namespace: the session knows its namespace, and a list that
// searched wider would have to be filtered back down anyway.
func listAgentRequests(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if !sessionHasTool(session, appv1.ToolListRequests) {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", appv1.ToolListRequests)
		return
	}

	kind, kindAsked, err := requestKindFilter(c.Query("kind"))
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	phase := c.Query("phase")

	items := make([]agentapi.Receipt, 0)
	uid := string(session.UID)

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	if !kindAsked || kind == agentapi.RequestKindPermission {
		permissions := &appv1.PermissionRequestList{}
		if err := cli.Direct().List(c.Request.Context(), permissions, client.InNamespace(session.Namespace)); err != nil {
			fail(c, http.StatusInternalServerError, "listing the session's permission requests: %s", err.Error())
			return
		}
		for i := range permissions.Items {
			request := &permissions.Items[i]
			if request.Spec.SessionRef.UID != uid || !phaseMatches(phase, string(request.Status.Phase)) {
				continue
			}
			items = append(items, requestregistry.ReceiptOfPermissionRequest(request))
		}
	}

	if !kindAsked || kind == agentapi.RequestKindChange {
		changes := &appv1.ChangeRequestList{}
		if err := cli.Direct().List(c.Request.Context(), changes, client.InNamespace(session.Namespace)); err != nil {
			fail(c, http.StatusInternalServerError, "listing the session's change requests: %s", err.Error())
			return
		}
		for i := range changes.Items {
			request := &changes.Items[i]
			if request.Spec.SessionRef.UID != uid || !phaseMatches(phase, string(request.Status.Phase)) {
				continue
			}
			items = append(items, requestregistry.ReceiptOfChangeRequest(request))
		}
	}

	if !kindAsked || kind == agentapi.RequestKindModification {
		modifications := &appv1.ModificationRequestList{}
		if err := cli.Direct().List(c.Request.Context(), modifications, client.InNamespace(session.Namespace)); err != nil {
			fail(c, http.StatusInternalServerError, "listing the session's modification requests: %s", err.Error())
			return
		}
		for i := range modifications.Items {
			request := &modifications.Items[i]
			if request.Spec.SessionRef.UID != uid || !phaseMatches(phase, string(request.Status.Phase)) {
				continue
			}
			items = append(items, requestregistry.ReceiptOfModificationRequest(request))
		}
	}

	if !kindAsked || kind == agentapi.RequestKindSmoke {
		for _, record := range session.Status.SmokeTests {
			if !phaseMatches(phase, recordPhase(record)) {
				continue
			}
			items = append(items, requestregistry.ReceiptOfSmokeTest(record))
		}
	}

	if len(items) > maxRequestListItems {
		items = items[:maxRequestListItems]
	}

	succeed(c, listResult{Total: len(items), Items: items})
}

// getAgentRequest answers one request the session made.
func getAgentRequest(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if !sessionHasTool(session, appv1.ToolGetRequest) {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", appv1.ToolGetRequest)
		return
	}

	answer, ok := lookupRequest(c, session, c.Param("id"))
	if !ok {
		return
	}
	succeed(c, answer)
}

// awaitAgentRequest answers await_request: it holds the call, bounded, until the
// request moves or the caller's time is up.
//
// A timeout is a normal answer rather than an error: the request is still pending,
// the caller is told so, and the receipt says how long to wait before asking
// again. What a wait maps to an error is the record going away: the session no
// longer sees it; or the session itself ending underneath the wait.
func awaitAgentRequest(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if !sessionHasTool(session, appv1.ToolAwaitRequest) {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", appv1.ToolAwaitRequest)
		return
	}

	uid := string(session.UID)
	if !sessionWaits.acquire(uid) {
		fail(c, http.StatusTooManyRequests, "this session is already waiting on a request")
		return
	}
	defer sessionWaits.release(uid)

	timeout := awaitTimeoutOf(c)

	registry, err := registryFor(session)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	receipt, err := registry.Await(c.Request.Context(), c.Param("id"), timeout)
	if err != nil {
		if errors.Is(err, requestregistry.ErrNotFound) {
			fail(c, http.StatusNotFound, "the request was not found")
			return
		}
		if c.Request.Context().Err() != nil {
			// The caller left while waiting; there is nobody to answer.
			return
		}
		fail(c, http.StatusInternalServerError, "waiting on the request: %s", err.Error())
		return
	}

	// A wait is long enough for the session to have ended under it, so the answer
	// is only sent if the session is still the one the request arrived with.
	if !revalidateAgentSession(c, session) {
		return
	}

	succeed(c, receipt)
}

// cancelAgentRequest answers cancel_request: a session withdrawing a request a
// person has not decided.
//
// Only a pending record is cancellable. Once somebody has taken responsibility
// for a change, withdrawing it is another request; once a permission is decided,
// the decision is the record.
func cancelAgentRequest(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if !sessionHasTool(session, appv1.ToolCancelRequest) {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", appv1.ToolCancelRequest)
		return
	}

	id := c.Param("id")
	kind, known := agentapi.KindOfID(id)
	if !known {
		fail(c, http.StatusNotFound, "the request was not found")
		return
	}

	// The record is read first for the same reason every other answer reads it:
	// the wait is about state, and a record this session may not see does not
	// exist for it.
	registry, err := registryFor(session)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	current, err := registry.Lookup(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, requestregistry.ErrNotFound) {
			fail(c, http.StatusNotFound, "the request was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if current.NextAction == agentapi.ActionDone {
		fail(c, http.StatusConflict, "the request is %s, and a request that is finished is not withdrawn", current.Phase)
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	var answer agentapi.Receipt
	switch kind {
	case agentapi.RequestKindPermission:
		answer, err = cancelPermissionRequest(c, cli, session.Namespace, id)
	case agentapi.RequestKindChange:
		answer, err = cancelChangeRequest(c, cli, session.Namespace, id)
	case agentapi.RequestKindModification:
		answer, err = cancelModificationRequest(c, cli, session, id)
	case agentapi.RequestKindSmoke:
		answer, err = cancelSmokeTest(c, cli, session, id)
	}
	if err != nil {
		var conflict *cancelConflict
		if errors.As(err, &conflict) {
			fail(c, http.StatusConflict, "%s", conflict.Error())
			return
		}
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	requestregistry.Notify(id)
	c = audit.SetAuditInfo(c, audit.CancelRequest, id, nil)
	succeed(c, answer)
}

// cancelConflict is a cancellation that the record's state refuses. It is a
// distinct type so the handler can answer 409 rather than 500.
type cancelConflict struct {
	reason string
}

func (e *cancelConflict) Error() string { return e.reason }

func cancelPermissionRequest(c *gin.Context, cli interface {
	Direct() client.Client
}, namespace, name string) (agentapi.Receipt, error) {
	latest := &appv1.PermissionRequest{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(namespace, name), latest); err != nil {
		return agentapi.Receipt{}, err
	}
	if latest.Status.Phase != "" && latest.Status.Phase != appv1.PermissionRequestPhasePending {
		return agentapi.Receipt{}, &cancelConflict{reason: fmt.Sprintf("the request is %s, and only a pending request is withdrawn", latest.Status.Phase)}
	}

	latest.Status.Phase = appv1.PermissionRequestPhaseCancelled
	latest.Status.Message = "withdrawn by the session"
	if err := cli.Direct().Status().Update(c.Request.Context(), latest); err != nil {
		return agentapi.Receipt{}, fmt.Errorf("withdrawing the permission request: %w", err)
	}
	return requestregistry.ReceiptOfPermissionRequest(latest), nil
}

func cancelChangeRequest(c *gin.Context, cli interface {
	Direct() client.Client
}, namespace, name string) (agentapi.Receipt, error) {
	latest := &appv1.ChangeRequest{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(namespace, name), latest); err != nil {
		return agentapi.Receipt{}, err
	}

	phase := latest.Status.Phase
	if phase == "" {
		phase = appv1.ChangeRequestPhasePending
	}
	next, err := resourcegroup.NextPhase(phase, resourcegroup.EventCancel)
	if err != nil {
		return agentapi.Receipt{}, &cancelConflict{reason: err.Error()}
	}

	latest.Status.Phase = next
	latest.Status.Message = "withdrawn by the session"
	if err := cli.Direct().Status().Update(c.Request.Context(), latest); err != nil {
		return agentapi.Receipt{}, fmt.Errorf("withdrawing the change request: %w", err)
	}
	return requestregistry.ReceiptOfChangeRequest(latest), nil
}

// cancelModificationRequest withdraws a modification request before any person
// starts deciding it.
//
// The session is checked again on the record itself: the lookup that admitted
// this call already narrowed to the session, but the write is what a replaced or
// misaddressed record has to survive, and only the record's own session reference
// says whose request it is. Owner consent and authority approval are the decision
// stages; once execution has begun, or any phase has ended the record, withdrawing
// it is not this call.
func cancelModificationRequest(c *gin.Context, cli interface {
	Direct() client.Client
}, session appv1.AgentSession, name string) (agentapi.Receipt, error) {
	var answer agentapi.Receipt
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &appv1.ModificationRequest{}
		if err := cli.Direct().Get(c.Request.Context(), clientKey(session.Namespace, name), latest); err != nil {
			return err
		}
		if string(session.UID) == "" || latest.Spec.SessionRef.UID != string(session.UID) {
			return &cancelConflict{reason: "the request belongs to another session, so it is not withdrawn"}
		}
		switch latest.Status.Phase {
		case "", appv1.ModificationRequestPhasePendingUser, appv1.ModificationRequestPhasePendingAuthority:
			// A record the controller has not written a phase for is still at
			// the owner's first stage, which is when it can be withdrawn.
		default:
			return &cancelConflict{reason: fmt.Sprintf("the request is %s, and only one awaiting a decision is withdrawn", latest.Status.Phase)}
		}

		latest.Status.Phase = appv1.ModificationRequestPhaseCancelled
		latest.Status.Message = "withdrawn by the session"
		if err := cli.Direct().Status().Update(c.Request.Context(), latest); err != nil {
			return err
		}
		answer = requestregistry.ReceiptOfModificationRequest(latest)
		return nil
	})
	if err != nil {
		return agentapi.Receipt{}, err
	}
	return answer, nil
}

func cancelSmokeTest(c *gin.Context, cli interface {
	Direct() client.Client
}, session appv1.AgentSession, name string) (agentapi.Receipt, error) {
	// The record is an entry in the session's status, so the session is read
	// again: the wait may have outlived the copy the middleware established.
	latest := &appv1.AgentSession{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(session.Namespace, session.Name), latest); err != nil {
		return agentapi.Receipt{}, err
	}

	for i := range latest.Status.SmokeTests {
		record := &latest.Status.SmokeTests[i]
		if record.Name != name {
			continue
		}
		if record.Phase != "" && record.Phase != "Pending" {
			return agentapi.Receipt{}, &cancelConflict{reason: fmt.Sprintf("the smoke test is %s, and only a pending one is withdrawn", record.Phase)}
		}
		record.Phase = "Cancelled"
		if err := cli.Direct().Status().Update(c.Request.Context(), latest); err != nil {
			return agentapi.Receipt{}, fmt.Errorf("withdrawing the smoke test: %w", err)
		}
		// TODO(sandbox): the Job the smoke test created is deleted by the executor
		// that owns the sandbox; this record is the decision, not the cleanup.
		return requestregistry.ReceiptOfSmokeTest(*record), nil
	}

	return agentapi.Receipt{}, &cancelConflict{reason: "the smoke test is no longer recorded"}
}

// lookupRequest answers one request, or answers the request itself when it is not
// there.
func lookupRequest(c *gin.Context, session appv1.AgentSession, id string) (agentapi.Receipt, bool) {
	registry, err := registryFor(session)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return agentapi.Receipt{}, false
	}

	receipt, err := registry.Lookup(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, requestregistry.ErrNotFound) {
			fail(c, http.StatusNotFound, "the request was not found")
			return agentapi.Receipt{}, false
		}
		fail(c, http.StatusInternalServerError, "reading the request: %s", err.Error())
		return agentapi.Receipt{}, false
	}

	// The receipt already carries the grant name when the request produced one, so
	// there is nothing else to read here: the answer is the record's state.
	return receipt, true
}

// registryFor builds the registry that reads this session's requests.
func registryFor(session appv1.AgentSession) (*requestregistry.Registry, error) {
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	return &requestregistry.Registry{
		Store: requestregistry.NewClientStore(cli.Direct()),
		Scope: requestregistry.Scope{
			Namespace:   session.Namespace,
			SessionName: session.Name,
			SessionUID:  string(session.UID),
		},
	}, nil
}

// revalidateAgentSession re-reads the session a request was established under.
//
// A bounded wait is long enough for the session to have been revoked, to have
// expired, or to have rotated its token underneath the call. The answer is about
// the session that asked, so it is only sent while that session still stands:
// phase, token id and expiry are read again rather than trusted from the copy the
// middleware established.
func revalidateAgentSession(c *gin.Context, session appv1.AgentSession) bool {
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return false
	}

	fresh := &appv1.AgentSession{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(session.Namespace, session.Name), fresh); err != nil {
		response.FailReturn(c, errcode.AuthenticateError)
		c.Abort()
		return false
	}

	expired := fresh.Status.ExpiresAt != nil && !time.Now().Before(fresh.Status.ExpiresAt.Time)
	rotated := session.Status.TokenJTI != fresh.Status.TokenJTI
	if string(fresh.UID) != string(session.UID) ||
		fresh.Status.Phase != appv1.SessionPhaseReady ||
		fresh.Status.TokenJTI == "" ||
		fresh.Status.ExpiresAt == nil ||
		expired ||
		rotated {
		response.FailReturn(c, errcode.AuthenticateError)
		c.Abort()
		return false
	}
	return true
}

// awaitTimeoutOf reads the bounded wait one call asks for, clamped to what the
// platform will hold.
func awaitTimeoutOf(c *gin.Context) time.Duration {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return env.MCPAwaitTimeout()
	}

	asked := 0
	if len(body) > 0 {
		parsed := &awaitBody{}
		if err := json.Unmarshal(body, parsed); err == nil {
			asked = parsed.TimeoutSeconds
		}
	}

	seconds := asked
	if seconds <= 0 {
		seconds = int(env.MCPAwaitTimeout().Seconds())
	}
	if seconds < minAwaitSeconds {
		seconds = minAwaitSeconds
	}
	if seconds > maxAwaitSeconds {
		seconds = maxAwaitSeconds
	}
	return time.Duration(seconds) * time.Second
}

// requestKindFilter reads the kind a list asks for.
func requestKindFilter(raw string) (agentapi.RequestKind, bool, error) {
	if raw == "" {
		return "", false, nil
	}
	switch agentapi.RequestKind(raw) {
	case agentapi.RequestKindPermission, agentapi.RequestKindChange, agentapi.RequestKindModification, agentapi.RequestKindSmoke:
		return agentapi.RequestKind(raw), true, nil
	default:
		return "", false, fmt.Errorf("the kind %q is not one of PermissionRequest, ChangeRequest, ModificationRequest or SmokeTest", raw)
	}
}

// phaseMatches reports whether a record is in the phase a list asked for.
func phaseMatches(asked, phase string) bool {
	if asked == "" {
		return true
	}
	if phase == "" {
		phase = requestregistry.PendingPhase
	}
	return phase == asked
}

// recordPhase reads a smoke test's phase the way a receipt reports it.
func recordPhase(record appv1.SmokeTestRecord) string {
	if record.Phase == "" {
		return requestregistry.PendingPhase
	}
	return record.Phase
}

// sessionHasTool reports whether a session may call one tool.
func sessionHasTool(session appv1.AgentSession, tool appv1.ToolName) bool {
	for _, granted := range session.Spec.Tools {
		if granted == tool {
			return true
		}
	}
	return false
}

// listPermissionRequests answers the requests one caller has a relation to.
//
// It is a reverse lookup rather than a namespace query: the question a reviewer
// asks is "what may I decide?", and the question a platform administrator asks is
// "what is stuck?", and neither of them is "give me a namespace's queue". The old
// shape required the console to name a namespace and then answered 403 for
// anybody without a queue of their own, which is how a platform administrator ended
// up staring at a page that refused to load.
//
// Three answers come back per request (see visibilityOf): decide, readonly, or
// nothing at all. A caller who may grant the requested scope decides it; a
// platform administrator sees it and is told which tenant it belongs to, so it can
// be routed to somebody who can decide it; the session's owner watches their own
// request. Nothing else is listed.
func (h *Handler) listPermissionRequests(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace := c.Query("namespace")

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	// A namespace narrows the scan when the console already knows where it is
	// looking, but it is no longer required and it never decides visibility.
	opts := []client.ListOption{}
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}

	list := &appv1.PermissionRequestList{}
	if err := cli.Direct().List(c.Request.Context(), list, opts...); err != nil {
		fail(c, http.StatusInternalServerError, "listing permission requests: %s", err.Error())
		return
	}

	// A platform-wide request queue never shows a namespace-grain workspace's
	// internal records: that workspace has no request or approval flow and is
	// addressed only through its own cluster context.
	storage := map[string]bool{}
	if namespace == "" {
		var err error
		storage, err = agentgrain.StorageNamespaceNames(c.Request.Context(), cli.Direct())
		if err != nil {
			fail(c, http.StatusInternalServerError, "reading the agent storage namespaces: %s", err.Error())
			return
		}
	}

	phase := c.Query("phase")
	views := make([]requestView, 0, len(list.Items))
	for i := range list.Items {
		request := &list.Items[i]
		if storage[request.Namespace] {
			continue
		}
		if !phaseMatches(phase, string(request.Status.Phase)) {
			continue
		}
		access, why := visibilityOf(c.Request.Context(), user, request)
		if access == VisibilityNone {
			continue
		}
		views = append(views, requestView{
			Request:   *request,
			Access:    access.String(),
			Tenant:    tenantOfRequest(c.Request.Context(), request),
			Decidable: access == VisibilityDecide,
			Why:       why,
		})
	}

	succeed(c, listResult{Total: len(views), Items: views})
}

// getPermissionRequest answers one permission request, with the preview and the
// approval ledger a reviewer needs to decide it.
func (h *Handler) getPermissionRequest(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	request, found := readPermissionRequest(c, namespace, name)
	if !found {
		return
	}

	// Reading one request is answered by the same rule as listing them: whoever
	// may see it in the list may open it, and nobody else may. Asking only "may
	// this person read permissionrequests" would let a platform administrator of
	// one cluster open a tenant's queue while the list showed them nothing.
	access, why := visibilityOf(c.Request.Context(), user, request)
	if access == VisibilityNone {
		if !authorizeNow(c, constants.LocalCluster, user, constants.GetVerb, namespace, "permissionrequests", "") {
			return
		}
	}

	// The object is the answer, not a wrapper around it, but the caller still
	// needs to know whether they may decide it and which tenant it belongs to:
	// the console renders that as the presence or absence of its approval
	// buttons and as the routing hint an administrator reads.
	succeed(c, requestView{
		Request:   *request,
		Access:    access.String(),
		Tenant:    tenantOfRequest(c.Request.Context(), request),
		Decidable: access == VisibilityDecide,
		Why:       why,
	})
}

// approvePermissionRequest records one person's approval.
//
// The API writes the ledger and nothing else: whether the request is now approved
// is the controller's decision, because the rule that counts approvals is the
// platform's and the console is not the place to reimplement it. The same person
// approving twice is refused, and so is the requester: a request signed off by
// the session that asked for it is not a second opinion.
func (h *Handler) approvePermissionRequest(c *gin.Context) {
	h.decidePermissionRequest(c, true)
}

// rejectPermissionRequest records one person's rejection, which ends the request.
func (h *Handler) rejectPermissionRequest(c *gin.Context) {
	h.decidePermissionRequest(c, false)
}

func (h *Handler) decidePermissionRequest(c *gin.Context, approve bool) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	if !authorizeNow(c, constants.LocalCluster, user, constants.UpdateVerb, namespace, "permissionrequests", "status") {
		return
	}

	// Recording a decision is not the same permission as granting what it asks
	// for. RBAC on the request object only says a person may edit its status; the
	// ledger is what turns that edit into an authorization, so the caller has to
	// be somebody who could write that authorization themselves. Without this
	// check a reviewer bound anywhere could approve a request reaching a tenant
	// they have no authority in.
	request, found := readPermissionRequest(c, namespace, name)
	if !found {
		return
	}
	if can, why := grantsRequest(c.Request.Context(), user, request); !can {
		fail(c, http.StatusForbidden, "%s", why)
		return
	}

	reason := ""
	if !approve {
		var err error
		reason, err = readRejectionReason(c)
		if err != nil {
			fail(c, http.StatusBadRequest, "%s", err.Error())
			return
		}
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	var decided *appv1.PermissionRequest
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &appv1.PermissionRequest{}
		if err := cli.Direct().Get(c.Request.Context(), clientKey(namespace, name), latest); err != nil {
			return err
		}
		if latest.Status.Phase != "" && latest.Status.Phase != appv1.PermissionRequestPhasePending {
			return &decisionConflict{reason: fmt.Sprintf("the request is %s, and a decided request is not decided again", latest.Status.Phase)}
		}

		requester := latest.Status.Requester
		if requester == "" {
			requester = requesterOf(c, latest)
		}
		if requester == user {
			return &decisionConflict{reason: "the requester's own approval does not count: this request needs somebody else"}
		}
		for _, record := range latest.Status.Approvals {
			if record.User == user {
				return &decisionConflict{reason: "you have already decided this request"}
			}
		}

		// The controller may still be processing the timer. Recheck against
		// the latest record on every conflict retry before writing the ledger.
		at := metav1.Now()
		if deadline := requestregistry.PermissionRequestDeadline(latest); deadline != nil && !at.Time.Before(*deadline) {
			return &decisionConflict{reason: "the permission request has expired"}
		}
		latest.Status.Approvals = append(latest.Status.Approvals, appv1.ApprovalRecord{User: user, At: at})
		if approve {
			latest.Status.Requester = requester
		} else {
			latest.Status.Phase = appv1.PermissionRequestPhaseRejected
			latest.Status.Message = decisionMessage("rejected", user, reason)
		}

		if err := cli.Direct().Status().Update(c.Request.Context(), latest); err != nil {
			return err
		}
		decided = latest
		return nil
	})
	if err != nil {
		var conflict *decisionConflict
		if errors.As(err, &conflict) {
			fail(c, http.StatusConflict, "%s", conflict.Error())
			return
		}
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the permission request was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "recording the decision: %s", err.Error())
		return
	}

	requestregistry.Notify(name)
	if approve {
		c = audit.SetAuditInfo(c, audit.ApprovePermissionRequest, name, nil)
	} else {
		c = audit.SetAuditInfo(c, audit.RejectPermissionRequest, name, nil)
	}

	succeedAccepted(c, requestregistry.ReceiptOfPermissionRequest(decided))
}

// decisionConflict is a decision the request's state or the caller's identity
// refuses. It is a distinct type so the handler can answer 409 rather than 500.
type decisionConflict struct {
	reason string
}

func (e *decisionConflict) Error() string { return e.reason }

// requesterOf reads who asked, from the session the request names.
//
// It is a fallback: the controller records the requester on the status, and this
// reads it from the session only when a request is decided before the controller
// has looked at it.
func requesterOf(c *gin.Context, request *appv1.PermissionRequest) string {
	cli, err := pivot()
	if err != nil {
		return ""
	}
	session := &appv1.AgentSession{}
	key := clientKey(request.Spec.SessionRef.Namespace, request.Spec.SessionRef.Name)
	if err := cli.Direct().Get(c.Request.Context(), key, session); err != nil {
		return ""
	}
	if request.Spec.SessionRef.UID != "" && string(session.UID) != request.Spec.SessionRef.UID {
		return ""
	}
	return session.Spec.Owner.User
}

// readPermissionRequest reads one request and answers the call when it is not
// there.
func readPermissionRequest(c *gin.Context, namespace, name string) (*appv1.PermissionRequest, bool) {
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}
	request := &appv1.PermissionRequest{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(namespace, name), request); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the permission request was not found")
			return nil, false
		}
		fail(c, http.StatusInternalServerError, "reading the permission request: %s", err.Error())
		return nil, false
	}
	return request, true
}

// resolvePermissionRequest previews what approving one request would grant.
//
// The preview is part of reading the request, not of deciding it: a platform
// administrator routing a stuck request needs the size of what it asks for
// before they know who to route it to. It is therefore gated by the same rule as
// the detail answer rather than by the decision rule.
func (h *Handler) resolvePermissionRequest(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	request, found := readPermissionRequest(c, namespace, name)
	if !found {
		return
	}
	if access, _ := visibilityOf(c.Request.Context(), user, request); access == VisibilityNone {
		if !authorizeNow(c, constants.LocalCluster, user, constants.GetVerb, namespace, "permissionrequests", "") {
			return
		}
	}

	// The preview is asked about the scope the request names, and it needs the
	// tools as well: a scope without its tools is a different question from the
	// one the approver is really answering.
	preview, err := previewOf(c, request.Spec.SessionRef, request.Spec.Namespaces, request.Spec.Target, previewMeta{
		Tools:  request.Spec.Tools,
		TTL:    request.Spec.TTL,
		Source: appv1.PermissionSourceRequest,
		// A request is previewed before it becomes an authorization, so it names
		// itself rather than a grant that does not exist yet.
		Request: request.Name,
	})
	if err != nil {
		previewFailure(c, err, "request")
		return
	}
	succeed(c, preview)
}
