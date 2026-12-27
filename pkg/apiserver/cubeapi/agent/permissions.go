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
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentpermission "github.com/kubecube-io/kubecube/pkg/ctrlmgr/controllers/agentpermission"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// errStaleSession says the session an authorization names by UID is not the
// session of that name any more: a name can be deleted and recreated, and the
// UID is what stops the new object inheriting the old authorization's scope.
//
// It is a sentinel because two answers depend on it. The platform refused this
// as 502 for a while, which reads as "the member cluster is unreachable" to
// every operator, every alert and every retry policy - and it is nothing of the
// kind: the record is simply tied to a session that no longer exists, so
// nothing can compute its scope and nothing can use it either. That is a fact
// about the record, which is a client-side answer, and the caller can act on it.
var errStaleSession = errors.New("the session was recreated")

// listAgentPermissions answers the authorizations recorded in one namespace.
//
// Reading is still needed here even though the surface now writes authorizations
// too: a reviewer, and the console beside the session, has to see what is in
// force. The list is the whole set, including the ones reported as absorbed,
// because absorption changes what a list shows and never what a decision reads.
func (h *Handler) listAgentPermissions(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace := c.Query("namespace")

	if !authorizeNow(c, constants.LocalCluster, user, constants.ListVerb, namespace, "agentpermissions", "") {
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	list := &appv1.AgentPermissionList{}
	opts := []client.ListOption{}
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	if err := cli.Direct().List(c.Request.Context(), list, opts...); err != nil {
		fail(c, http.StatusInternalServerError, "listing agent permissions: %s", err.Error())
		return
	}

	// A platform-wide list is the ordinary authorizations view. A
	// namespace-grain workspace keeps its baseline in a synthetic pivot storage
	// namespace and disables this API family; leaving those records in the list
	// would expose the internal storage address and contradict that refusal.
	if namespace == "" {
		storage, err := agentgrain.StorageNamespaceNames(c.Request.Context(), cli.Direct())
		if err != nil {
			fail(c, http.StatusInternalServerError, "reading the agent storage namespaces: %s", err.Error())
			return
		}
		items := make([]appv1.AgentPermission, 0, len(list.Items))
		for i := range list.Items {
			if storage[list.Items[i].Namespace] {
				continue
			}
			items = append(items, list.Items[i])
		}
		succeed(c, listResult{Total: len(items), Items: items})
		return
	}

	succeed(c, listResult{Total: len(list.Items), Items: list.Items})
}

// getAgentPermission answers one authorization.
func (h *Handler) getAgentPermission(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	permission := &appv1.AgentPermission{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(namespace, name), permission); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the authorization was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "reading the authorization: %s", err.Error())
		return
	}

	// An authorization names the cluster its objects live in; the RBAC that
	// decides who may read it lives in the same cluster. An authorization that
	// names none is the pivot's, because that is where it was written.
	cluster := permission.Spec.Cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	if !authorizeNow(c, cluster, user, constants.GetVerb, namespace, "agentpermissions", "") {
		return
	}

	succeed(c, permission)
}

// createAgentPermission records one authorization a person writes.
//
// The platform forces the source: a person's authorization is a Manual one. A
// Baseline is derived from a group's sessions and a Request one from an approved
// request, and letting a hand-written object claim either would let it claim the
// lifecycle that goes with it.
func (h *Handler) createAgentPermission(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace := c.Query("namespace")

	requested := &appv1.AgentPermission{}
	if err := decodeBody(c, requested); err != nil {
		fail(c, http.StatusBadRequest, "the authorization could not be read: %s", err.Error())
		return
	}
	if namespace == "" {
		namespace = requested.Namespace
	}
	if namespace == "" {
		fail(c, http.StatusBadRequest, "an authorization names the namespace it lives in")
		return
	}
	if requested.Name == "" {
		fail(c, http.StatusBadRequest, "an authorization names an object")
		return
	}
	if err := validateManualPermission(&requested.Spec); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}

	if !authorizeNow(c, requested.Spec.Cluster, user, constants.CreateVerb, namespace, "agentpermissions", "") {
		return
	}

	requested.Namespace = namespace
	requested.Spec.Source = appv1.PermissionSourceManual

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Create(c.Request.Context(), requested); err != nil {
		if apierrors.IsAlreadyExists(err) {
			fail(c, http.StatusConflict, "the authorization %s/%s already exists", namespace, requested.Name)
			return
		}
		fail(c, http.StatusInternalServerError, "recording the authorization: %s", err.Error())
		return
	}

	c = audit.SetAuditInfo(c, audit.CreateAgentPermission, requested.Name, requested)
	succeed(c, requested)
}

// validateManualPermission refuses an authorization the platform will not write
// by hand.
//
// The checks are the ones the decision would otherwise take on trust: an
// authorization with no scope reaches nothing, one that names both a session and
// a group is two audiences at once, and a tool outside the authorizable set is a
// tool an authorization cannot grant.
func validateManualPermission(spec *appv1.AgentPermissionSpec) error {
	if spec.Cluster == "" {
		return fmt.Errorf("an authorization names the cluster its objects live in")
	}
	if spec.Effect != appv1.PermissionEffectAllow && spec.Effect != appv1.PermissionEffectDeny {
		return fmt.Errorf("an authorization is either an Allow or a Deny")
	}
	if spec.Source != "" && spec.Source != appv1.PermissionSourceManual {
		return fmt.Errorf("a person writes a Manual authorization: the %s kinds are derived by the platform", spec.Source)
	}
	if (spec.SessionRef == nil) == (spec.GroupRef == nil) {
		return fmt.Errorf("an authorization names exactly one of a session and a group")
	}
	if len(spec.Tools) == 0 && len(spec.Operations) == 0 {
		return fmt.Errorf("an authorization names at least one tool or operation, or it grants nothing")
	}
	for _, tool := range spec.Tools {
		if !permission.IsAuthorizable(tool) {
			return fmt.Errorf("the tool %s is not one an authorization may grant: it widens what a session reads, never what it writes",
				tool)
		}
	}
	hasExec := false
	hasMutating := false
	for _, operation := range spec.Operations {
		if !permission.IsOperation(operation) {
			return fmt.Errorf("the operation %q is not one this platform records", operation)
		}
		hasExec = hasExec || operation == appv1.OperationExec
		hasMutating = hasMutating || permission.IsMutatingOperation(operation)
	}
	if spec.Execution != "" {
		switch spec.Execution {
		case appv1.ExecutionDirect, appv1.ExecutionSandbox, appv1.ExecutionChangeRequest:
		default:
			return fmt.Errorf("the execution mode %q is not direct, sandbox or change-request", spec.Execution)
		}
	}
	if hasMutating && spec.Execution == "" {
		return fmt.Errorf("an apply, delete or exec authorization has to name its execution mode")
	}
	if spec.Constraints.Exec != nil {
		if !hasExec {
			return fmt.Errorf("exec constraints were written for an authorization without the exec operation")
		}
		if spec.Constraints.Exec.Timeout != nil && spec.Constraints.Exec.Timeout.Duration <= 0 {
			return fmt.Errorf("the exec timeout has to be positive")
		}
	}
	if _, err := permission.ParseKinds(spec.Target.ExcludeKinds); err != nil {
		return err
	}
	if spec.SessionRef != nil && len(spec.Namespaces) == 0 {
		return fmt.Errorf("an authorization names the namespaces it reaches: a session authorization with none reaches nothing")
	}
	if spec.TTL != nil && spec.TTL.Duration <= 0 {
		return fmt.Errorf("the authorization's ttl is not positive")
	}
	return nil
}

// deleteAgentPermission removes one authorization.
func (h *Handler) deleteAgentPermission(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	object, found := readAgentPermission(c, namespace, name)
	if !found {
		return
	}
	cluster := object.Spec.Cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	if !authorizeNow(c, cluster, user, constants.DeleteVerb, namespace, "agentpermissions", "") {
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Delete(c.Request.Context(), object); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the authorization was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "deleting the authorization: %s", err.Error())
		return
	}

	succeed(c, gin.H{"deleted": true, "name": name, "namespace": namespace})
}

// revokeAgentPermission ends an authorization before its TTL does.
//
// The object is kept: a revoked authorization is the record of what was allowed
// and when it stopped, and deleting it would delete the record with the
// authority. What ends is the phase the decision reads.
func (h *Handler) revokeAgentPermission(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	object, found := readAgentPermission(c, namespace, name)
	if !found {
		return
	}
	cluster := object.Spec.Cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	if !authorizeNow(c, cluster, user, constants.UpdateVerb, namespace, "agentpermissions", "status") {
		return
	}
	if object.Status.Phase == appv1.PermissionPhaseRevoked {
		succeed(c, object)
		return
	}

	// The two kinds of authorization are retired differently, and the
	// difference is what makes the button honest.
	//
	// A scoped authorization is somebody's own grant: its phase is the record of
	// a decision, and nothing recomputes it. A baseline's phase is derived - it
	// says whether any session still needs the group - so writing Revoked alone
	// was undone by the very next reconcile, while the console had already shown
	// a green "revoked". The decision is the annotation; PauseBaseline is the one
	// writer of it, shared with the controller's own tests.
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	if object.Spec.Source == appv1.PermissionSourceBaseline {
		agentpermission.PauseBaseline(object)
		if err := cli.Direct().Update(c.Request.Context(), object); err != nil {
			fail(c, http.StatusInternalServerError, "revoking the authorization: %s", err.Error())
			return
		}
	}

	object.Status.Phase = appv1.PermissionPhaseRevoked
	if err := cli.Direct().Status().Update(c.Request.Context(), object); err != nil {
		fail(c, http.StatusInternalServerError, "revoking the authorization: %s", err.Error())
		return
	}

	c = audit.SetAuditInfo(c, audit.RevokeAgentPermission, name, nil)
	succeed(c, object)
}

// restoreAgentPermission takes back a pause a person put on a group's baseline.
//
// Without it a pause would be a one-way door: the controller would keep the
// revocation, which is what it is supposed to do with a decision, and nobody
// could ever tell it the decision had changed. Restoring removes the mark and
// leaves the phase alone - the next reconcile derives it from whether any
// session still needs the group, which is the same rule that produced Active
// before the pause.
func (h *Handler) restoreAgentPermission(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	object, found := readAgentPermission(c, namespace, name)
	if !found {
		return
	}
	cluster := object.Spec.Cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	if !authorizeNow(c, cluster, user, constants.UpdateVerb, namespace, "agentpermissions", "status") {
		return
	}

	// Only a baseline can be paused, which means only a baseline can be
	// restored. A scoped authorization is retired by its own phase and by
	// nothing else; letting this route clear that phase would be a way to
	// un-revoke somebody's grant through a second door.
	if object.Spec.Source != appv1.PermissionSourceBaseline {
		fail(c, http.StatusBadRequest,
			"this authorization is not the group's baseline, so it carries no pause to restore; a grant of its own is retired by whoever wrote it")
		return
	}
	if object.Annotations[agentpermission.PausedAnnotation] != "true" {
		succeed(c, object)
		return
	}

	agentpermission.RestoreBaseline(object)

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	if err := cli.Direct().Update(c.Request.Context(), object); err != nil {
		fail(c, http.StatusInternalServerError, "restoring the baseline: %s", err.Error())
		return
	}

	c = audit.SetAuditInfo(c, audit.RestoreAgentPermission, name, nil)
	succeed(c, object)
}

// resolveAgentPermission previews what one authorization reaches.
//
// The preview is what a reviewer reads, and it is computed from live objects
// rather than stored: a stored count is a count of what matched when the object
// was written, and what a person is deciding about is what matches now.
func (h *Handler) resolveAgentPermission(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	object, found := readAgentPermission(c, namespace, name)
	if !found {
		return
	}
	cluster := object.Spec.Cluster
	if cluster == "" {
		cluster = constants.LocalCluster
	}
	if !authorizeNow(c, cluster, user, constants.GetVerb, namespace, "agentpermissions", "") {
		return
	}

	preview := scopePreview{Namespaces: len(object.Spec.Namespaces), Sample: []previewObject{}}
	preview.AbsorbedBy = object.Status.AbsorbedBy

	if object.Spec.Source == appv1.PermissionSourceBaseline || object.Spec.SessionRef == nil {
		// A baseline has no stored scope: it reaches the group's live members, and
		// the controller's own count is the only answer that describes it.
		//
		// That count is a member *snapshot*, and it is reported as `members`
		// rather than `objects`. The two are different quantities - one is how
		// many objects the group holds (declared members plus what they own), the
		// other is how many a scoped authorization matches right now - and stating
		// them under one name made a comparison between two authorizations a
		// comparison between a snapshot and a live read.
		preview.Members = object.Status.Resolved.Objects
		preview.Namespaces = object.Status.Resolved.Namespaces
		preview.Truncated = object.Status.Resolved.Truncated
		preview.Source = string(object.Spec.Source)
		succeed(c, preview)
		return
	}

	computed, err := previewOf(c, user, *object.Spec.SessionRef, object.Spec.Namespaces, object.Spec.Target, previewMeta{
		Tools:   object.Spec.Tools,
		TTL:     object.Spec.TTL,
		Source:  object.Spec.Source,
		Request: requestOfGrant(c, object),
	})
	if err != nil {
		previewFailure(c, err, "authorization")
		return
	}
	computed.AbsorbedBy = object.Status.AbsorbedBy
	succeed(c, computed)
}

// readAgentPermission reads one authorization and answers the call when it is not
// there.
func readAgentPermission(c *gin.Context, namespace, name string) (*appv1.AgentPermission, bool) {
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}
	object := &appv1.AgentPermission{}
	if err := cli.Direct().Get(c.Request.Context(), clientKey(namespace, name), object); err != nil {
		failNotFound(c, "authorization", err)
		return nil, false
	}
	return object, true
}

// scopePreview is what a reviewer sees of a scope before deciding on it.
//
// It is the preview the console shows beside an authorization or a request. The
// two halves answer different questions and are kept apart on the wire because
// a reader has to compare them:
//
//   - what the scope *permits* is stated as data - namespaces, kinds, tools,
//     selectors, TTL, where it came from - because "is this too wide?" is a
//     question about the permission, not about what happens to be in the cluster
//     this minute;
//   - what the scope *reaches* is a count of live objects, which is the only
//     part that has to be read from the member cluster.
//
// A baseline is the one case where the two collapse: it stores no scope, so it
// sits outside `objects` (its reach is a member snapshot the controller keeps)
// and reports `members` instead. Counts of two different things under one field
// name was the earlier shape, and a reader comparing a baseline to an
// authorization was comparing a snapshot to a live count without being told.
type scopePreview struct {
	Objects    int  `json:"objects"`
	Members    int  `json:"members,omitempty"`
	Namespaces int  `json:"namespaces"`
	Truncated  bool `json:"truncated"`
	// ScanLimit is where the walk stopped, so a truncated count reads as
	// "at least this many" rather than "exactly this many".
	ScanLimit int             `json:"scanLimit,omitempty"`
	Sample    []previewObject `json:"sample"`
	Tools     []string        `json:"tools,omitempty"`
	Kinds     []string        `json:"kinds,omitempty"`

	MatchLabels      map[string]string `json:"matchLabels,omitempty"`
	MatchAnnotations map[string]string `json:"matchAnnotations,omitempty"`

	TTL     string `json:"ttl,omitempty"`
	Source  string `json:"source,omitempty"`
	Request string `json:"request,omitempty"`

	// ByKind is the count split by kind: a scope that matches twelve Deployments
	// reads differently from one that matches twelve Pods nobody meant to name.
	ByKind map[string]int `json:"byKind,omitempty"`

	AbsorbedBy string `json:"absorbedBy,omitempty"`
}

// previewMeta is the part of a preview that comes from the record rather than
// from the cluster.
//
// It is passed separately because a PermissionRequest and an AgentPermission
// carry the same scope but not the same record: one has no tools subset of its
// own and names the request it will become, the other states its tools and its
// source. Both fill the same half of the answer.
type previewMeta struct {
	Tools   []appv1.ToolName
	TTL     *metav1.Duration
	Source  appv1.PermissionSource
	Request string
}

// apply fills the half of a preview the record already knows, so that the
// permission a scope states is answered without touching the member cluster.
func (m previewMeta) apply(preview *scopePreview) {
	if len(m.Tools) > 0 {
		preview.Tools = make([]string, 0, len(m.Tools))
		for _, tool := range m.Tools {
			preview.Tools = append(preview.Tools, string(tool))
		}
	}
	preview.Source = string(m.Source)
	preview.Request = m.Request
	if m.TTL != nil {
		preview.TTL = m.TTL.Duration.String()
	}
}

// previewObject is one object a preview sample names.
type previewObject struct {
	Namespace  string `json:"namespace,omitempty"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
}

const (
	// maxPreviewObjects bounds the work one preview does, so a scope that reaches
	// a very large namespace still answers.
	maxPreviewObjects = 500

	// previewSampleSize is how many objects a preview shows. A reader needs an
	// example rather than a list, and the count is the number that matters.
	previewSampleSize = 10
)

// previewOf reads what one scope reaches, on behalf of the session it belongs to.
func previewOf(c *gin.Context, viewer string, ref appv1.ObjectRef, namespaces []string, target appv1.PermissionTarget, meta previewMeta) (scopePreview, error) {
	session, err := sessionOfRef(c.Request.Context(), ref)
	if err != nil {
		return scopePreview{}, err
	}

	// A preview may include object names. Read them under the viewer's access.
	access, err := memberAccessFor(sessionScopeCluster(session), viewer, string(session.UID))
	if err != nil {
		return scopePreview{}, err
	}

	scope, err := permission.ScopeOf(appv1.AgentPermissionSpec{Namespaces: namespaces, Target: target})
	if err != nil {
		return scopePreview{}, err
	}

	preview, err := previewScope(c.Request.Context(), access, scope)
	if err != nil {
		return scopePreview{}, err
	}
	meta.apply(&preview)
	preview.Kinds = append([]string(nil), target.Kinds...)
	preview.MatchLabels = target.MatchLabels
	preview.MatchAnnotations = target.MatchAnnotations

	// The scope the record states and the scope the matcher was built from are
	// the same object, so a namespace list that the request narrowed is what the
	// reader should see rather than the count of what happened to match.
	preview.Namespaces = len(scope.Namespaces)

	return preview, nil
}

// requestOfGrant names the request an authorization was produced from.
//
// The controller names a grant after the request that produced it (`grant-` +
// the request's name), and that name is the only back-reference the object
// carries: a reader routing a stuck or stale authorization needs the request it
// came from, and asking for it is one string operation rather than a list of
// the namespace's requests.
func requestOfGrant(_ *gin.Context, grant *appv1.AgentPermission) string {
	if grant.Spec.Source != appv1.PermissionSourceRequest {
		return ""
	}
	return strings.TrimPrefix(grant.Name, "grant-")
}

// sessionOfRef reads the session one reference names.
func sessionOfRef(ctx context.Context, ref appv1.ObjectRef) (*appv1.AgentSession, error) {
	if ref.Name == "" {
		return nil, fmt.Errorf("the authorization belongs to no session, so it has no scope to preview")
	}
	cli, err := pivot()
	if err != nil {
		return nil, err
	}
	session := &appv1.AgentSession{}
	if err := cli.Direct().Get(ctx, clientKey(ref.Namespace, ref.Name), session); err != nil {
		return nil, fmt.Errorf("reading the session the authorization belongs to: %w", err)
	}
	if ref.UID != "" && string(session.UID) != ref.UID {
		// The sentinel carries the names so the handler can explain the record
		// rather than the lookup. The addresses are not secrets: they are the
		// objects the caller is already looking at.
		return nil, fmt.Errorf("%w: %s/%s", errStaleSession, ref.Namespace, ref.Name)
	}
	return session, nil
}

// previewFailure answers one preview that could not be computed, choosing the
// status from what went wrong rather than from where the failure was noticed.
//
// A stale session is a 409: the record is tied to an object that no longer
// exists, which is a conflict the caller resolves by retiring the record, and
// nothing about the platform is broken. Anything else is a 502, because
// everything else here is the member cluster or its API answering badly.
func previewFailure(c *gin.Context, err error, what string) {
	if errors.Is(err, errStaleSession) {
		fail(c, http.StatusConflict,
			"this %s was written for a session that has since been deleted and recreated, so its scope cannot be computed and no session can use it; revoke it and delete the record", what)
		return
	}
	fail(c, http.StatusBadGateway, "previewing the %s's scope: %s", what, err.Error())
}

// previewScope counts the objects one scope reaches in the member cluster it
// belongs to.
//
// The scope is applied with the same matcher a decision uses, so the preview and
// the decision cannot disagree about what a scope reaches: the difference between
// them is timing, not rules.
func previewScope(ctx context.Context, access *memberAccess, scope permission.Scope) (scopePreview, error) {
	preview := scopePreview{Sample: make([]previewObject, 0, previewSampleSize), Namespaces: len(scope.Namespaces)}

	if scope.Empty() {
		return preview, fmt.Errorf("the scope constrains nothing, and an empty scope is not an authorization")
	}
	if len(scope.Namespaces) == 0 {
		return preview, fmt.Errorf("the scope names no namespace, so it reaches nothing")
	}

	count := 0
	stopped := false
	record := func(namespace string, object *unstructured.Unstructured, gvk string) bool {
		count++
		// The split is built as the walk goes rather than from the sample: the
		// sample is deliberately short, and "twelve Deployments" has to mean the
		// twelve that were counted, not the three the reader happens to see.
		if preview.ByKind == nil {
			preview.ByKind = make(map[string]int)
		}
		preview.ByKind[object.GetKind()]++
		if len(preview.Sample) < previewSampleSize {
			preview.Sample = append(preview.Sample, previewObject{
				Namespace: namespace, APIVersion: gvk, Kind: object.GetKind(), Name: object.GetName(),
			})
		}
		if count >= maxPreviewObjects {
			preview.Truncated = true
			preview.ScanLimit = maxPreviewObjects
			stopped = true
		}
		return stopped
	}

	switch {
	case len(scope.Objects) > 0:
		for _, object := range scope.Objects {
			if stopped {
				break
			}
			if object.Namespace == "" || !containsString(scope.Namespaces, object.Namespace) {
				continue
			}
			gvk, gvr, err := access.resolve(object.APIVersion, object.Kind)
			if err != nil {
				continue
			}
			item, err := access.dynamic.Resource(gvr).Namespace(object.Namespace).Get(ctx, object.Name, metav1.GetOptions{})
			if err != nil {
				// An object that is not there is not reached: a preview counts what a
				// decision could act on.
				continue
			}
			target := permission.Target{
				Namespace: object.Namespace, GVK: gvk, Name: object.Name,
				Labels: item.GetLabels(), Annotations: item.GetAnnotations(),
			}
			if !scope.Matches(target) {
				continue
			}
			record(object.Namespace, item, gvk.GroupVersion().String())
		}

	case len(scope.Kinds) > 0:
		selector := labels.SelectorFromSet(scope.MatchLabels).String()
		for _, namespace := range scope.Namespaces {
			if stopped {
				break
			}
			for _, gvk := range scope.Kinds {
				if stopped {
					break
				}
				mapping, err := access.mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
				if err != nil {
					continue
				}
				list, err := access.dynamic.Resource(mapping.Resource).Namespace(namespace).List(ctx, metav1.ListOptions{
					LabelSelector: selector,
				})
				if err != nil {
					continue
				}
				for i := range list.Items {
					item := &list.Items[i]
					target := permission.Target{
						Namespace: namespace, GVK: gvk, Name: item.GetName(),
						Labels: item.GetLabels(), Annotations: item.GetAnnotations(),
					}
					if !scope.Matches(target) {
						continue
					}
					if record(namespace, item, gvk.GroupVersion().String()) {
						break
					}
				}
			}
		}

	default:
		// The scope names no kind, which the matcher reads as "every namespaced
		// kind": the preview has to read what the cluster serves to count them.
		if access.discovery == nil {
			return preview, fmt.Errorf("the scope names no kind, and the cluster cannot be enumerated to preview it")
		}
		lists, err := access.discovery.ServerPreferredNamespacedResources()
		if err != nil && len(lists) == 0 {
			return preview, fmt.Errorf("reading what the cluster serves: %w", err)
		}
		for _, resourceList := range lists {
			if stopped {
				break
			}
			group, version, err := splitAPIVersion(resourceList.GroupVersion)
			if err != nil {
				continue
			}
			for _, resource := range resourceList.APIResources {
				if stopped {
					break
				}
				if strings.Contains(resource.Name, "/") || !listsVerb(resource.Verbs) {
					continue
				}
				if resource.Kind == "Secret" || resource.Kind == "Event" {
					continue
				}
				gvk := schema.GroupVersionKind{Group: group, Version: version, Kind: resource.Kind}
				gvr := schema.GroupVersionResource{Group: group, Version: version, Resource: resource.Name}
				for _, namespace := range scope.Namespaces {
					list, err := access.dynamic.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{
						LabelSelector: labels.SelectorFromSet(scope.MatchLabels).String(),
					})
					if err != nil {
						continue
					}
					for i := range list.Items {
						item := &list.Items[i]
						target := permission.Target{
							Namespace: namespace, GVK: gvk, Name: item.GetName(),
							Labels: item.GetLabels(), Annotations: item.GetAnnotations(),
						}
						if !scope.Matches(target) {
							continue
						}
						if record(namespace, item, gvk.GroupVersion().String()) {
							break
						}
					}
					if stopped {
						break
					}
				}
			}
		}
	}

	preview.Objects = count
	return preview, nil
}

// containsString reports whether a list holds one value.
func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// listsVerb reports whether a kind can be listed.
func listsVerb(verbs []string) bool {
	for _, verb := range verbs {
		if verb == "list" {
			return true
		}
	}
	return false
}
