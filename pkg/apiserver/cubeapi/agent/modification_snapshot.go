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
	"net/http"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/modification"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	// modificationSnapshotRequestLabel ties one snapshot ConfigMap to the
	// request name. The ConfigMap name is deterministic too; the label lets a
	// reader prove a name collision is not another request's snapshot.
	modificationSnapshotRequestLabel = "kubecube.io/modification-request"

	// modificationSnapshotRequestUIDAnnotation records the request UID once
	// the API server has assigned it. It is absent for a snapshot created
	// before its request, and is filled in by bindModificationSnapshot.
	modificationSnapshotRequestUIDAnnotation = "kubecube.io/modification-request-uid"

	// modificationRequestKind is the owned object kind recorded in a snapshot
	// ConfigMap's owner reference.
	modificationRequestKind = "ModificationRequest"

	// modificationTechnicalNote is the human-readable contract carried by the
	// technical-details response.
	modificationTechnicalNote = "read-only server-generated snapshot; it is evidence for review only, never execution input"
)

var (
	// errModificationRequestAppeared reports that a concurrent submission
	// created the request while this attempt was storing its snapshot. The
	// submit handler answers from that record rather than creating another.
	errModificationRequestAppeared = errors.New("the modification request appeared while its snapshot was being stored")

	// errModificationSnapshotNameTaken reports that the deterministic snapshot
	// name is held by an object that does not belong to this request.
	errModificationSnapshotNameTaken = errors.New("the technical snapshot name is already held by another object")
)

// modificationTechnical is the read-only response of the human technical
// details endpoint. It returns the approved request identity, the pinned
// target, the stored snapshot content and the read-only contract; it never
// exposes the ConfigMap object itself.
type modificationTechnical struct {
	RequestID string                   `json:"requestId"`
	Target    appv1.ModificationTarget `json:"target"`
	Snapshot  modification.Snapshot    `json:"snapshot"`
	Note      string                   `json:"note"`
}

// storeModificationSnapshot stores the server-generated snapshot in the
// pivot/session namespace as a ConfigMap named deterministically after the
// request. It returns a nil ref and nil error when the snapshot was omitted
// because it exceeded the size cap. The caller must include a returned ref in
// the request's preview before computing the request digest.
//
// The ConfigMap is created before the request so the immutable request can
// reference its UID. If the request turns out to exist already, the store
// reports that without touching the existing record's snapshot.
func storeModificationSnapshot(ctx context.Context, cli mgrclient.Client, session *appv1.AgentSession, requestName string, snapshot modification.Snapshot) (*appv1.ObjectRef, error) {
	if snapshot.Truncated {
		return nil, nil
	}
	payload, err := snapshot.Encode()
	if err != nil {
		return nil, fmt.Errorf("encoding the technical snapshot: %w", err)
	}
	if len(payload) > modification.MaxSnapshotBytes {
		// BuildSnapshot enforces the cap; this guard keeps a caller-built
		// snapshot from writing oversized data.
		return nil, nil
	}
	name := modification.SnapshotConfigMapName(requestName)
	cm := newModificationSnapshotConfigMap(session, requestName, name, payload)
	err = cli.Direct().Create(ctx, cm)
	if err == nil {
		return modificationSnapshotRef(cm), nil
	}
	if !apierrors.IsAlreadyExists(err) {
		return nil, fmt.Errorf("storing the technical snapshot: %w", err)
	}

	// The deterministic name exists. If the request exists too, a concurrent
	// or earlier submission owns it; do not overwrite what it stored.
	existingRequest := &appv1.ModificationRequest{}
	switch getErr := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: requestName}, existingRequest); {
	case getErr == nil:
		return nil, errModificationRequestAppeared
	case !apierrors.IsNotFound(getErr):
		return nil, fmt.Errorf("checking for an existing modification request: %w", getErr)
	}

	existing := &corev1.ConfigMap{}
	if getErr := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: name}, existing); getErr != nil {
		return nil, fmt.Errorf("reading the existing technical snapshot: %w", getErr)
	}
	if !snapshotConfigMapBelongsTo(existing, session, requestName) {
		return nil, fmt.Errorf("%w: %q", errModificationSnapshotNameTaken, name)
	}
	if existing.Data[modification.SnapshotContentKey] == string(payload) {
		// A retry or a crash after snapshot creation but before request
		// creation finds the exact snapshot it would have generated. Adopt it
		// rather than rewriting the same bytes.
		return modificationSnapshotRef(existing), nil
	}
	// Re-check before replacing: a concurrent submission may have created the
	// request after the first check, and its snapshot must not be replaced.
	if getErr := cli.Direct().Get(ctx, types.NamespacedName{Namespace: session.Namespace, Name: requestName}, &appv1.ModificationRequest{}); getErr == nil {
		return nil, errModificationRequestAppeared
	} else if !apierrors.IsNotFound(getErr) {
		return nil, fmt.Errorf("checking for an existing modification request: %w", getErr)
	}

	// The deterministic name holds a stale orphan for this request (a previous
	// attempt whose request was never created, or whose target has since
	// changed). Replace it under its UID precondition so a concurrent writer
	// cannot have its object deleted by mistake.
	var deleteOpts []client.DeleteOption
	if existing.UID != "" {
		uid := existing.UID
		deleteOpts = append(deleteOpts, client.Preconditions{UID: &uid})
	}
	if deleteErr := cli.Direct().Delete(ctx, existing, deleteOpts...); deleteErr != nil && !apierrors.IsNotFound(deleteErr) {
		return nil, fmt.Errorf("replacing a stale technical snapshot: %w", deleteErr)
	}
	replacement := newModificationSnapshotConfigMap(session, requestName, name, payload)
	if createErr := cli.Direct().Create(ctx, replacement); createErr != nil {
		if apierrors.IsAlreadyExists(createErr) {
			return nil, fmt.Errorf("%w: %q", errModificationSnapshotNameTaken, name)
		}
		return nil, fmt.Errorf("storing the technical snapshot: %w", createErr)
	}
	return modificationSnapshotRef(replacement), nil
}

func newModificationSnapshotConfigMap(session *appv1.AgentSession, requestName, name string, payload []byte) *corev1.ConfigMap {
	labels := map[string]string{
		modificationSnapshotRequestLabel: requestName,
		"app.kubernetes.io/managed-by":   "kubecube",
	}
	if uid := string(session.UID); uid != "" {
		labels[constants.LabelSessionUID] = uid
	}
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: session.Namespace,
			Labels:    labels,
		},
		Data: map[string]string{modification.SnapshotContentKey: string(payload)},
	}
}

func modificationSnapshotRef(cm *corev1.ConfigMap) *appv1.ObjectRef {
	return &appv1.ObjectRef{
		Namespace: cm.Namespace,
		Name:      cm.Name,
		UID:       string(cm.UID),
	}
}

// snapshotConfigMapBelongsTo reports whether a snapshot ConfigMap carries the
// labels this server writes for one request and session.
func snapshotConfigMapBelongsTo(cm *corev1.ConfigMap, session *appv1.AgentSession, requestName string) bool {
	if cm == nil || session == nil || cm.Namespace != session.Namespace {
		return false
	}
	if cm.Labels[modificationSnapshotRequestLabel] != requestName {
		return false
	}
	if uid := string(session.UID); uid != "" && cm.Labels[constants.LabelSessionUID] != uid {
		return false
	}
	return true
}

// bindModificationSnapshot adds the request UID to a snapshot ConfigMap after
// the API server has assigned it. A snapshot is created before its request, so
// the owner reference and request-UID annotation can only be written here; a
// failure is logged and does not fail the submission because the session label
// and deterministic name already tie the snapshot to the request.
func bindModificationSnapshot(ctx context.Context, cli mgrclient.Client, request *appv1.ModificationRequest) {
	if request == nil || request.Spec.Preview.SnapshotRef == nil {
		return
	}
	ref := request.Spec.Preview.SnapshotRef
	cm := &corev1.ConfigMap{}
	if err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, cm); err != nil {
		clog.Warn("modification request %s/%s: reading snapshot %s/%s for binding: %v",
			request.Namespace, request.Name, ref.Namespace, ref.Name, err)
		return
	}
	if !snapshotConfigMapBelongsToRequest(cm, request) {
		clog.Warn("modification request %s/%s: snapshot %s/%s does not belong to it; not binding",
			request.Namespace, request.Name, ref.Namespace, ref.Name)
		return
	}
	if request.UID == "" {
		// The fake API server in unit tests does not assign UIDs. Production
		// creates always return one; the owner reference is optional until then.
		return
	}
	changed := false
	owner := metav1.OwnerReference{
		APIVersion: appv1.GroupVersion.String(),
		Kind:       modificationRequestKind,
		Name:       request.Name,
		UID:        request.UID,
	}
	if len(cm.OwnerReferences) != 1 || cm.OwnerReferences[0] != owner {
		cm.OwnerReferences = []metav1.OwnerReference{owner}
		changed = true
	}
	if cm.Annotations == nil {
		cm.Annotations = map[string]string{}
	}
	if cm.Annotations[modificationSnapshotRequestUIDAnnotation] != string(request.UID) {
		cm.Annotations[modificationSnapshotRequestUIDAnnotation] = string(request.UID)
		changed = true
	}
	if !changed {
		return
	}
	if err := cli.Direct().Update(ctx, cm); err != nil {
		clog.Warn("modification request %s/%s: binding snapshot %s/%s: %v",
			request.Namespace, request.Name, ref.Namespace, ref.Name, err)
	}
}

// cleanupModificationSnapshot removes a snapshot this attempt created when its
// request was not created. If the existing request references the snapshot,
// it is kept: the request, not this failed attempt, owns it.
func cleanupModificationSnapshot(ctx context.Context, cli mgrclient.Client, ref *appv1.ObjectRef, existing *appv1.ModificationRequest) {
	if ref == nil || ref.Namespace == "" || ref.Name == "" {
		return
	}
	if existing != nil && snapshotRefsMatch(existing.Spec.Preview.SnapshotRef, ref) {
		return
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ref.Namespace, Name: ref.Name}}
	var opts []client.DeleteOption
	if ref.UID != "" {
		uid := types.UID(ref.UID)
		opts = append(opts, client.Preconditions{UID: &uid})
	}
	if err := cli.Direct().Delete(ctx, cm, opts...); err != nil && !apierrors.IsNotFound(err) {
		clog.Warn("cleaning up the technical snapshot %s/%s: %v", ref.Namespace, ref.Name, err)
	}
}

func snapshotRefsMatch(a, b *appv1.ObjectRef) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Namespace != b.Namespace || a.Name != b.Name {
		return false
	}
	// A missing UID is not a conflict: the reference still names the same
	// snapshot, which is what decides whether the request owns it.
	return a.UID == "" || b.UID == "" || a.UID == b.UID
}

func failModificationSnapshotStore(c *gin.Context, err error) {
	if errors.Is(err, errModificationSnapshotNameTaken) {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	fail(c, http.StatusInternalServerError, "storing the technical snapshot: %s", err.Error())
}

// getModificationRequestTechnical is the human-only read of the stored
// technical snapshot. It never reads or writes the live target: the answer is
// the exact server-generated YAML/diff the request was approved against.
//
// Access requires both the same visibility relation as the request detail and
// live member read RBAC on the target kind in the target namespace. Missing or
// oversized snapshots are explicit conflicts so the console can say the
// technical details are unavailable without treating the request as invalid.
func (h *Handler) getModificationRequestTechnical(c *gin.Context) {
	caller, ok := requireCaller(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	namespace, name := c.Param("namespace"), c.Param("name")
	request, err := h.getModificationRequestFor(ctx, namespace, name)
	if err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "%s", modificationNotFoundMessage(name))
			return
		}
		fail(c, http.StatusInternalServerError, "reading the modification request: %s", err.Error())
		return
	}
	if !modificationCanView(ctx, caller, request) {
		sendModificationDeny(c, request, caller, "visibility", "you have no relation to this modification request", http.StatusForbidden)
		fail(c, http.StatusForbidden, "you have no relation to this modification request")
		return
	}

	target := request.Spec.Target
	allowed, err := targetReadRBAC(ctx, target.Cluster, caller, target.Kind, target.Namespace, target.Name)
	if err != nil {
		sendModificationDeny(c, request, caller, "target-read-rbac-check", "the target read RBAC could not be checked: "+err.Error(), http.StatusServiceUnavailable)
		fail(c, http.StatusServiceUnavailable, "the target read RBAC could not be checked: %s", err.Error())
		return
	}
	if !allowed {
		sendModificationDeny(c, request, caller, "target-read-rbac", "you do not hold live read RBAC for the target "+target.Kind+" in namespace "+target.Namespace, http.StatusForbidden)
		fail(c, http.StatusForbidden, "you do not hold live read RBAC for the target %s in namespace %s", target.Kind, target.Namespace)
		return
	}

	ref := request.Spec.Preview.SnapshotRef
	if ref == nil {
		fail(c, http.StatusConflict, "this modification request has no technical snapshot; it was omitted because the target exceeded the %d KiB size limit", modification.MaxSnapshotBytes>>10)
		return
	}
	if reason := invalidSnapshotRefReason(ref, request); reason != "" {
		fail(c, http.StatusConflict, "the stored technical snapshot reference is not usable: %s", reason)
		return
	}
	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	cm := &corev1.ConfigMap{}
	if err := cli.Direct().Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, cm); err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusConflict, "the technical snapshot for this modification request is no longer available")
			return
		}
		fail(c, http.StatusInternalServerError, "reading the technical snapshot: %s", err.Error())
		return
	}
	if reason := invalidSnapshotConfigMapReason(cm, request, ref); reason != "" {
		fail(c, http.StatusConflict, "the stored technical snapshot is not usable: %s", reason)
		return
	}
	raw, found := cm.Data[modification.SnapshotContentKey]
	if !found {
		fail(c, http.StatusConflict, "the stored technical snapshot has no %s data", modification.SnapshotContentKey)
		return
	}
	if len(raw) > modification.MaxSnapshotBytes {
		fail(c, http.StatusConflict, "the stored technical snapshot exceeds the %d KiB size limit", modification.MaxSnapshotBytes>>10)
		return
	}
	var snapshot modification.Snapshot
	if err := json.Unmarshal([]byte(raw), &snapshot); err != nil {
		fail(c, http.StatusConflict, "the stored technical snapshot is not readable")
		return
	}
	if snapshot.Truncated {
		fail(c, http.StatusConflict, "the technical snapshot was omitted because the target exceeded the %d KiB size limit", modification.MaxSnapshotBytes>>10)
		return
	}
	if snapshot.Before == "" && snapshot.Diff == "" {
		fail(c, http.StatusConflict, "the stored technical snapshot is empty")
		return
	}
	succeed(c, modificationTechnical{
		RequestID: request.Name,
		Target:    target,
		Snapshot:  snapshot,
		Note:      modificationTechnicalNote,
	})
}

func invalidSnapshotRefReason(ref *appv1.ObjectRef, request *appv1.ModificationRequest) string {
	if ref.Namespace != request.Namespace {
		return "the snapshot reference is outside the request namespace"
	}
	if ref.Name != modification.SnapshotConfigMapName(request.Name) {
		return "the snapshot reference does not name this request's snapshot"
	}
	return ""
}

func invalidSnapshotConfigMapReason(cm *corev1.ConfigMap, request *appv1.ModificationRequest, ref *appv1.ObjectRef) string {
	if cm.Namespace != request.Namespace || cm.Name != ref.Name {
		return "the snapshot object does not match its reference"
	}
	if ref.UID != "" && string(cm.UID) != ref.UID {
		return "the snapshot object's UID does not match the approved reference"
	}
	if cm.Labels[modificationSnapshotRequestLabel] != request.Name {
		return "the snapshot object is not tied to this request"
	}
	if sessionUID := request.Spec.SessionRef.UID; sessionUID != "" && cm.Labels[constants.LabelSessionUID] != sessionUID {
		return "the snapshot object does not belong to the requesting session"
	}
	if request.UID != "" {
		if bound := cm.Annotations[modificationSnapshotRequestUIDAnnotation]; bound != "" && bound != string(request.UID) {
			return "the snapshot object is bound to a different request"
		}
		for i := range cm.OwnerReferences {
			owner := cm.OwnerReferences[i]
			if owner.Kind == modificationRequestKind && owner.UID != request.UID {
				return "the snapshot object is owned by a different request"
			}
		}
	}
	return ""
}

func snapshotConfigMapBelongsToRequest(cm *corev1.ConfigMap, request *appv1.ModificationRequest) bool {
	if cm == nil || request == nil || cm.Namespace != request.Namespace {
		return false
	}
	if cm.Labels[modificationSnapshotRequestLabel] != request.Name {
		return false
	}
	if uid := request.Spec.SessionRef.UID; uid != "" && cm.Labels[constants.LabelSessionUID] != uid {
		return false
	}
	return true
}
