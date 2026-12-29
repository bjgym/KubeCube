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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	permscope "github.com/kubecube-io/kubecube/pkg/permission/scope"
)

const (
	defaultExecTimeout = 30 * time.Second
	maxExecTimeout     = 10 * time.Minute
)

type operationSession struct {
	session appv1.AgentSession
	tool    appv1.ToolName
}

// operationSessionOf resolves the session and the tool that carries one
// operation. Direct operations are deliberately limited to sandbox sessions:
// the session mode is the platform's existing opt-in for work that changes or
// enters a member, and namespace-grain sessions have no write path at all.
func operationSessionOf(c *gin.Context, operation appv1.PermissionOperation) (operationSession, bool) {
	session, ok := requireAgentSession(c)
	if !ok {
		return operationSession{}, false
	}
	tool, ok := toolForOperation(operation)
	if !ok {
		fail(c, http.StatusBadRequest, "the operation %q has no tool", operation)
		return operationSession{}, false
	}
	if session.Spec.Mode != appv1.SessionModeSandbox && permission.IsMutatingOperation(operation) {
		if !sessionUsesApprovalModel(&session) {
			fail(c, http.StatusForbidden, "direct operations require a sandbox session; a readonly session cannot apply, delete or exec")
			return operationSession{}, false
		}
		effective, _ := session.EffectiveScope()
		if !permscope.ScopeAllowsOperation(permscope.Kind(effective.Kind), operation) {
			fail(c, http.StatusForbidden, "a %s session cannot perform the %s operation directly", effective.Kind, operation)
			return operationSession{}, false
		}
	}
	allowed := false
	for _, name := range session.Spec.Tools {
		if name == tool {
			allowed = true
			break
		}
	}
	if !allowed {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", tool)
		return operationSession{}, false
	}
	return operationSession{session: session, tool: tool}, true
}

func toolForOperation(operation appv1.PermissionOperation) (appv1.ToolName, bool) {
	switch operation {
	case appv1.OperationGet:
		return appv1.ToolGetResource, true
	case appv1.OperationList:
		return appv1.ToolListResources, true
	case appv1.OperationEvents:
		return appv1.ToolGetEvents, true
	case appv1.OperationLogs:
		return appv1.ToolGetLogs, true
	case appv1.OperationExec:
		return appv1.ToolPodExec, true
	case appv1.OperationApply:
		return appv1.ToolResourceApply, true
	case appv1.OperationDelete:
		return appv1.ToolResourceDelete, true
	case appv1.OperationRender:
		return appv1.ToolRenderMember, true
	case appv1.OperationValidate:
		return appv1.ToolValidateChange, true
	case appv1.OperationChartVersions:
		return appv1.ToolListChartVersions, true
	default:
		return "", false
	}
}

func decideOperation(c *gin.Context, operation appv1.PermissionOperation, target permission.Target) (permission.Decision, bool) {
	decision := permission.ResolverFrom(c.Request.Context()).DecideOperation(c.Request.Context(), operation, target)
	attachOperationAudit(c, operation, target, decision)
	if decision.Allowed {
		return decision, true
	}
	message := decision.Reason
	if message == "" {
		message = "the session has no authorization for this operation"
	}
	fail(c, http.StatusForbidden, "%s", message)
	return decision, false
}

func writeAccessFor(c *gin.Context, session appv1.AgentSession) (*memberAccess, bool) {
	cluster := sessionScopeCluster(&session)
	if cluster == "" {
		fail(c, http.StatusConflict, "the session names no cluster")
		return nil, false
	}
	access, err := memberAccessFor(cluster, session.Spec.Owner.User, string(session.UID))
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return nil, false
	}
	return access, true
}

func readAccessFor(c *gin.Context, session appv1.AgentSession) (*memberAccess, bool) {
	access, ok := agentAccess(c, session)
	if !ok {
		return nil, false
	}
	return access, true
}

// The metadata baseline requires a read as the session owner. A stored
// namespace-grain credential can never stand in for the owner's RBAC.
func (m *memberAccess) readAsOwner(session *appv1.AgentSession) bool {
	return m.config != nil && session.Spec.Owner.User != "" &&
		m.config.Impersonate.UserName == session.Spec.Owner.User
}

// listResources answers the objects of one fully qualified kind that this
// session may list. The platform reads with the session's member access and
// filters every object through the same operation decision the single-object
// routes use, so a class-wide authorization cannot leak a neighbour.
func listResources(c *gin.Context) {
	const operation = appv1.OperationList
	os, ok := operationSessionOf(c, operation)
	if !ok {
		return
	}
	namespace := c.Query("namespace")
	apiVersion := c.Query("apiVersion")
	kind := c.Query("kind")
	if namespace == "" || apiVersion == "" || kind == "" {
		fail(c, http.StatusBadRequest, "list_resources needs namespace, apiVersion and kind")
		return
	}
	resolver := permission.ResolverFrom(c.Request.Context())
	set, _ := resolver.(permission.Set)
	if set.ControlPlaneScope() {
		if err := set.ReadBoundary(sessionScopeCluster(&os.session), namespace); err != nil {
			fail(c, http.StatusForbidden, "%s", err.Error())
			return
		}
	}
	access, ok := readAccessFor(c, os.session)
	if !ok {
		return
	}
	gvk, gvr, err := access.resolve(apiVersion, kind)
	if err != nil {
		fail(c, http.StatusBadRequest, "the object's type cannot be resolved: %s", err.Error())
		return
	}
	if err := checkNamespaced(access, gvk.GroupKind(), gvk.Version); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if gvk.Kind == "Secret" {
		attachRefusalTarget(c, gvk, namespace, "")
		fail(c, http.StatusForbidden, "a Secret's contents are never readable by an agent session")
		return
	}
	query := permission.Target{Namespace: namespace, GVK: gvk, Cluster: access.cluster, BasicView: access.readAsOwner(&os.session)}
	if set.ControlPlaneScope() {
		if d := set.ListAccess(query); !d.Allowed {
			attachListAudit(c, operation, namespace, gvk, d)
			refuseScope(c, os.tool, d, query)
			return
		}
	}
	options := metav1.ListOptions{LabelSelector: c.Query("labelSelector")}
	list, err := access.dynamic.Resource(gvr).Namespace(namespace).List(c.Request.Context(), options)
	if err != nil {
		if apierrors.IsForbidden(err) {
			fail(c, http.StatusForbidden, "the session's Kubernetes permissions do not allow listing %s in %q", gvk.Kind, namespace)
			return
		}
		fail(c, http.StatusInternalServerError, "listing %s in %q: %s", gvk.Kind, namespace, err.Error())
		return
	}
	items := make([]map[string]interface{}, 0, len(list.Items))
	// The list is filtered object by object. The audit record keeps the first
	// reachable object's grant (or the first refusal when nothing was
	// reachable) and a coarse target: it says which authorization shaped the
	// list without copying any object content into the record.
	var matched *permission.Decision
	for i := range list.Items {
		object := &list.Items[i]
		target := permission.Target{
			BasicView:       query.BasicView,
			Cluster:         access.cluster,
			Namespace:       namespace,
			UID:             string(object.GetUID()),
			GVK:             gvk,
			Name:            object.GetName(),
			ResourceVersion: object.GetResourceVersion(),
			Labels:          object.GetLabels(),
			Annotations:     object.GetAnnotations(),
		}
		decision := resolver.DecideOperation(c.Request.Context(), operation, target)
		if !decision.Allowed {
			if matched == nil {
				denied := decision
				matched = &denied
			}
			continue
		}
		if matched == nil || !matched.Allowed {
			allowed := decision
			matched = &allowed
		}
		items = append(items, map[string]interface{}{
			"apiVersion": gvk.GroupVersion().String(),
			"kind":       gvk.Kind,
			"namespace":  namespace,
			"name":       object.GetName(),
			"uid":        string(object.GetUID()),
			"labels":     object.GetLabels(),
		})
	}
	if matched != nil {
		attachListAudit(c, operation, namespace, gvk, *matched)
		if set.ControlPlaneScope() && !matched.Allowed {
			// Do not disclose denied object names, labels or the filtered count.
			refuseScope(c, os.tool, permission.Decision{
				Outcome: matched.Outcome,
				Reason:  "no items are visible under the current selection and permissions. Check list_permissions",
			}, query)
			return
		}
	}
	succeed(c, gin.H{"items": items, "total": len(items)})
}

func manifestFromBody(c *gin.Context) (*unstructured.Unstructured, bool) {
	var body map[string]interface{}
	if err := json.NewDecoder(c.Request.Body).Decode(&body); err != nil {
		fail(c, http.StatusBadRequest, "the apply body cannot be read: %s", err.Error())
		return nil, false
	}
	rawManifest, hasManifest := body["manifest"]
	if !hasManifest {
		fail(c, http.StatusBadRequest, "resource_apply needs a manifest object")
		return nil, false
	}
	raw, err := json.Marshal(rawManifest)
	if err != nil {
		fail(c, http.StatusBadRequest, "the manifest cannot be encoded: %s", err.Error())
		return nil, false
	}
	object := &unstructured.Unstructured{}
	if err := json.Unmarshal(raw, &object.Object); err != nil {
		fail(c, http.StatusBadRequest, "the manifest cannot be read: %s", err.Error())
		return nil, false
	}
	return object, true
}

func applyResource(c *gin.Context) {
	const operation = appv1.OperationApply
	os, ok := operationSessionOf(c, operation)
	if !ok {
		return
	}
	namespace, kindSegment, name := c.Param("namespace"), c.Param("kind"), c.Param("name")
	apiVersion := c.Query("apiVersion")
	if apiVersion == "" {
		fail(c, http.StatusBadRequest, "apiVersion is required: a kind alone does not identify a type")
		return
	}
	manifest, ok := manifestFromBody(c)
	if !ok {
		return
	}
	access, ok := writeAccessFor(c, os.session)
	if !ok {
		return
	}
	gvk, gvr, err := access.resolve(apiVersion, kindSegment)
	if err != nil {
		fail(c, http.StatusBadRequest, "the object's type cannot be resolved: %s", err.Error())
		return
	}
	if err := checkNamespaced(access, gvk.GroupKind(), gvk.Version); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if gvk.Kind == "Secret" {
		attachRefusalTarget(c, gvk, namespace, name)
		fail(c, http.StatusForbidden, "a Secret is never writable through the agent surface")
		return
	}
	if gvk.Kind != "" {
		if declared, _ := manifest.Object["kind"].(string); declared != "" && declared != gvk.Kind {
			fail(c, http.StatusBadRequest, "the manifest kind %q does not match the route kind %q", declared, gvk.Kind)
			return
		}
		if declared, _ := manifest.Object["apiVersion"].(string); declared != "" && declared != gvk.GroupVersion().String() {
			fail(c, http.StatusBadRequest, "the manifest apiVersion %q does not match %q", declared, gvk.GroupVersion().String())
			return
		}
	}
	if metadata, exists := manifest.Object["metadata"].(map[string]interface{}); exists {
		if declared, _ := metadata["name"].(string); declared != "" && declared != name {
			fail(c, http.StatusBadRequest, "the manifest name %q does not match the route name %q", declared, name)
			return
		}
		delete(metadata, "resourceVersion")
		delete(metadata, "uid")
		delete(metadata, "managedFields")
	}
	delete(manifest.Object, "status")
	manifest.SetAPIVersion(gvk.GroupVersion().String())
	manifest.SetKind(gvk.Kind)
	manifest.SetNamespace(namespace)
	manifest.SetName(name)

	target := permission.Target{
		Namespace:   namespace,
		GVK:         gvk,
		Name:        name,
		Labels:      manifest.GetLabels(),
		Annotations: manifest.GetAnnotations(),
	}
	// An existing object is authorized against its current labels and UID, so a
	// manifest cannot move an object into a narrower grant by carrying labels.
	existing, getErr := access.dynamic.Resource(gvr).Namespace(namespace).Get(c.Request.Context(), name, metav1.GetOptions{})
	if getErr == nil {
		target.UID = string(existing.GetUID())
		target.ResourceVersion = existing.GetResourceVersion()
		target.Labels = existing.GetLabels()
		target.Annotations = existing.GetAnnotations()
	} else if !apierrors.IsNotFound(getErr) {
		fail(c, http.StatusInternalServerError, "reading the current %s %q: %s", gvk.Kind, name, getErr.Error())
		return
	}
	if _, ok := decideOperation(c, operation, target); !ok {
		return
	}
	if metadata, exists := manifest.Object["metadata"].(map[string]interface{}); exists {
		if _, hasLabels := metadata["labels"].(map[string]interface{}); !hasLabels {
			// Keep the server's existing labels when the manifest does not name
			// them; server-side apply otherwise treats an absent map as a list
			// to replace.
			if existing != nil {
				manifest.SetLabels(existing.GetLabels())
			}
		}
		if _, hasAnnotations := metadata["annotations"].(map[string]interface{}); !hasAnnotations {
			if existing != nil {
				manifest.SetAnnotations(existing.GetAnnotations())
			}
		}
	}
	impacts, complete := ModificationImpactsForApply(existing, manifest)
	if !(complete && len(impacts) == 0) {
		approved, reason, err := directWriteDecision(c.Request.Context(), &os.session, impacts...)
		if err != nil {
			directDecisionError(c, err)
			return
		}
		if !approved {
			refuseDirectWrite(c, reason)
			return
		}
	}
	data, err := json.Marshal(manifest.Object)
	if err != nil {
		fail(c, http.StatusInternalServerError, "encoding the apply patch: %s", err.Error())
		return
	}
	force := false
	applied, err := access.dynamic.Resource(gvr).Namespace(namespace).Patch(
		c.Request.Context(), name, types.ApplyPatchType, data,
		metav1.PatchOptions{FieldManager: "kubecube-agent", Force: &force},
	)
	if err != nil {
		failApply(c, gvk, name, err)
		return
	}
	succeed(c, gin.H{
		"applied":    true,
		"apiVersion": gvk.GroupVersion().String(),
		"kind":       gvk.Kind,
		"namespace":  namespace,
		"name":       applied.GetName(),
		"uid":        string(applied.GetUID()),
	})
}

func failApply(c *gin.Context, gvk schema.GroupVersionKind, name string, err error) {
	switch {
	case apierrors.IsForbidden(err):
		fail(c, http.StatusForbidden, "the member credential cannot apply %s %q", gvk.Kind, name)
	case apierrors.IsConflict(err):
		fail(c, http.StatusConflict, "applying %s %q conflicts with another field manager: %s", gvk.Kind, name, err.Error())
	default:
		fail(c, http.StatusBadGateway, "applying %s %q: %s", gvk.Kind, name, err.Error())
	}
}

func deleteResource(c *gin.Context) {
	const operation = appv1.OperationDelete
	os, ok := operationSessionOf(c, operation)
	if !ok {
		return
	}
	namespace, kindSegment, name := c.Param("namespace"), c.Param("kind"), c.Param("name")
	apiVersion := c.Query("apiVersion")
	if apiVersion == "" {
		fail(c, http.StatusBadRequest, "apiVersion is required: a kind alone does not identify a type")
		return
	}
	access, ok := writeAccessFor(c, os.session)
	if !ok {
		return
	}
	gvk, gvr, err := access.resolve(apiVersion, kindSegment)
	if err != nil {
		fail(c, http.StatusBadRequest, "the object's type cannot be resolved: %s", err.Error())
		return
	}
	if err := checkNamespaced(access, gvk.GroupKind(), gvk.Version); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if gvk.Kind == "Secret" {
		attachRefusalTarget(c, gvk, namespace, name)
		fail(c, http.StatusForbidden, "a Secret is never deletable through the agent surface")
		return
	}
	object, err := access.dynamic.Resource(gvr).Namespace(namespace).Get(c.Request.Context(), name, metav1.GetOptions{})
	if err != nil {
		failMemberRead(c, "the object to delete", err)
		return
	}
	target := permission.Target{
		Namespace:       namespace,
		UID:             string(object.GetUID()),
		GVK:             gvk,
		Name:            name,
		ResourceVersion: object.GetResourceVersion(),
		Labels:          object.GetLabels(),
		Annotations:     object.GetAnnotations(),
	}
	if _, ok := decideOperation(c, operation, target); !ok {
		return
	}
	approved, reason, err := directWriteDecision(c.Request.Context(), &os.session,
		directImpact(sessionClusterOf(c), "delete", appv1.ToolResourceDelete, target, object, true, false))
	if err != nil {
		directDecisionError(c, err)
		return
	}
	if !approved {
		refuseDirectWrite(c, reason)
		return
	}
	if err := access.dynamic.Resource(gvr).Namespace(namespace).Delete(c.Request.Context(), name, metav1.DeleteOptions{}); err != nil {
		fail(c, http.StatusBadGateway, "deleting %s %q: %s", gvk.Kind, name, err.Error())
		return
	}
	succeed(c, gin.H{
		"deleted":    true,
		"apiVersion": gvk.GroupVersion().String(),
		"kind":       gvk.Kind,
		"namespace":  namespace,
		"name":       name,
	})
}

type execRequest struct {
	Container      string   `json:"container"`
	Command        []string `json:"command"`
	TimeoutSeconds int      `json:"timeoutSeconds"`
	Interactive    bool     `json:"interactive"`
}

func execResource(c *gin.Context) {
	const operation = appv1.OperationExec
	os, ok := operationSessionOf(c, operation)
	if !ok {
		return
	}
	namespace, kindSegment, name := c.Param("namespace"), c.Param("kind"), c.Param("name")
	apiVersion := c.Query("apiVersion")
	if apiVersion == "" {
		fail(c, http.StatusBadRequest, "apiVersion is required: a kind alone does not identify a type")
		return
	}
	var request execRequest
	if err := json.NewDecoder(c.Request.Body).Decode(&request); err != nil {
		fail(c, http.StatusBadRequest, "the exec body cannot be read: %s", err.Error())
		return
	}
	if len(request.Command) == 0 {
		fail(c, http.StatusBadRequest, "pod_exec needs a command")
		return
	}
	access, ok := writeAccessFor(c, os.session)
	if !ok {
		return
	}
	gvk, gvr, err := access.resolve(apiVersion, kindSegment)
	if err != nil {
		fail(c, http.StatusBadRequest, "the object's type cannot be resolved: %s", err.Error())
		return
	}
	if gvk.Kind != "Pod" {
		fail(c, http.StatusBadRequest, "exec is available for a Pod, and this route names a %s", gvk.Kind)
		return
	}
	if err := checkNamespaced(access, gvk.GroupKind(), gvk.Version); err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	podObject, err := access.dynamic.Resource(gvr).Namespace(namespace).Get(c.Request.Context(), name, metav1.GetOptions{})
	if err != nil {
		failMemberRead(c, "the pod", err)
		return
	}
	target := permission.Target{
		Namespace:       namespace,
		UID:             string(podObject.GetUID()),
		GVK:             gvk,
		Name:            name,
		ResourceVersion: podObject.GetResourceVersion(),
		Labels:          podObject.GetLabels(),
		Annotations:     podObject.GetAnnotations(),
	}
	decision, ok := decideOperation(c, operation, target)
	if !ok {
		return
	}
	impact := directImpact(sessionClusterOf(c), "exec", appv1.ToolPodExec, target, podObject, true, false)
	approved, ok := approveCall(c, &os.session, impact, target.ResourceVersion, request)
	if !ok {
		return
	}
	if approved != nil {
		defer finishCall(c, approved)
		ctx := c.Request.Context()
		current, err := access.dynamic.Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil || current.GetDeletionTimestamp() != nil || string(current.GetUID()) != target.UID || current.GetResourceVersion() != target.ResourceVersion {
			refuseDirectWrite(c, "the approved Pod changed")
			return
		}
		resolver, _, _, err := buildSessionResolver(ctx, &os.session)
		if err != nil {
			refuseDirectWrite(c, "the session grants could not be revalidated")
			return
		}
		decision = resolver.DecideOperation(ctx, operation, target)
		if !decision.Allowed {
			refuseDirectWrite(c, decision.Reason)
			return
		}
	}
	var pod corev1.Pod
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(podObject.Object, &pod); err != nil {
		fail(c, http.StatusInternalServerError, "reading the pod's spec: %s", err.Error())
		return
	}
	container := request.Container
	if container == "" {
		if len(pod.Spec.Containers) != 1 {
			fail(c, http.StatusBadRequest, "the pod has %d containers; name one", len(pod.Spec.Containers))
			return
		}
		container = pod.Spec.Containers[0].Name
	}
	if decision.Constraints != nil && decision.Constraints.Exec != nil {
		if !execContainerAllowed(decision.Constraints.Exec, container) {
			fail(c, http.StatusForbidden, "the exec authorization does not allow container %q", container)
			return
		}
		if !execCommandAllowed(decision.Constraints.Exec, request.Command) {
			fail(c, http.StatusForbidden, "the exec authorization does not allow this command")
			return
		}
		if request.Interactive && !decision.Constraints.Exec.Interactive {
			fail(c, http.StatusForbidden, "the exec authorization does not allow an interactive session")
			return
		}
	}
	timeout := defaultExecTimeout
	limit := maxExecTimeout
	if decision.Constraints != nil && decision.Constraints.Exec != nil && decision.Constraints.Exec.Timeout != nil {
		limit = decision.Constraints.Exec.Timeout.Duration
		if limit <= 0 || limit > maxExecTimeout {
			limit = maxExecTimeout
		}
	}
	if request.TimeoutSeconds > 0 {
		timeout = time.Duration(request.TimeoutSeconds) * time.Second
	}
	if timeout > limit {
		timeout = limit
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
	defer cancel()

	result, err := runPodExec(ctx, access, namespace, name, container, request.Command)
	if err != nil {
		fail(c, http.StatusBadGateway, "exec in pod %q failed: %s", name, err.Error())
		return
	}
	succeed(c, gin.H{
		"namespace": namespace,
		"pod":       name,
		"container": container,
		"command":   request.Command,
		"stdout":    result.Stdout,
		"stderr":    result.Stderr,
		"exitCode":  result.ExitCode,
	})
}

type podExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// runPodExec is isolated so handler tests can observe the exact command and
// container without opening a real SPDY connection.
var runPodExec = func(ctx context.Context, access *memberAccess, namespace, name, container string, command []string) (podExecResult, error) {
	if access.config == nil || access.clientset == nil {
		return podExecResult{}, fmt.Errorf("the member client cannot run exec")
	}
	req := access.clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Namespace(namespace).
		Name(name).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   command,
			Stdin:     false,
			Stdout:    true,
			Stderr:    true,
			TTY:       false,
		}, scheme.ParameterCodec)
	executor, err := remotecommand.NewSPDYExecutor(access.config, http.MethodPost, req.URL())
	if err != nil {
		return podExecResult{}, err
	}
	var stdout, stderr bytes.Buffer
	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{Stdout: &stdout, Stderr: &stderr})
	exitCode := 0
	if err != nil {
		var codeErr *utilexec.CodeExitError
		if errors.As(err, &codeErr) {
			exitCode = codeErr.Code
		} else {
			return podExecResult{}, err
		}
	}
	return podExecResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exitCode}, nil
}

func execContainerAllowed(constraint *appv1.ExecConstraint, container string) bool {
	if constraint == nil || len(constraint.Containers) == 0 {
		return true
	}
	for _, allowed := range constraint.Containers {
		if allowed == container {
			return true
		}
	}
	return false
}

func execCommandAllowed(constraint *appv1.ExecConstraint, command []string) bool {
	if constraint == nil || len(constraint.Commands) == 0 {
		return true
	}
	joined := strings.Join(command, " ")
	for _, allowed := range constraint.Commands {
		if joined == allowed || strings.HasPrefix(joined, allowed+" ") {
			return true
		}
	}
	return false
}
