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

// Package modification holds the closed catalogue of request-only atomic
// modification tools and the server-generated decision material they produce.
// Nothing here grants a capability: a tool validates one typed operation,
// renders the before/after a person decides on, and builds the single member
// write that the final approver's identity performs.
package modification

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

const (
	// ToolVersion is the schema version of every v1 request tool.
	ToolVersion = "v1"

	// MaxReplicas bounds one scale request.
	MaxReplicas int32 = 10000

	// MaxImageLength bounds one image reference.
	MaxImageLength = 1024

	// RestartAnnotationKey is the server-chosen Pod-template annotation a
	// restart request updates. Its value is the request name, so the value the
	// reviewer sees is the exact value the executor writes.
	RestartAnnotationKey = "kubecube.io/modification-request"
)

var requestTools = []appv1.ToolName{
	appv1.ToolRequestScaleWorkload,
	appv1.ToolRequestSetContainerImage,
	appv1.ToolRequestRestartWorkload,
	appv1.ToolRequestDeleteWorkload,
	appv1.ToolRequestCreateDeployment,
}

// RequestTools returns the closed list of tools a modification request may
// name. It is deliberately small; adding a tool requires code, a description
// template and the same single-write tests as the tools here.
func RequestTools() []appv1.ToolName {
	out := make([]appv1.ToolName, len(requestTools))
	copy(out, requestTools)
	return out
}

// IsRequestTool reports whether a name is in the request-only catalogue.
func IsRequestTool(name appv1.ToolName) bool {
	for _, known := range requestTools {
		if known == name {
			return true
		}
	}
	return false
}

// directTarget is the exact target identity one direct tool accepts. create
// marks an operation that creates the target object itself, so its identity is
// pinned to the namespace UID and absence instead of a live object. generic
// marks a tool that names its own legal GVK on the target instead of one fixed
// kind.
type directTarget struct {
	apiVersion string
	kind       string
	create     bool
	generic    bool
}

func IsHelmWrite(t appv1.ToolName) bool {
	return t == appv1.ToolHelmUpgrade || t == appv1.ToolHelmRollback || t == appv1.ToolHelmUninstall
}
func directTargetOf(tool appv1.ToolName) (directTarget, bool) {
	if IsHelmWrite(tool) {
		return directTarget{apiVersion: "helm.sh/v3", kind: "HelmRelease"}, true
	}
	switch tool {
	case appv1.ToolResourceApply, appv1.ToolResourceDelete:
		return directTarget{generic: true}, true
	case appv1.ToolPodExec:
		return directTarget{apiVersion: "v1", kind: "Pod"}, true
	case appv1.ToolShellExec,
		appv1.ToolFileList,
		appv1.ToolFileRead,
		appv1.ToolFileWrite,
		appv1.ToolBrowserNavigate,
		appv1.ToolBrowserClick,
		appv1.ToolBrowserType,
		appv1.ToolBrowserSnapshot,
		appv1.ToolBrowserScreenshot,
		appv1.ToolBrowserConsole,
		appv1.ToolBrowserNetwork,
		appv1.ToolBrowserEval,
		appv1.ToolBrowserTargets,
		appv1.ToolBrowserSwitch,
		appv1.ToolBrowserDownloads,
		appv1.ToolBrowserCancelDownload,
		appv1.ToolBrowserUpload,
		appv1.ToolProcessStart,
		appv1.ToolProcessStop,
		appv1.ToolEnvReset,
		appv1.ToolEnvDelete,
		appv1.ToolEnvExpose,
		appv1.ToolMiddlewareQuery,
		appv1.ToolMiddlewareResetSeed,
		appv1.ToolMiddlewareMount,
		appv1.ToolName("middleware_create"),
		appv1.ToolName("middleware_attach"),
		appv1.ToolName("middleware_detach"):
		return directTarget{apiVersion: "app.kubecube.io/v1", kind: "AgentEnvironment"}, true
	case appv1.ToolName("env_create"):
		return directTarget{apiVersion: "app.kubecube.io/v1", kind: "AgentEnvironment", create: true}, true
	case appv1.ToolName("app_env_delete"),
		appv1.ToolName("app_env_rebuild"),
		appv1.ToolName("app_env_runtime_start"),
		appv1.ToolName("app_env_runtime_stop"):
		return directTarget{apiVersion: "agentenv.kubecube.io/v1", kind: "ApplicationEnvironment"}, true
	case appv1.ToolName("app_env_create"):
		return directTarget{apiVersion: "agentenv.kubecube.io/v1", kind: "ApplicationEnvironment", create: true}, true
	case appv1.ToolName("project_create"):
		return directTarget{apiVersion: "agentenv.kubecube.io/v1", kind: "ProjectRepo", create: true}, true
	case appv1.ToolName("project_update"), appv1.ToolName("project_delete"):
		return directTarget{apiVersion: "agentenv.kubecube.io/v1", kind: "ProjectRepo"}, true
	case appv1.ToolName("app_create"):
		return directTarget{apiVersion: "agentenv.kubecube.io/v1", kind: "ApplicationBlueprint", create: true}, true
	case appv1.ToolName("app_update"), appv1.ToolName("app_delete"):
		return directTarget{apiVersion: "agentenv.kubecube.io/v1", kind: "ApplicationBlueprint"}, true
	case appv1.ToolName("pipeline_run_cancel"):
		return directTarget{apiVersion: "agentenv.kubecube.io/v1", kind: "PipelineRun"}, true
	default:
		return directTarget{}, false
	}
}

// IsDirectTool reports whether a name is one of the direct operation tools.
// These tools bypass the request-only catalogue and target exactly one v1 Pod,
// one app.kubecube.io/v1 AgentEnvironment, one agentenv.kubecube.io/v1
// ApplicationEnvironment, ProjectRepo, ApplicationBlueprint or PipelineRun, or
// — for resource apply and delete — one named object of its own legal GVK.
func IsDirectTool(tool appv1.ToolName) bool {
	_, ok := directTargetOf(tool)
	return ok
}

// KindsFor returns the workload kinds a tool may target.
func KindsFor(tool appv1.ToolName) ([]string, bool) {
	switch tool {
	case appv1.ToolRequestCreateDeployment:
		return []string{"Deployment"}, true
	case appv1.ToolRequestScaleWorkload:
		return []string{"Deployment", "StatefulSet"}, true
	case appv1.ToolRequestSetContainerImage, appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload:
		return []string{"Deployment", "StatefulSet", "DaemonSet"}, true
	default:
		return nil, false
	}
}

// ValidateTargetRef checks the target fields a caller submits. It does not
// require UID or ResourceVersion yet: those are pinned from the live object by
// the platform before the request is stored.
func ValidateTargetRef(tool appv1.ToolName, target appv1.ModificationTarget) error {
	if !IsRequestTool(tool) {
		return fmt.Errorf("the tool %q is not one of the request-only modification tools", tool)
	}
	kinds, ok := KindsFor(tool)
	if !ok {
		return fmt.Errorf("the tool %q has no target kinds", tool)
	}
	if target.APIVersion != "apps/v1" {
		return fmt.Errorf("the target apiVersion must be apps/v1")
	}
	if target.Namespace == "" || target.Name == "" {
		return fmt.Errorf("the target must name a namespace and an object")
	}
	for _, kind := range kinds {
		if target.Kind == kind {
			return nil
		}
	}
	return fmt.Errorf("the tool %q cannot target kind %q", tool, target.Kind)
}

// ValidateOperation checks the typed arguments and that only the selected
// tool's fields are set. It is the server-side counterpart of the tool schema.
func ValidateOperation(op appv1.ModificationOperation) error {
	if op.Version != ToolVersion {
		return fmt.Errorf("the tool version %q is not supported; this platform serves %q", op.Version, ToolVersion)
	}
	switch op.Tool {
	case appv1.ToolRequestCreateDeployment:
		return validateDeploymentCreate(op)
	case appv1.ToolRequestScaleWorkload:
		if op.Replicas == nil {
			return fmt.Errorf("request_scale_workload needs replicas")
		}
		if *op.Replicas < 0 || *op.Replicas > MaxReplicas {
			return fmt.Errorf("replicas must be between 0 and %d", MaxReplicas)
		}
		if op.Container != "" || op.Image != "" {
			return fmt.Errorf("request_scale_workload takes only replicas")
		}
	case appv1.ToolRequestSetContainerImage:
		if op.Replicas != nil {
			return fmt.Errorf("request_set_container_image does not take replicas")
		}
		if strings.TrimSpace(op.Container) == "" || op.Container != strings.TrimSpace(op.Container) {
			return fmt.Errorf("request_set_container_image needs a container name")
		}
		if op.Image == "" || len(op.Image) > MaxImageLength || strings.ContainsAny(op.Image, " \t\r\n") {
			return fmt.Errorf("request_set_container_image needs a valid image reference")
		}
	case appv1.ToolRequestRestartWorkload, appv1.ToolRequestDeleteWorkload:
		if op.Replicas != nil || op.Container != "" || op.Image != "" {
			return fmt.Errorf("%s takes no arguments", op.Tool)
		}
	default:
		return fmt.Errorf("the tool %q is not one of the request-only modification tools", op.Tool)
	}
	return nil
}

// ValidateStored binds a change to one observed object. A create instead binds
// an absent name to its namespace UID, so namespace replacement invalidates it.
func ValidateStored(target appv1.ModificationTarget, op appv1.ModificationOperation, requestName string) error {
	if target.Cluster == "" || target.UID == "" || target.ResourceVersion == "" {
		return fmt.Errorf("the target must carry cluster, UID and resourceVersion")
	}
	if IsDirectTool(op.Tool) {
		return validateDirectOperation(target, op)
	}
	if err := ValidateTargetRef(op.Tool, target); err != nil {
		return err
	}
	if err := ValidateOperation(op); err != nil {
		return err
	}
	if op.Tool == appv1.ToolRequestCreateDeployment {
		return validateCreationPin(target)
	}
	if strings.HasPrefix(target.UID, CreationNamespacePrefix) || target.ResourceVersion == CreationResourceVersion {
		return fmt.Errorf("only a create request may target an absent object")
	}
	if requestName == "" && op.Tool == appv1.ToolRequestRestartWorkload {
		return fmt.Errorf("a restart request needs its request name for the annotation value")
	}
	return nil
}

// validateDirectOperation checks a direct operation's own exact target scope.
// Pod exec may only target v1 Pods. Runtime environment, process, env and
// middleware tools target app.kubecube.io/v1 AgentEnvironments; app environment
// lifecycle tools target agentenv.kubecube.io/v1 ApplicationEnvironments,
// project tools target ProjectRepos, application tools target
// ApplicationBlueprints and the pipeline cancel tool targets a PipelineRun. A
// tool that creates its target object must pin the namespace UID and an absent
// name; every other direct tool must target a live object.
func validateDirectOperation(target appv1.ModificationTarget, op appv1.ModificationOperation) error {
	targetSpec, ok := directTargetOf(op.Tool)
	if !ok {
		return fmt.Errorf("the tool %q is not a direct modification tool", op.Tool)
	}
	if op.Version != ToolVersion {
		return fmt.Errorf("the tool version %q is not supported; this platform serves %q", op.Version, ToolVersion)
	}
	if target.Namespace == "" || target.Name == "" {
		return fmt.Errorf("the target must name a namespace and an object")
	}
	if op.Replicas != nil || op.Container != "" || op.Image != "" {
		return fmt.Errorf("%s takes no replicas, container or image", op.Tool)
	}
	if targetSpec.generic {
		return validateGenericTarget(target, op.Tool)
	}
	if target.APIVersion != targetSpec.apiVersion || target.Kind != targetSpec.kind {
		return fmt.Errorf("the tool %q must target %s %s, not %s %s", op.Tool, targetSpec.apiVersion, targetSpec.kind, target.APIVersion, target.Kind)
	}
	if targetSpec.create {
		return validateCreationPin(target)
	}
	if strings.HasPrefix(target.UID, CreationNamespacePrefix) || target.ResourceVersion == CreationResourceVersion {
		return fmt.Errorf("a direct operation cannot target an absent object")
	}
	return nil
}

// validateGenericTarget checks the GVK a resource apply or delete names itself.
// The target must be one named, namespaced object of a legal GVK; a Secret is
// never an agent write, and only an apply may name an absent object.
func validateGenericTarget(target appv1.ModificationTarget, tool appv1.ToolName) error {
	gv, err := schema.ParseGroupVersion(target.APIVersion)
	if err != nil {
		return fmt.Errorf("the target apiVersion %q is not a valid group/version", target.APIVersion)
	}
	if gv.Version == "" {
		return fmt.Errorf("the target apiVersion must name a version")
	}
	// A kind name is a single qualified word; a path-like value such as
	// "foo/Bar" is never a kind.
	if target.Kind == "" || strings.Contains(target.Kind, "/") || len(validation.IsQualifiedName(target.Kind)) != 0 {
		return fmt.Errorf("the target kind %q is not a legal kind name", target.Kind)
	}
	if target.Kind == "Secret" {
		return fmt.Errorf("a Secret is never writable through the agent surface")
	}
	absent := strings.HasPrefix(target.UID, CreationNamespacePrefix) || target.ResourceVersion == CreationResourceVersion
	if !absent {
		return nil
	}
	// Only an apply may name an absent object, and it pins the namespace UID
	// and an absent name; a delete never does.
	if tool == appv1.ToolResourceDelete {
		return fmt.Errorf("a delete cannot target an absent object")
	}
	return validateCreationPin(target)
}

// ResourceForKind returns the apps/v1 resource for a target kind.
func ResourceForKind(kind string) (schema.GroupVersionResource, error) {
	switch kind {
	case "Deployment":
		return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, nil
	case "StatefulSet":
		return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, nil
	case "DaemonSet":
		return schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, nil
	default:
		return schema.GroupVersionResource{}, fmt.Errorf("kind %q is not an allowed modification target", kind)
	}
}

// RBACAction returns the one member verb and resource an operation needs.
// Scale, image and restart are all single JSON-patch writes on the base object;
// delete is a conditional delete.
func RBACAction(tool appv1.ToolName, kind string) (verb, resource string, subresource string, err error) {
	gvr, err := ResourceForKind(kind)
	if err != nil {
		return "", "", "", err
	}
	switch tool {
	case appv1.ToolRequestCreateDeployment:
		if kind != "Deployment" {
			return "", "", "", fmt.Errorf("only a Deployment may be created")
		}
		return "create", gvr.Resource, "", nil
	case appv1.ToolRequestScaleWorkload, appv1.ToolRequestSetContainerImage, appv1.ToolRequestRestartWorkload:
		return "patch", gvr.Resource, "", nil
	case appv1.ToolRequestDeleteWorkload:
		return "delete", gvr.Resource, "", nil
	default:
		return "", "", "", fmt.Errorf("the tool %q is not a modification tool", tool)
	}
}

// BuildPreview reads the live object's values and produces the server-owned
// decision basis. The result never includes Secret content and never trusts
// caller-authored prose.
func BuildPreview(tool appv1.ToolName, op appv1.ModificationOperation, target appv1.ModificationTarget, object *unstructured.Unstructured, requestName string) (appv1.ModificationPreview, error) {
	if tool != op.Tool {
		return appv1.ModificationPreview{}, fmt.Errorf("the preview tool does not match the operation")
	}
	if tool == appv1.ToolRequestCreateDeployment {
		if err := checkCreateObject(op, target, object); err != nil {
			return appv1.ModificationPreview{}, err
		}
		return deploymentCreatePreview(op, target), nil
	}
	if err := ValidateTargetRef(tool, target); err != nil {
		return appv1.ModificationPreview{}, err
	}
	if err := ValidateOperation(op); err != nil {
		return appv1.ModificationPreview{}, err
	}
	if object == nil || object.Object == nil {
		return appv1.ModificationPreview{}, fmt.Errorf("the target object was not read")
	}
	if target.UID != "" && string(object.GetUID()) != target.UID {
		return appv1.ModificationPreview{}, fmt.Errorf("target UID changed")
	}
	if target.ResourceVersion != "" && object.GetResourceVersion() != target.ResourceVersion {
		return appv1.ModificationPreview{}, fmt.Errorf("target resourceVersion changed")
	}

	switch op.Tool {
	case appv1.ToolRequestScaleWorkload:
		current, err := replicasOf(object)
		if err != nil {
			return appv1.ModificationPreview{}, err
		}
		desired := *op.Replicas
		if current == int64(desired) {
			return appv1.ModificationPreview{}, fmt.Errorf("the workload already has %d replicas", current)
		}
		delta := int64(desired) - current
		impact := fmt.Sprintf("预计减少 %d 个 Pod", -delta)
		if delta > 0 {
			impact = fmt.Sprintf("预计新增 %d 个 Pod", delta)
		}
		return appv1.ModificationPreview{
			Summary: fmt.Sprintf("将 %s/%s %s 的副本数从 %d 调整为 %d", target.Namespace, target.Kind, target.Name, current, desired),
			Changes: []appv1.ModificationFieldChange{{
				Field: "spec.replicas", From: strconv.FormatInt(current, 10), To: strconv.FormatInt(int64(desired), 10),
			}},
			Impact: impact,
		}, nil

	case appv1.ToolRequestSetContainerImage:
		idx, oldImage, err := findContainer(object, op.Container)
		if err != nil {
			return appv1.ModificationPreview{}, err
		}
		if oldImage == op.Image {
			return appv1.ModificationPreview{}, fmt.Errorf("container %q already uses image %q", op.Container, op.Image)
		}
		return appv1.ModificationPreview{
			Summary: fmt.Sprintf("将 %s/%s %s 的容器 %s 镜像从 %s 更换为 %s", target.Namespace, target.Kind, target.Name, op.Container, oldImage, op.Image),
			Changes: []appv1.ModificationFieldChange{{
				Field: fmt.Sprintf("spec.template.spec.containers[%d].image", idx), From: oldImage, To: op.Image,
			}},
			Impact: "将触发工作负载滚动更新",
		}, nil

	case appv1.ToolRequestRestartWorkload:
		old, err := annotationOf(object, RestartAnnotationKey)
		if err != nil {
			return appv1.ModificationPreview{}, err
		}
		return appv1.ModificationPreview{
			Summary: fmt.Sprintf("重启 %s/%s %s", target.Namespace, target.Kind, target.Name),
			Changes: []appv1.ModificationFieldChange{{
				Field: fmt.Sprintf("spec.template.metadata.annotations[%s]", RestartAnnotationKey), From: old, To: requestName,
			}},
			Impact: "将更新 Pod 模板注解并触发滚动更新",
		}, nil

	case appv1.ToolRequestDeleteWorkload:
		return appv1.ModificationPreview{
			Summary: fmt.Sprintf("删除 %s/%s %s", target.Namespace, target.Kind, target.Name),
			Impact:  "对象将被删除，其依赖对象由 Kubernetes 回收",
		}, nil
	}
	return appv1.ModificationPreview{}, fmt.Errorf("the tool %q is not a modification tool", op.Tool)
}

// BuildPatch returns the single JSON patch an executor applies for a
// non-delete operation. The patch tests the pinned UID and resourceVersion and
// the old fields the preview was generated from; it never reads client YAML.
func BuildPatch(tool appv1.ToolName, op appv1.ModificationOperation, target appv1.ModificationTarget, object *unstructured.Unstructured, requestName string) ([]byte, error) {
	if err := ValidateStored(target, op, requestName); err != nil {
		return nil, err
	}
	if object == nil || object.Object == nil {
		return nil, fmt.Errorf("the target object was not read")
	}
	if string(object.GetUID()) != target.UID || object.GetResourceVersion() != target.ResourceVersion {
		return nil, fmt.Errorf("target changed")
	}

	ops := make([]map[string]interface{}, 0, 8)
	ops = append(ops,
		map[string]interface{}{"op": "test", "path": "/metadata/uid", "value": target.UID},
		map[string]interface{}{"op": "test", "path": "/metadata/resourceVersion", "value": target.ResourceVersion},
	)

	switch op.Tool {
	case appv1.ToolRequestScaleWorkload:
		current, err := replicasOf(object)
		if err != nil {
			return nil, err
		}
		if _, found, err := unstructured.NestedFieldNoCopy(object.Object, "spec", "replicas"); err != nil {
			return nil, err
		} else if found {
			ops = append(ops, map[string]interface{}{"op": "test", "path": "/spec/replicas", "value": current})
		}
		ops = append(ops, map[string]interface{}{"op": "add", "path": "/spec/replicas", "value": *op.Replicas})

	case appv1.ToolRequestSetContainerImage:
		idx, oldImage, err := findContainer(object, op.Container)
		if err != nil {
			return nil, err
		}
		base := fmt.Sprintf("/spec/template/spec/containers/%d", idx)
		ops = append(ops,
			map[string]interface{}{"op": "test", "path": base + "/name", "value": op.Container},
			map[string]interface{}{"op": "test", "path": base + "/image", "value": oldImage},
			map[string]interface{}{"op": "replace", "path": base + "/image", "value": op.Image},
		)

	case appv1.ToolRequestRestartWorkload:
		if !validAnnotationKey(RestartAnnotationKey) {
			return nil, fmt.Errorf("the restart annotation key is not valid")
		}
		template, found, err := unstructured.NestedMap(object.Object, "spec", "template")
		if err != nil || !found {
			return nil, fmt.Errorf("the workload has no pod template")
		}
		meta, metaFound, _ := unstructured.NestedMap(template, "metadata")
		annotations, annotationsFound, _ := unstructured.NestedMap(template, "metadata", "annotations")
		if metaFound && annotationsFound {
			if _, ok := annotations[RestartAnnotationKey]; ok {
				old, _ := annotations[RestartAnnotationKey].(string)
				ops = append(ops, map[string]interface{}{
					"op": "test", "path": "/spec/template/metadata/annotations/" + escapePointer(RestartAnnotationKey), "value": old,
				})
			}
			ops = append(ops, map[string]interface{}{
				"op": "add", "path": "/spec/template/metadata/annotations/" + escapePointer(RestartAnnotationKey), "value": requestName,
			})
		} else if metaFound {
			_ = meta
			ops = append(ops, map[string]interface{}{
				"op": "add", "path": "/spec/template/metadata/annotations", "value": map[string]interface{}{RestartAnnotationKey: requestName},
			})
		} else {
			ops = append(ops, map[string]interface{}{
				"op": "add", "path": "/spec/template/metadata", "value": map[string]interface{}{
					"annotations": map[string]interface{}{RestartAnnotationKey: requestName},
				},
			})
		}

	default:
		return nil, fmt.Errorf("the tool %q is not a JSON-patch modification tool", op.Tool)
	}

	patch, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	return patch, nil
}

// DeletePreconditions returns the UID/resourceVersion pair a delete must test.
func DeletePreconditions(target appv1.ModificationTarget) (*metav1.Preconditions, *metav1.DeletionPropagation) {
	uid := types.UID(target.UID)
	rv := target.ResourceVersion
	propagation := metav1.DeletePropagationBackground
	return &metav1.Preconditions{UID: &uid, ResourceVersion: &rv}, &propagation
}

func replicasOf(object *unstructured.Unstructured) (int64, error) {
	value, found, err := unstructured.NestedInt64(object.Object, "spec", "replicas")
	if err != nil {
		return 0, fmt.Errorf("reading spec.replicas: %w", err)
	}
	if !found {
		return 1, nil
	}
	return value, nil
}

func findContainer(object *unstructured.Unstructured, name string) (int, string, error) {
	containers, found, err := unstructured.NestedSlice(object.Object, "spec", "template", "spec", "containers")
	if err != nil {
		return 0, "", fmt.Errorf("reading pod template containers: %w", err)
	}
	if !found {
		return 0, "", fmt.Errorf("the workload has no containers")
	}
	match := -1
	image := ""
	for i := range containers {
		container, ok := containers[i].(map[string]interface{})
		if !ok {
			continue
		}
		if cname, _ := container["name"].(string); cname == name {
			if match >= 0 {
				return 0, "", fmt.Errorf("container %q appears more than once", name)
			}
			match = i
			image, _ = container["image"].(string)
		}
	}
	if match < 0 {
		return 0, "", fmt.Errorf("container %q is not in the pod template", name)
	}
	if image == "" {
		return 0, "", fmt.Errorf("container %q has no current image", name)
	}
	return match, image, nil
}

func annotationOf(object *unstructured.Unstructured, key string) (string, error) {
	value, found, err := unstructured.NestedString(object.Object, "spec", "template", "metadata", "annotations", key)
	if err != nil {
		return "", fmt.Errorf("reading pod template annotation %q: %w", key, err)
	}
	if !found {
		return "", nil
	}
	return value, nil
}

func validAnnotationKey(key string) bool {
	if key == "" || len(key) > 253 {
		return false
	}
	parts := strings.SplitN(key, "/", 2)
	if len(parts) == 2 && (parts[0] == "" || parts[1] == "") {
		return false
	}
	return true
}

func escapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// HelmImpactTarget decodes the server-generated per-object authorization list.
func HelmImpactTarget(release appv1.ModificationTarget, c appv1.ModificationFieldChange) (appv1.ModificationTarget, error) {
	kind, name, ok := strings.Cut(c.Field, "/")
	_, err := schema.ParseGroupVersion(c.From)
	switch appv1.ApprovalOperation(c.To) {
	case appv1.ApprovalOperationCreate, appv1.ApprovalOperationUpdate, appv1.ApprovalOperationDelete, appv1.ApprovalOperationScale, appv1.ApprovalOperationSetImage, appv1.ApprovalOperationRestart:
	default:
		ok = false
	}
	if !ok || kind == "" || len(validation.IsDNS1123Subdomain(name)) != 0 || err != nil || c.From == "" {
		return appv1.ModificationTarget{}, fmt.Errorf("invalid Helm resource or action")
	}
	return appv1.ModificationTarget{Cluster: release.Cluster, Namespace: release.Namespace, APIVersion: c.From, Kind: kind, Name: name}, nil
}
