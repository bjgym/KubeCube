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
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	hotplugv1 "github.com/kubecube-io/kubecube/pkg/apis/hotplug/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// renderRequest is what render_member takes: one member and the values to
// render it with.
//
// The member is addressed as `namespace/kind/name` plus an `apiVersion` in the
// values, because a kind alone does not identify a type. The values are merged
// into the object, so a caller can preview what a proposed change would write
// without applying anything.
type renderRequest struct {
	Member string                 `json:"member"`
	Values map[string]interface{} `json:"values"`
}

// renderMember answers the manifests one member would have with the given values.
//
// It is a read: the object is read with the session's member access (the owner
// on a cluster-grain member, the stored credential on a namespace-grain one),
// the decision is taken against its live labels and annotations, and nothing is
// written. What comes back is a manifest a person could apply, with the fields
// the server manages removed, so the answer is about intent rather than about
// one write.
func renderMember(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	access, ok := agentAccess(c, session)
	if !ok {
		return
	}

	var request renderRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		fail(c, http.StatusBadRequest, "reading the render request: %s", err.Error())
		return
	}

	namespace, kind, name, ok := splitMember(c, request.Member)
	if !ok {
		return
	}
	apiVersion, ok := apiVersionOf(request.Values)
	if !ok {
		fail(c, http.StatusBadRequest, "values.apiVersion is required: a kind alone does not identify a type")
		return
	}

	object, target, _, gvk, ok := readNamedTarget(c, access, apiVersion, namespace, kind, name)
	if !ok {
		return
	}
	if !decide(c, appv1.ToolRenderMember, target) {
		return
	}

	rendered, err := renderOne(object, request.Values)
	if err != nil {
		fail(c, http.StatusInternalServerError, "rendering the %s %q: %s", gvk.Kind, name, err.Error())
		return
	}

	succeed(c, gin.H{
		"manifests": []string{rendered},
		"notes": []string{
			fmt.Sprintf("the %s %q is rendered with the values merged into it and nothing was applied", gvk.Kind, name),
			"server-managed fields (uid, resourceVersion, creationTimestamp, generation, managedFields, status) are removed",
			"the platform's own group and ownership labels are removed, so applying this does not claim the object for a group",
		},
	})
}

// listChartVersions answers which versions of a chart this platform knows about.
//
// KubeCube does not keep a chart repository index: what it installs is a fixed
// bundle, and the versions it records are the installed components, not the
// versions a repository offers. The contract still asks the question, so the
// answer is honest about what this platform can know: no versions, and a note
// saying why, rather than invented ones.
func listChartVersions(c *gin.Context) {
	chart := c.Param("chart")
	if chart == "" {
		fail(c, http.StatusBadRequest, "chart is required")
		return
	}

	client := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	hotplugs := &hotplugv1.HotplugList{}
	if err := client.List(c.Request.Context(), hotplugs); err != nil {
		fail(c, http.StatusInternalServerError, "reading the platform's installed components: %s", err.Error())
		return
	}

	installed := make([]string, 0)
	for _, hotplug := range hotplugs.Items {
		for _, component := range hotplug.Spec.Component {
			if component.Name == chart {
				installed = append(installed, fmt.Sprintf("%s/%s", hotplug.Name, component.Name))
			}
		}
	}
	sort.Strings(installed)

	succeed(c, gin.H{
		"chart":     chart,
		"versions":  []string{},
		"installed": installed,
		"notes": []string{
			"this platform does not keep a chart repository index; the version a repository offers is not something it can answer",
			"installed names the platform components that carry this chart name, if any, and their version is whatever the installed bundle shipped",
		},
	})
}

// splitMember reads `namespace/kind/name`. An apiVersion belongs in the values,
// because a slash inside one would make the position of the other parts
// ambiguous.
func splitMember(c *gin.Context, member string) (string, string, string, bool) {
	parts := strings.Split(member, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		fail(c, http.StatusBadRequest, "member has to be namespace/kind/name, and %q is not", member)
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

func apiVersionOf(values map[string]interface{}) (string, bool) {
	value, ok := values["apiVersion"]
	if !ok {
		return "", false
	}
	apiVersion, ok := value.(string)
	if !ok || apiVersion == "" {
		return "", false
	}
	return apiVersion, true
}

// readNamedTarget resolves a type from an explicit apiVersion and reads the
// object with the session's member access. It is readTarget for routes that
// carry no namespace or kind in the path.
func readNamedTarget(c *gin.Context, access *memberAccess, apiVersion, namespace, kind, name string) (*unstructured.Unstructured, permission.Target, schema.GroupVersionResource, schema.GroupVersionKind, bool) {
	gvk, gvr, err := access.resolve(apiVersion, kind)
	if err != nil {
		fail(c, http.StatusBadRequest, "the object's type cannot be resolved: %s", err.Error())
		return nil, permission.Target{}, schema.GroupVersionResource{}, schema.GroupVersionKind{}, false
	}
	if gvk.Kind == "Secret" {
		attachRefusalTarget(c, gvk, namespace, name)
		fail(c, http.StatusForbidden, "a Secret's contents are never readable by an agent session, in a sandbox or out of one")
		return nil, permission.Target{}, schema.GroupVersionResource{}, schema.GroupVersionKind{}, false
	}

	object, err := access.dynamic.Resource(gvr).Namespace(namespace).Get(c.Request.Context(), name, metav1.GetOptions{})
	if err != nil {
		switch {
		case apierrors.IsNotFound(err):
			fail(c, http.StatusNotFound, "the %s %q was not found in namespace %q of cluster %q", gvk.Kind, name, namespace, access.cluster)
		case apierrors.IsForbidden(err):
			fail(c, http.StatusForbidden, "the session cannot read the %s %q, so the platform cannot read it either", gvk.Kind, name)
		default:
			fail(c, http.StatusInternalServerError, "reading the %s %q: %s", gvk.Kind, name, err.Error())
		}
		return nil, permission.Target{}, schema.GroupVersionResource{}, schema.GroupVersionKind{}, false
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
	return object, target, gvr, gvk, true
}

// renderOne turns a live object into a manifest: the fields the server manages
// are removed because they describe one storage of the object rather than what a
// caller meant, and the platform's own labels are removed because a rendered
// manifest is not a claim of group membership.
func renderOne(object *unstructured.Unstructured, values map[string]interface{}) (string, error) {
	rendered := object.DeepCopy().Object
	sanitizeManifest(rendered)
	mergeValues(rendered, values)
	rendered["apiVersion"] = object.GetAPIVersion()
	rendered["kind"] = object.GetKind()

	document, err := yaml.Marshal(rendered)
	if err != nil {
		return "", err
	}
	return string(document), nil
}

// sanitizeManifest removes the fields a server writes and a manifest should not
// carry, and the platform's own ownership labels.
func sanitizeManifest(object map[string]interface{}) {
	delete(object, "status")
	if metadata, ok := object["metadata"].(map[string]interface{}); ok {
		for _, field := range []string{"uid", "resourceVersion", "generation", "creationTimestamp", "managedFields", "selfLink", "deletionTimestamp", "deletionGracePeriodSeconds"} {
			delete(metadata, field)
		}
		for key, field := range map[string]string{"labels": "labels", "annotations": "annotations"} {
			if set, ok := metadata[field].(map[string]interface{}); ok {
				for name := range set {
					if strings.HasPrefix(name, "kubecube.io/") || strings.HasPrefix(name, "app.kubernetes.io/managed-by") {
						delete(set, name)
					}
				}
				if len(set) == 0 {
					delete(metadata, key)
				}
			}
		}
	}
}

// mergeValues merges the proposed values into the manifest, map by map. A value
// of null removes the field, which is how a caller clears one.
func mergeValues(manifest, values map[string]interface{}) {
	for key, value := range values {
		if key == "apiVersion" {
			continue
		}
		proposed, isMap := value.(map[string]interface{})
		existing, existingIsMap := manifest[key].(map[string]interface{})
		if isMap && existingIsMap {
			mergeValues(existing, proposed)
			continue
		}
		if value == nil {
			delete(manifest, key)
			continue
		}
		manifest[key] = value
	}
}
