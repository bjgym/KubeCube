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
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/permission"
	auditutils "github.com/kubecube-io/kubecube/pkg/utils/audit"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/kinds"
)

// AddHelmApisTo registers the Helm read and change-submission tools. Like the
// rest of the agent surface it expects the session authentication middleware to
// have run; every handler still refuses a request without a session.
func AddHelmApisTo(group *gin.RouterGroup) {
	r := group.Group(agenthelm.HelmRelativePrefix)
	r.GET("/releases", listHelmReleases)
	r.GET("/releases/:name", getHelmRelease)
	r.GET("/releases/:name/history", getHelmReleaseHistory)
	r.GET("/releases/:name/values", getHelmReleaseValues)
	r.GET("/releases/:name/manifests", getHelmReleaseManifests)
	r.POST("/releases/:name/render", renderHelmRelease)
	r.POST("/releases/:name/diff", diffHelmRelease)
	r.POST("/releases/:name/changes/:operation", submitHelmChange)
}

// HelmSessionOf resolves the session, its group and the group's explicit Helm
// bindings. The tool check and the live-session check are repeated here: the
// MCP surface is replaceable, and the platform is the boundary.
func helmSessionOf(c *gin.Context, tool string) (appv1.AgentSession, *appv1.ResourceGroup, []agenthelm.ReleaseBinding, bool) {
	session, ok := requireAgentSession(c)
	if !ok {
		return appv1.AgentSession{}, nil, nil, false
	}
	if !helmToolListed(session, tool) {
		fail(c, http.StatusForbidden, "the session was not granted the Helm tool %s", tool)
		return appv1.AgentSession{}, nil, nil, false
	}
	if len(session.Spec.Capabilities) > 0 && !helmCapabilityListed(session) {
		fail(c, http.StatusForbidden, "the session does not carry the helm capability")
		return appv1.AgentSession{}, nil, nil, false
	}
	if err := helmSessionStateOf(session).Validate(time.Now()); err != nil {
		fail(c, http.StatusUnauthorized, "%s", err.Error())
		return appv1.AgentSession{}, nil, nil, false
	}

	group, err := GroupOfSession(c.Request.Context(), &session)
	if err != nil {
		fail(c, http.StatusNotFound, "the session's group cannot be read: %s", err.Error())
		return appv1.AgentSession{}, nil, nil, false
	}
	bindings, err := helmBindingsOfGroup(group)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return appv1.AgentSession{}, nil, nil, false
	}
	helmSetAudit(c, session, group, tool, "", "", "")
	return session, group, bindings, true
}

func helmCapabilityListed(session appv1.AgentSession) bool {
	for _, capability := range session.Spec.Capabilities {
		if capability == appv1.SessionCapabilityHelm {
			return true
		}
	}
	return false
}

// helmSessionAllowsRelease applies the session's selection to a whole
// release. A release is one change unit, so a session that selected only part
// of its object set cannot read or change the release: showing the other
// objects through its values or manifests would be the boundary bypass.
func helmSessionAllowsRelease(session appv1.AgentSession, release *agenthelm.Release) bool {
	selection := session.Spec.Selection
	if selection == nil || selection.Mode == "" || selection.Mode == appv1.SessionSelectionModeAll || selection.Mode == "Inherit" {
		return true
	}
	selected := make(map[string]string, len(selection.Resources))
	for _, resource := range selection.Resources {
		selected[agenthelm.ResourceRef{
			APIVersion: resource.APIVersion,
			Kind:       resource.Kind,
			Namespace:  resource.Namespace,
			Name:       resource.Name,
		}.Key()] = resource.UID
	}
	objects := make([]map[string]interface{}, 0, len(release.Objects)+len(release.Hooks))
	refs := make([]agenthelm.ResourceRef, 0, len(release.Objects)+len(release.Hooks))
	for _, object := range release.Objects {
		objects = append(objects, object.Object)
		refs = append(refs, object.Ref)
	}
	for _, hook := range release.Hooks {
		objects = append(objects, hook.Object)
		refs = append(refs, hook.Ref)
	}
	if len(refs) == 0 {
		return false
	}
	switch selection.Mode {
	case appv1.SessionSelectionModeExplicit:
		for _, ref := range refs {
			uid, ok := selected[ref.Key()]
			if !ok {
				return false
			}
			if uid != "" && ref.UID != "" && uid != ref.UID {
				return false
			}
		}
		return true
	case appv1.SessionSelectionModeDynamic:
		if len(selection.Kinds) == 0 && len(selection.MatchLabels) == 0 {
			return false
		}
		for i, ref := range refs {
			if len(selection.Kinds) > 0 && !helmKindSelected(ref, selection.Kinds) {
				return false
			}
			if len(selection.MatchLabels) > 0 && !helmLabelsMatch(objects[i], selection.MatchLabels) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func helmKindSelected(ref agenthelm.ResourceRef, allowed []string) bool {
	gk := ref.GroupKind()
	for _, value := range allowed {
		if kinds.Parse(value) == gk {
			return true
		}
	}
	return false
}

func helmLabelsMatch(object map[string]interface{}, required map[string]string) bool {
	metadata, _ := object["metadata"].(map[string]interface{})
	labels, _ := metadata["labels"].(map[string]interface{})
	for key, want := range required {
		got, _ := labels[key].(string)
		if got != want {
			return false
		}
	}
	return true
}

func helmToolListed(session appv1.AgentSession, tool string) bool {
	for _, granted := range session.Spec.Tools {
		if string(granted) == tool {
			return true
		}
	}
	return false
}

func helmSessionStateOf(session appv1.AgentSession) agenthelm.SessionState {
	var expires time.Time
	if session.Status.ExpiresAt != nil {
		expires = session.Status.ExpiresAt.Time
	}
	return agenthelm.SessionState{
		UID:             string(session.UID),
		Owner:           session.Spec.Owner.User,
		Phase:           string(session.Status.Phase),
		ExpiresAt:       expires,
		TokenJTI:        session.Status.TokenJTI,
		CurrentTokenJTI: session.Status.TokenJTI,
	}
}

// helmBindingsOfGroup converts the API's stored bindings to the review
// package's boundary type. A binding outside the group's cluster or namespace
// is refused rather than ignored: a group with a malformed association has a
// boundary the platform cannot state.
func helmBindingsOfGroup(group *appv1.ResourceGroup) ([]agenthelm.ReleaseBinding, error) {
	namespace, err := helmGroupNamespace(group)
	if err != nil {
		return nil, err
	}
	out := make([]agenthelm.ReleaseBinding, 0, len(group.Spec.HelmBindings))
	seen := make(map[string]bool, len(group.Spec.HelmBindings))
	for i, binding := range group.Spec.HelmBindings {
		key := binding.Cluster + "\x00" + binding.Namespace + "\x00" + binding.Name
		if seen[key] {
			return nil, fmt.Errorf("the group binds the Helm release %s/%s more than once", binding.Namespace, binding.Name)
		}
		seen[key] = true
		if binding.Cluster != group.Spec.Cluster {
			return nil, fmt.Errorf("Helm binding %d is in cluster %q, and the group is in %q", i, binding.Cluster, group.Spec.Cluster)
		}
		if binding.Namespace != namespace {
			return nil, fmt.Errorf("Helm binding %d is in namespace %q, and the group is in %q", i, binding.Namespace, namespace)
		}
		converted := agenthelm.ReleaseBinding{
			Cluster:      binding.Cluster,
			Namespace:    binding.Namespace,
			Name:         binding.Name,
			ReleaseUID:   binding.UID,
			Version:      binding.Revision,
			ChartVersion: binding.ChartVersion,
			Resources:    make([]agenthelm.ResourceRef, 0, len(binding.Resources)),
		}
		for _, resource := range binding.Resources {
			converted.Resources = append(converted.Resources, agenthelm.ResourceRef{
				APIVersion: resource.APIVersion,
				Kind:       resource.Kind,
				Namespace:  resource.Namespace,
				Name:       resource.Name,
				UID:        resource.UID,
			})
		}
		if err := converted.Validate(); err != nil {
			return nil, err
		}
		out = append(out, converted)
	}
	return out, nil
}

func helmGroupNamespace(group *appv1.ResourceGroup) (string, error) {
	namespace, err := agentgrain.TargetNamespaceOfGroup(group)
	if err != nil {
		return "", err
	}
	return namespace, nil
}

func helmLoaderOf(cluster, namespace string) (agenthelm.Loader, error) {
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		return agenthelm.Loader{}, fmt.Errorf("the cluster %q has no client for reading Helm releases", cluster)
	}
	return agenthelm.Loader{
		Secrets:       cli.ClientSet().CoreV1().Secrets(namespace),
		ClusterScoped: helmClusterScoped(cluster),
	}, nil
}

func helmClusterScoped(cluster string) func(schema.GroupKind) bool {
	cli := clients.Interface().Kubernetes(cluster)
	if cli == nil {
		return nil
	}
	mapper := cli.RESTMapper()
	if mapper == nil {
		return nil
	}
	return func(gk schema.GroupKind) bool {
		mappings, err := mapper.RESTMappings(gk)
		if err != nil || len(mappings) == 0 {
			// An unknown kind is treated as cluster-scoped so its scope is
			// never guessed wider than the group's namespace.
			return true
		}
		return mappings[0].Scope.Name() == meta.RESTScopeNameRoot
	}
}

func helmPolicyOf(group *appv1.ResourceGroup, binding agenthelm.ReleaseBinding, session appv1.AgentSession) agenthelm.Policy {
	kindPolicy := permission.KindPolicyOf(group.Spec.Scope)
	policy := agenthelm.Policy{
		Cluster:        group.Spec.Cluster,
		Namespace:      binding.Namespace,
		AllowedKinds:   kindPolicy.Allowed,
		DeniedKinds:    kindPolicy.Denied,
		ProtectedKinds: agenthelm.PlatformProtectedKinds(),
	}
	if session.Spec.Selection != nil && session.Spec.Selection.Mode == appv1.SessionSelectionModeExplicit {
		for _, resource := range session.Spec.Selection.Resources {
			policy.AllowedResources = append(policy.AllowedResources, agenthelm.ResourceRef{
				APIVersion: resource.APIVersion,
				Kind:       resource.Kind,
				Namespace:  resource.Namespace,
				Name:       resource.Name,
				UID:        resource.UID,
			})
		}
	}
	return policy
}

func helmReleaseInScope(group *appv1.ResourceGroup, session appv1.AgentSession, binding agenthelm.ReleaseBinding, release *agenthelm.Release) error {
	policy := helmPolicyOf(group, binding, session)
	for _, ref := range release.AllResourceRefs() {
		if err := policy.Check(ref); err != nil {
			return err
		}
	}
	return nil
}

// helmReleaseOf reads the one bound release named in the request. A release
// that is not bound, cannot be read, or no longer matches the binding is
// refused; the message never includes release values or manifests.
func helmReleaseOf(c *gin.Context, session appv1.AgentSession, group *appv1.ResourceGroup, bindings []agenthelm.ReleaseBinding, name string) (agenthelm.ReleaseBinding, *agenthelm.Release, agenthelm.Loader, bool) {
	namespace, err := helmGroupNamespace(group)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return agenthelm.ReleaseBinding{}, nil, agenthelm.Loader{}, false
	}
	binding, ok := agenthelm.BindingOf(bindings, group.Spec.Cluster, namespace, name)
	if !ok {
		fail(c, http.StatusNotFound, "the Helm release %q is not explicitly bound to this group", name)
		return agenthelm.ReleaseBinding{}, nil, agenthelm.Loader{}, false
	}
	loader, err := helmLoaderOf(binding.Cluster, binding.Namespace)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return agenthelm.ReleaseBinding{}, nil, agenthelm.Loader{}, false
	}
	release, err := loader.Get(c.Request.Context(), name, 0)
	if err != nil {
		if errors.Is(err, agenthelm.ErrReleaseNotFound) {
			fail(c, http.StatusNotFound, "the Helm release %q was not found", name)
		} else {
			fail(c, http.StatusInternalServerError, "reading the Helm release %q: %s", name, err.Error())
		}
		return agenthelm.ReleaseBinding{}, nil, agenthelm.Loader{}, false
	}
	if err := binding.VerifyRelease(release); err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return agenthelm.ReleaseBinding{}, nil, agenthelm.Loader{}, false
	}
	if err := helmReleaseInScope(group, session, binding, release); err != nil {
		fail(c, http.StatusForbidden, "%s", err.Error())
		return agenthelm.ReleaseBinding{}, nil, agenthelm.Loader{}, false
	}
	if !helmSessionAllowsRelease(session, release) {
		fail(c, http.StatusNotFound, "the Helm release %q is outside this session's explicit selection", name)
		return agenthelm.ReleaseBinding{}, nil, agenthelm.Loader{}, false
	}
	return binding, release, loader, true
}

func listHelmReleases(c *gin.Context) {
	session, group, bindings, ok := helmSessionOf(c, agenthelm.ToolListReleases)
	if !ok {
		return
	}
	namespace, err := helmGroupNamespace(group)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	loader, err := helmLoaderOf(group.Spec.Cluster, namespace)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	ordered := agenthelm.BindingsFor(bindings, group.Spec.Cluster, namespace)
	releases := make([]agenthelm.ReleaseSummary, 0, len(ordered))
	refused := make([]map[string]interface{}, 0)
	for _, binding := range ordered {
		release, getErr := loader.Get(c.Request.Context(), binding.Name, 0)
		if getErr != nil {
			refused = append(refused, gin.H{"release": binding.Name, "reason": "the bound release cannot be read"})
			continue
		}
		if verifyErr := binding.VerifyRelease(release); verifyErr != nil {
			refused = append(refused, gin.H{"release": binding.Name, "reason": verifyErr.Error()})
			continue
		}
		if scopeErr := helmReleaseInScope(group, session, binding, release); scopeErr != nil {
			refused = append(refused, gin.H{"release": binding.Name, "reason": scopeErr.Error()})
			continue
		}
		if !helmSessionAllowsRelease(session, release) {
			continue
		}
		releases = append(releases, agenthelm.SummaryOf(release))
	}
	helmSetAudit(c, session, group, agenthelm.ToolListReleases, "allow", "listed", "")
	succeed(c, gin.H{"releases": releases, "refused": refused})
}

func getHelmRelease(c *gin.Context) {
	session, group, bindings, ok := helmSessionOf(c, agenthelm.ToolGetRelease)
	if !ok {
		return
	}
	_, release, _, ok := helmReleaseOf(c, session, group, bindings, c.Param("name"))
	if !ok {
		return
	}
	helmSetReleaseAudit(c, session, group, agenthelm.ToolGetRelease, "allow", "read", release)
	succeed(c, agenthelm.SummaryOf(release))
}

func getHelmReleaseHistory(c *gin.Context) {
	session, group, bindings, ok := helmSessionOf(c, agenthelm.ToolReleaseHistory)
	if !ok {
		return
	}
	binding, release, loader, ok := helmReleaseOf(c, session, group, bindings, c.Param("name"))
	if !ok {
		return
	}
	history, err := loader.History(c.Request.Context(), binding.Name)
	if err != nil {
		if errors.Is(err, agenthelm.ErrReleaseNotFound) {
			fail(c, http.StatusNotFound, "the Helm release %q has no history", binding.Name)
		} else {
			fail(c, http.StatusInternalServerError, "reading the Helm release history: %s", err.Error())
		}
		return
	}
	helmSetReleaseAudit(c, session, group, agenthelm.ToolReleaseHistory, "allow", "history", release)
	succeed(c, gin.H{"name": binding.Name, "history": history})
}

func getHelmReleaseValues(c *gin.Context) {
	session, group, bindings, ok := helmSessionOf(c, agenthelm.ToolReleaseValues)
	if !ok {
		return
	}
	_, release, _, ok := helmReleaseOf(c, session, group, bindings, c.Param("name"))
	if !ok {
		return
	}
	helmSetReleaseAudit(c, session, group, agenthelm.ToolReleaseValues, "allow", "redacted-values", release)
	succeed(c, gin.H{
		"name":      release.Name,
		"namespace": release.Namespace,
		"version":   release.Version,
		"values":    agenthelm.RedactValues(release.Config),
	})
}

func getHelmReleaseManifests(c *gin.Context) {
	session, group, bindings, ok := helmSessionOf(c, agenthelm.ToolGetRelease)
	if !ok {
		return
	}
	_, release, _, ok := helmReleaseOf(c, session, group, bindings, c.Param("name"))
	if !ok {
		return
	}
	redacted := agenthelm.RedactRelease(release)
	helmSetReleaseAudit(c, session, group, agenthelm.ToolGetRelease, "allow", "redacted-manifests", release)
	succeed(c, gin.H{
		"name":      redacted.Name,
		"namespace": redacted.Namespace,
		"version":   redacted.Version,
		"objects":   redacted.Objects,
		"hooks":     redacted.Hooks,
	})
}

type helmRenderBody struct {
	Values   map[string]interface{} `json:"values"`
	Revision int                    `json:"revision"`
}

func renderHelmRelease(c *gin.Context) {
	session, group, bindings, ok := helmSessionOf(c, agenthelm.ToolRenderRelease)
	if !ok {
		return
	}
	binding, current, _, ok := helmReleaseOf(c, session, group, bindings, c.Param("name"))
	if !ok {
		return
	}
	var body helmRenderBody
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the render request could not be read: %s", err.Error())
		return
	}
	target, err := agenthelm.Render(current, body.Values)
	if err != nil {
		fail(c, http.StatusBadRequest, "the Helm release %q could not be rendered with the proposed values", current.Name)
		return
	}
	if !helmSessionAllowsRelease(session, target) {
		fail(c, http.StatusForbidden, "the rendered release is outside this session's selection")
		return
	}
	plan, err := agenthelm.PlanChange(agenthelm.OperationUpgrade, binding, current, target)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	review := agenthelm.ReviewChange(agenthelm.ReviewInput{
		Operation: agenthelm.OperationUpgrade,
		Binding:   binding,
		Policy:    helmPolicyOf(group, binding, session),
		Bindings:  bindings,
		Current:   current,
		Target:    target,
		Session:   helmSessionStatePtr(session),
	})
	helmSetAuditPlan(c, session, group, agenthelm.ToolRenderRelease, "allow", "rendered", plan, review.Findings)
	if !review.Allowed {
		fail(c, http.StatusForbidden, "%s", review.Refusal().Error())
		return
	}
	redacted := agenthelm.RedactRelease(target)
	succeed(c, gin.H{
		"baseRevision": current.Version,
		"release":      agenthelm.SummaryOf(target),
		"plan":         plan,
		"findings":     review.Findings,
		"objects":      redacted.Objects,
		"hooks":        redacted.Hooks,
	})
}

func diffHelmRelease(c *gin.Context) {
	session, group, bindings, ok := helmSessionOf(c, agenthelm.ToolReleaseDiff)
	if !ok {
		return
	}
	binding, current, loader, ok := helmReleaseOf(c, session, group, bindings, c.Param("name"))
	if !ok {
		return
	}
	var body helmRenderBody
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the diff request could not be read: %s", err.Error())
		return
	}

	operation := agenthelm.OperationUpgrade
	var target *agenthelm.Release
	var err error
	if body.Revision > 0 {
		if body.Revision == current.Version {
			fail(c, http.StatusBadRequest, "revision %d is already the current revision", body.Revision)
			return
		}
		operation = agenthelm.OperationRollback
		target, err = loader.Get(c.Request.Context(), binding.Name, body.Revision)
		if err != nil {
			if errors.Is(err, agenthelm.ErrReleaseNotFound) {
				fail(c, http.StatusNotFound, "the Helm release %q revision %d was not found", binding.Name, body.Revision)
			} else {
				fail(c, http.StatusInternalServerError, "reading the target revision: %s", err.Error())
			}
			return
		}
	} else {
		target, err = agenthelm.Render(current, body.Values)
		if err != nil {
			fail(c, http.StatusBadRequest, "the Helm release %q could not be rendered with the proposed values", current.Name)
			return
		}
	}
	if target != nil && !helmSessionAllowsRelease(session, target) {
		fail(c, http.StatusForbidden, "the target release is outside this session's selection")
		return
	}
	plan, err := agenthelm.PlanChange(operation, binding, current, target)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	review := agenthelm.ReviewChange(agenthelm.ReviewInput{
		Operation: operation,
		Binding:   binding,
		Policy:    helmPolicyOf(group, binding, session),
		Bindings:  bindings,
		Current:   current,
		Target:    target,
		Session:   helmSessionStatePtr(session),
	})
	helmSetAuditPlan(c, session, group, agenthelm.ToolReleaseDiff, "allow", "diff", plan, review.Findings)
	if !review.Allowed {
		fail(c, http.StatusForbidden, "%s", review.Refusal().Error())
		return
	}
	succeed(c, gin.H{"baseRevision": current.Version, "operation": operation, "plan": plan, "findings": review.Findings})
}

func submitHelmChange(c *gin.Context) {
	operation := agenthelm.Operation(c.Param("operation"))
	tool := helmToolForOperation(operation)
	if tool == "" {
		fail(c, http.StatusNotFound, "the Helm operation %q is not one this platform supports", operation)
		return
	}
	session, group, bindings, ok := helmSessionOf(c, tool)
	if !ok {
		return
	}
	if operation == agenthelm.OperationInstall {
		// This platform has no controlled chart source. Accepting a caller's
		// URL or a chart from an unverified directory would execute content
		// nobody reviewed, so the operation is refused rather than degraded
		// into a narrower write.
		fail(c, http.StatusNotImplemented, "installing a new Helm release needs a controlled chart source, and this platform has none; install it through the channel that already owns it")
		return
	}
	binding, current, loader, ok := helmReleaseOf(c, session, group, bindings, c.Param("name"))
	if !ok {
		return
	}

	var body struct {
		Reason         string                 `json:"reason"`
		IdempotencyKey string                 `json:"idempotencyKey"`
		Values         map[string]interface{} `json:"values"`
		Revision       int                    `json:"revision"`
	}
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the Helm change could not be read: %s", err.Error())
		return
	}
	if body.Reason == "" || body.IdempotencyKey == "" {
		fail(c, http.StatusBadRequest, "a Helm change needs a reason and an idempotency key")
		return
	}

	var target *agenthelm.Release
	var err error
	switch operation {
	case agenthelm.OperationUpgrade:
		target, err = agenthelm.Render(current, body.Values)
		if err != nil {
			fail(c, http.StatusBadRequest, "the Helm release %q could not be rendered with the proposed values", current.Name)
			return
		}
	case agenthelm.OperationRollback:
		if body.Revision <= 0 {
			fail(c, http.StatusBadRequest, "a rollback needs the revision to return to")
			return
		}
		if body.Revision == current.Version {
			fail(c, http.StatusBadRequest, "revision %d is already the current revision", body.Revision)
			return
		}
		target, err = loader.Get(c.Request.Context(), binding.Name, body.Revision)
		if errors.Is(err, agenthelm.ErrReleaseNotFound) {
			fail(c, http.StatusNotFound, "the Helm release %q revision %d was not found", binding.Name, body.Revision)
			return
		}
	case agenthelm.OperationUninstall:
		target = nil
	default:
		fail(c, http.StatusBadRequest, "the Helm operation %q is not supported", operation)
		return
	}
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	if target != nil && !helmSessionAllowsRelease(session, target) {
		fail(c, http.StatusForbidden, "the target release is outside this session's selection")
		return
	}

	plan, err := agenthelm.PlanChange(operation, binding, current, target)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	review := agenthelm.ReviewChange(agenthelm.ReviewInput{
		Operation: operation,
		Binding:   binding,
		Policy:    helmPolicyOf(group, binding, session),
		Bindings:  bindings,
		Current:   current,
		Target:    target,
		Session:   helmSessionStatePtr(session),
	})
	helmSetAuditPlan(c, session, group, tool, "allow", "reviewed", plan, review.Findings)
	if !review.Allowed || review.Refusal() != nil {
		helmSetAuditPlan(c, session, group, tool, "deny", "refused", plan, review.Findings)
		fail(c, http.StatusForbidden, "%s", review.Refusal().Error())
		return
	}

	targets, helmEvidence := helmEvidenceOf(plan, binding)
	evidence := &appv1.Evidence{
		Source: appv1.ChangeSourceHelm,
		Digest: plan.Digest,
		Policy: appv1.EvidencePassed,
		Checks: []appv1.EvidenceCheck{
			{
				Name:    "helm-render",
				Result:  appv1.EvidencePassed,
				Source:  "helm-render",
				Digest:  plan.Digest,
				Message: "the complete rendered object and hook set was computed",
			},
			{
				Name:    "helm-scope",
				Result:  appv1.EvidencePassed,
				Source:  "helm-scope",
				Digest:  plan.Digest,
				Message: "every current, desired and hook object is inside the group's scope",
			},
		},
		Helm: helmEvidence,
	}
	summary := helmSummary(operation, binding.Name, body.Reason, body.Revision)
	content := agenthelm.LandingContent{
		Operation: operation,
		Revision:  body.Revision,
		Values:    body.Values,
		Digest:    plan.Digest,
	}
	if operation != agenthelm.OperationRollback {
		content.Revision = 0
	}
	changeName, err := agentapi.RequestName(constants.RequestIDPrefixChange, string(session.UID), body.IdempotencyKey)
	if err != nil {
		fail(c, http.StatusBadRequest, "%s", err.Error())
		return
	}
	contentRef, err := storeHelmLandingContent(c.Request.Context(), session, changeName, content)
	if err != nil {
		helmSetAuditPlan(c, session, group, tool, "deny", "refused", plan, review.Findings)
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	evidence.ChangeRef = contentRef
	proposeNonSandboxChange(c, session, proposeRequestBody{
		Summary:        summary,
		IdempotencyKey: body.IdempotencyKey,
		Source:         appv1.ChangeSourceHelm,
		Targets:        targets,
		Evidence:       evidence,
	}, appv1.ChangeSourceHelm)
	if c.Writer.Status() >= http.StatusBadRequest {
		discardHelmLandingContent(c.Request.Context(), contentRef)
		helmSetAuditPlan(c, session, group, tool, "deny", "refused", plan, review.Findings)
		return
	}
	helmSetAuditPlan(c, session, group, tool, "allow", "submitted", plan, review.Findings)
}

func helmSummary(operation agenthelm.Operation, releaseName, reason string, revision int) string {
	summary := fmt.Sprintf("Helm %s of release %s", operation, releaseName)
	if operation == agenthelm.OperationRollback && revision > 0 {
		summary = fmt.Sprintf("Helm rollback of release %s to revision %d", releaseName, revision)
	}
	if reason != "" {
		summary += ": " + reason
	}
	const maxSummary = 200
	runes := []rune(summary)
	if len(runes) > maxSummary {
		return string(runes[:maxSummary])
	}
	return summary
}

func helmToolForOperation(operation agenthelm.Operation) string {
	switch operation {
	case agenthelm.OperationInstall:
		return agenthelm.ToolInstall
	case agenthelm.OperationUpgrade:
		return agenthelm.ToolUpgrade
	case agenthelm.OperationRollback:
		return agenthelm.ToolRollback
	case agenthelm.OperationUninstall:
		return agenthelm.ToolUninstall
	default:
		return ""
	}
}

func helmSessionStatePtr(session appv1.AgentSession) *agenthelm.SessionState {
	state := helmSessionStateOf(session)
	return &state
}

// helmEvidenceOf converts the reviewed plan into the API's evidence shape. The
// change targets are the objects the change touches, with their operation;
// Current and Desired carry the whole object sets the two revisions own.
func helmEvidenceOf(plan *agenthelm.Plan, binding agenthelm.ReleaseBinding) ([]appv1.ChangeTarget, *appv1.HelmEvidence) {
	targets := make([]appv1.ChangeTarget, 0, len(plan.Changes)+len(plan.HookChanges))
	added := make([]appv1.ChangeTarget, 0)
	modified := make([]appv1.ChangeTarget, 0)
	removed := make([]appv1.ChangeTarget, 0)
	hooks := make([]appv1.ChangeTarget, 0)
	seen := make(map[string]bool)

	add := func(target appv1.ChangeTarget, into *[]appv1.ChangeTarget) {
		key := target.APIVersion + "\x00" + target.Kind + "\x00" + target.Namespace + "\x00" + target.Name + "\x00" + string(target.Operation)
		if seen[key] {
			return
		}
		seen[key] = true
		*into = append(*into, target)
	}
	changeTarget := func(ref agenthelm.ResourceRef, operation appv1.ChangeTargetOperation) appv1.ChangeTarget {
		return appv1.ChangeTarget{
			Cluster:    binding.Cluster,
			APIVersion: ref.APIVersion,
			Kind:       ref.Kind,
			Namespace:  ref.Namespace,
			Name:       ref.Name,
			UID:        ref.UID,
			Operation:  operation,
		}
	}
	for _, change := range plan.Changes {
		switch change.Type {
		case agenthelm.ChangeAdded:
			target := changeTarget(change.Ref, appv1.ChangeTargetCreate)
			add(target, &added)
			add(target, &targets)
		case agenthelm.ChangeModified:
			target := changeTarget(change.Ref, appv1.ChangeTargetUpdate)
			add(target, &modified)
			add(target, &targets)
		case agenthelm.ChangeDeleted:
			target := changeTarget(change.Ref, appv1.ChangeTargetDelete)
			add(target, &removed)
			add(target, &targets)
		}
	}
	for _, change := range plan.HookChanges {
		target := changeTarget(change.Ref, appv1.ChangeTargetUpdate)
		switch change.Type {
		case agenthelm.ChangeAdded:
			target.Operation = appv1.ChangeTargetCreate
		case agenthelm.ChangeDeleted:
			target.Operation = appv1.ChangeTargetDelete
		}
		add(target, &hooks)
		add(target, &targets)
	}
	// A hook can run on every upgrade even when its manifest did not change,
	// so the evidence names every hook either revision mentions, not only the
	// ones the diff happened to mark.
	for _, ref := range plan.HooksBefore {
		target := changeTarget(ref, appv1.ChangeTargetUpdate)
		add(target, &hooks)
		add(target, &targets)
	}
	for _, ref := range plan.HooksAfter {
		target := changeTarget(ref, appv1.ChangeTargetUpdate)
		add(target, &hooks)
		add(target, &targets)
	}

	releaseBinding := &appv1.HelmReleaseBinding{
		Cluster:      binding.Cluster,
		Namespace:    binding.Namespace,
		Name:         binding.Name,
		UID:          binding.ReleaseUID,
		ChartVersion: binding.ChartVersion,
		Revision:     binding.Version,
		Resources:    make([]appv1.TargetObject, 0, len(binding.Resources)),
	}
	for _, resource := range binding.Resources {
		releaseBinding.Resources = append(releaseBinding.Resources, appv1.TargetObject{
			Namespace:  resource.Namespace,
			UID:        resource.UID,
			APIVersion: resource.APIVersion,
			Kind:       resource.Kind,
			Name:       resource.Name,
		})
	}
	return targets, &appv1.HelmEvidence{
		Release:  releaseBinding,
		Current:  helmChangeTargets(binding, plan.Before, ""),
		Desired:  helmChangeTargets(binding, plan.After, ""),
		Added:    added,
		Modified: modified,
		Removed:  removed,
		Hooks:    hooks,
		Digest:   plan.Digest,
	}
}

func helmChangeTargets(binding agenthelm.ReleaseBinding, refs []agenthelm.ResourceRef, operation appv1.ChangeTargetOperation) []appv1.ChangeTarget {
	out := make([]appv1.ChangeTarget, 0, len(refs))
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		key := ref.Key()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, appv1.ChangeTarget{
			Cluster:    binding.Cluster,
			APIVersion: ref.APIVersion,
			Kind:       ref.Kind,
			Namespace:  ref.Namespace,
			Name:       ref.Name,
			UID:        ref.UID,
			Operation:  operation,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func helmSetReleaseAudit(c *gin.Context, session appv1.AgentSession, group *appv1.ResourceGroup, tool, decision, result string, release *agenthelm.Release) {
	helmSetAudit(c, session, group, tool, decision, result, "")
	if release == nil {
		return
	}
	auditutils.SetChain(c, auditutils.Chain{Target: &auditutils.Target{
		Cluster:   group.Spec.Cluster,
		Namespace: release.Namespace,
		Kind:      "HelmRelease",
		Name:      release.Name,
	}})
}

func helmSetAudit(c *gin.Context, session appv1.AgentSession, group *appv1.ResourceGroup, tool, decision, result, digest string) {
	chain := auditutils.Chain{
		SessionUID:       string(session.UID),
		SessionName:      session.Name,
		SessionNamespace: session.Namespace,
		GroupUID:         string(group.UID),
		GroupName:        group.Name,
		GroupNamespace:   group.Namespace,
		Cluster:          group.Spec.Cluster,
		Owner:            session.Spec.Owner.User,
		Tool:             tool,
		Decision:         decision,
		Result:           result,
		ResultDigest:     digest,
		Details: map[string]interface{}{
			"surface": "helm",
		},
	}
	auditutils.SetChain(c, chain)
}

func helmSetAuditPlan(c *gin.Context, session appv1.AgentSession, group *appv1.ResourceGroup, tool, decision, result string, plan *agenthelm.Plan, findings []agenthelm.Finding) {
	chain := auditutils.Chain{
		SessionUID:       string(session.UID),
		SessionName:      session.Name,
		SessionNamespace: session.Namespace,
		GroupUID:         string(group.UID),
		GroupName:        group.Name,
		GroupNamespace:   group.Namespace,
		Cluster:          group.Spec.Cluster,
		Owner:            session.Spec.Owner.User,
		Tool:             tool,
		Decision:         decision,
		Result:           result,
		ResultDigest:     plan.Digest,
		Details: map[string]interface{}{
			"surface":    "helm",
			"operation":  plan.Operation,
			"release":    plan.Binding.Ref().String(),
			"planDigest": plan.Digest,
			"findings":   findings,
		},
	}
	if len(plan.Changes) > 0 || len(plan.HookChanges) > 0 {
		chain.Target = &auditutils.Target{
			Cluster:   plan.Binding.Cluster,
			Namespace: plan.Binding.Namespace,
			Kind:      "HelmRelease",
			Name:      plan.Binding.Name,
		}
	}
	auditutils.SetChain(c, chain)
}
