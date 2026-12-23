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
	"reflect"

	"github.com/gin-gonic/gin"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/util/retry"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// helmBindingDigestPrefix is the digest form the rest of the platform's
// reviewable content uses.
const helmBindingDigestPrefix = "sha256:"

// helmBindingRequest is the body of the association call.
type helmBindingRequest struct {
	// Name is the release the caller wants to associate. Everything else about
	// the release is read by the server: a caller-supplied identity or object
	// set would mean the association reviewed itself.
	Name string `json:"name"`

	// Confirm turns the preview into a write. Without it the call reads,
	// checks and answers, and writes nothing.
	Confirm bool `json:"confirm"`

	// Digest is the preview digest being confirmed. A confirmation whose live
	// recomputation differs is refused rather than written.
	Digest string `json:"digest"`
}

// helmBindingAnswer is what both the preview and the confirmed write answer. It
// carries the association and its digest, never release values, manifests or the
// Helm storage object.
type helmBindingAnswer struct {
	Binding appv1.HelmReleaseBinding `json:"binding"`
	Digest  string                   `json:"digest"`
}

// bindHelmRelease associates one existing Helm release with a resource group.
//
// A Helm release is a release record over a set of objects rather than one
// Kubernetes object, so it cannot be declared as a member. This call is the
// association path: the server reads the live release through the group's own
// member credential, derives the association from what it read, and refuses a
// release that reaches outside the group. Nothing the caller sends is trusted as
// fact, and no release value is ever answered.
func (h *Handler) bindHelmRelease(c *gin.Context) {
	user, ok := requireCaller(c)
	if !ok {
		return
	}
	namespace, name := c.Param("namespace"), c.Param("name")

	// The same read and authorization as patchResourceGroup: associating a
	// release changes the group's spec, so it is a group write.
	group, addr, found := getGroup(c.Request.Context(), c, requestCluster(c), namespace, name)
	if !found {
		return
	}
	if !authorizeNow(c, group.Spec.Cluster, user, constants.PatchVerb, addr.MemberNamespace, "resourcegroups", "") {
		return
	}

	var body helmBindingRequest
	if err := decodeBody(c, &body); err != nil {
		fail(c, http.StatusBadRequest, "the Helm binding request could not be read: %s", err.Error())
		return
	}
	if errs := validation.IsDNS1123Subdomain(body.Name); body.Name == "" || len(errs) > 0 {
		fail(c, http.StatusBadRequest, "the request names no valid Helm release")
		return
	}
	if body.Confirm && body.Digest == "" {
		fail(c, http.StatusBadRequest, "a confirmed Helm binding needs the digest of the preview it confirms")
		return
	}

	// The group's real namespace: for a namespace-grain workspace that is the
	// member namespace, never the pivot storage key.
	releaseNamespace, err := helmGroupNamespace(group)
	if err != nil {
		fail(c, http.StatusConflict, "%s", err.Error())
		return
	}
	if releaseNamespace != addr.MemberNamespace {
		fail(c, http.StatusConflict, "the group's Helm releases live in namespace %q, and this workspace is %q", releaseNamespace, addr.MemberNamespace)
		return
	}

	binding, digest, err := helmBindingPreview(c.Request.Context(), user, group, releaseNamespace, body.Name)
	if err != nil {
		fail(c, helmBindingErrorStatus(err), "%s", err.Error())
		return
	}

	if !body.Confirm {
		// A preview writes nothing. It answers the association and the digest a
		// confirmation has to echo, which is what makes the preview reviewable.
		succeed(c, helmBindingAnswer{Binding: binding, Digest: digest})
		return
	}
	if body.Digest != digest {
		fail(c, http.StatusConflict,
			"the Helm release %q changed after this association was previewed, so the confirmed digest no longer describes it", body.Name)
		return
	}

	if err := storeHelmBinding(c.Request.Context(), group, binding); err != nil {
		fail(c, helmBindingErrorStatus(err), "%s", err.Error())
		return
	}

	// The answer is recomputed from the stored group rather than echoed from
	// the request, so a confirmation that lost a race answers what is stored.
	pivotClient, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	stored := &appv1.ResourceGroup{}
	if err := pivotClient.Direct().Get(
		c.Request.Context(), types.NamespacedName{Namespace: group.Namespace, Name: group.Name}, stored); err == nil {
		if present, ok := helmBindingIn(stored, binding); ok {
			binding = present
		}
	}
	answerDigest, err := helmBindingDigest(binding)
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}
	succeed(c, helmBindingAnswer{Binding: binding, Digest: answerDigest})
}

// helmBindingPreview reads the live release and derives the association,
// refusing anything that would reach outside the group.
func helmBindingPreview(ctx context.Context, user string, group *appv1.ResourceGroup, namespace, releaseName string) (appv1.HelmReleaseBinding, string, error) {
	loader, err := helmLoaderOf(group.Spec.Cluster, namespace)
	if err != nil {
		return appv1.HelmReleaseBinding{}, "", err
	}
	release, err := loader.Get(ctx, releaseName, 0)
	if err != nil {
		if errors.Is(err, agenthelm.ErrReleaseNotFound) {
			return appv1.HelmReleaseBinding{}, "", &helmBindingRefusal{
				status:  http.StatusNotFound,
				message: fmt.Sprintf("the Helm release %q was not found in namespace %q", releaseName, namespace),
			}
		}
		return appv1.HelmReleaseBinding{}, "", fmt.Errorf("reading the Helm release %q: %w", releaseName, err)
	}
	if release.Version <= 0 {
		return appv1.HelmReleaseBinding{}, "", &helmBindingRefusal{
			status:  http.StatusConflict,
			message: fmt.Sprintf("the Helm release %q has no readable revision to associate", releaseName),
		}
	}

	binding := appv1.HelmReleaseBinding{
		Cluster:      group.Spec.Cluster,
		Namespace:    namespace,
		Name:         release.Name,
		UID:          release.StorageUID,
		Revision:     release.Version,
		ChartVersion: release.ChartVersion,
		Resources:    make([]appv1.TargetObject, 0, len(release.Resources)),
	}
	for _, resource := range release.Resources {
		binding.Resources = append(binding.Resources, appv1.TargetObject{
			Namespace:  resource.Namespace,
			UID:        resource.UID,
			APIVersion: resource.APIVersion,
			Kind:       resource.Kind,
			Name:       resource.Name,
		})
	}

	if err := checkHelmBindingScope(ctx, user, group, namespace, binding); err != nil {
		return appv1.HelmReleaseBinding{}, "", err
	}

	digest, err := helmBindingDigest(binding)
	if err != nil {
		return appv1.HelmReleaseBinding{}, "", err
	}
	return binding, digest, nil
}

// checkHelmBindingScope refuses an association whose release reaches outside the
// group, collides with another group's ownership, names a protected object, or
// whose objects the caller cannot read.
func checkHelmBindingScope(ctx context.Context, user string, group *appv1.ResourceGroup, namespace string, binding appv1.HelmReleaseBinding) error {
	if len(binding.Resources) == 0 {
		return &helmBindingRefusal{
			status:  http.StatusConflict,
			message: fmt.Sprintf("the Helm release %q manages no object, so there is nothing to associate with the group", binding.Name),
		}
	}

	kindPolicy := permission.KindPolicyOf(group.Spec.Scope)
	protected := agenthelm.PlatformProtectedKinds()
	seen := make(map[string]bool, len(binding.Resources))
	for _, resource := range binding.Resources {
		// A group is one namespace. A cluster-scoped object, or an object in
		// another namespace, is not something this group may take ownership of.
		if resource.Namespace == "" {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the release manages the cluster-scoped object %s %s, and a group's Helm binding is namespace-scoped", resource.Kind, resource.Name),
			}
		}
		if resource.Namespace != namespace {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the release manages %s %s, which is outside the group namespace %q", resource.Kind, resource.Namespace, namespace),
			}
		}
		if resource.Kind == "" || resource.Name == "" {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: "the release manages an object with no kind or name, so its ownership cannot be stated",
			}
		}
		key := resource.APIVersion + "\x00" + resource.Kind + "\x00" + resource.Name
		if seen[key] {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the release manages %s %s more than once", resource.Kind, resource.Name),
			}
		}
		seen[key] = true

		gv, err := schema.ParseGroupVersion(resource.APIVersion)
		if err != nil {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the release manages %s %s with an unreadable apiVersion %q", resource.Kind, resource.Name, resource.APIVersion),
			}
		}
		gvk := gv.WithKind(resource.Kind)
		for _, protectedKind := range protected {
			if protectedKind == gvk.GroupKind() {
				return &helmBindingRefusal{
					status:  http.StatusConflict,
					message: fmt.Sprintf("the release manages %s %s, which is a platform object no group may own", resource.Kind, resource.Name),
				}
			}
		}
		if kindPolicy.Refuses(gvk) {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the group's kind policy refuses %s", resource.Kind),
			}
		}
		if kindPolicy.RefusesTarget(permission.Target{
			GVK:       gvk,
			Namespace: resource.Namespace,
			Name:      resource.Name,
			UID:       resource.UID,
		}) {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the group's object policy refuses %s %s/%s", resource.Kind, resource.Namespace, resource.Name),
			}
		}

		// Ownership: an object already declared to another group is a conflict
		// rather than something this association may quietly take over.
		owner, err := helmObjectOwner(ctx, group.Spec.Cluster, resource)
		if err != nil {
			return err
		}
		if owner != "" && owner != string(group.UID) {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the object %s %s/%s already belongs to another resource group", resource.Kind, resource.Namespace, resource.Name),
			}
		}

		// The caller has to be able to read what the association would make
		// visible. The check is live member RBAC per kind in the group's
		// namespace; a kind the member does not serve is refused, not guessed.
		if err := helmBindingCallerRBAC(ctx, user, group.Spec.Cluster, gvk, resource.Namespace); err != nil {
			return err
		}
	}

	// Overlap inside one group: two releases cannot both own one object, or
	// neither association describes what the group actually holds.
	for _, existing := range group.Spec.HelmBindings {
		if existing.Cluster != binding.Cluster || existing.Namespace != binding.Namespace {
			continue
		}
		if existing.Name == binding.Name {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: fmt.Sprintf("the Helm release %q is already associated with this group", binding.Name),
			}
		}
		for _, held := range existing.Resources {
			for _, claimed := range binding.Resources {
				if held.APIVersion == claimed.APIVersion && held.Kind == claimed.Kind &&
					held.Namespace == claimed.Namespace && held.Name == claimed.Name {
					return &helmBindingRefusal{
						status: http.StatusConflict,
						message: fmt.Sprintf(
							"the object %s %s/%s is already associated through the release %q",
							claimed.Kind, claimed.Namespace, claimed.Name, existing.Name),
					}
				}
			}
		}
	}

	// The association itself has to be a valid binding, or the group's
	// boundary would be one the platform cannot state.
	if err := (agenthelm.ReleaseBinding{
		Cluster:      binding.Cluster,
		Namespace:    binding.Namespace,
		Name:         binding.Name,
		ReleaseUID:   binding.UID,
		Version:      binding.Revision,
		ChartVersion: binding.ChartVersion,
	}).Validate(); err != nil {
		return &helmBindingRefusal{status: http.StatusConflict, message: err.Error()}
	}
	return nil
}

// helmObjectOwner answers the resource group a live object is already declared
// to, or the empty string when it carries no ownership label. An object that is
// gone is not a conflict: nothing owns it any more.
func helmObjectOwner(ctx context.Context, cluster string, resource appv1.TargetObject) (string, error) {
	cli, err := platformMemberClient(cluster)
	if err != nil {
		return "", err
	}
	gv, err := schema.ParseGroupVersion(resource.APIVersion)
	if err != nil {
		return "", fmt.Errorf("the object %s %s has an unreadable apiVersion %q", resource.Kind, resource.Name, resource.APIVersion)
	}
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(gv.WithKind(resource.Kind))
	if err := cli.Get(ctx, types.NamespacedName{Namespace: resource.Namespace, Name: resource.Name}, object); err != nil {
		if apierrors.IsNotFound(err) {
			return "", nil
		}
		return "", fmt.Errorf("reading the object %s %s/%s: %w", resource.Kind, resource.Namespace, resource.Name, err)
	}
	return object.GetLabels()[resourcegroup.Label], nil
}

// helmBindingCallerRBAC asks the member whether the caller may read one kind in
// the group's namespace.
func helmBindingCallerRBAC(ctx context.Context, user, cluster string, gvk schema.GroupVersionKind, namespace string) error {
	mapper, err := memberMapperOf(cluster)
	if err != nil {
		return fmt.Errorf("the cluster %q has no REST mapper, so the caller's read permission cannot be checked: %w", cluster, err)
	}
	mapping, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return &helmBindingRefusal{
			status:  http.StatusConflict,
			message: fmt.Sprintf("this cluster does not serve %s, so its permission cannot be checked", gvk.String()),
		}
	}
	allowed, err := authorizeModificationRBAC(ctx, cluster, user, constants.GetVerb,
		mapping.Resource.Group, mapping.Resource.Version, mapping.Resource.Resource, "", namespace)
	if err != nil {
		return fmt.Errorf("checking the caller's read permission for %s: %w", gvk.Kind, err)
	}
	if !allowed {
		return &helmBindingRefusal{
			status:  http.StatusForbidden,
			message: fmt.Sprintf("you may not read %s in namespace %q, so this release cannot be associated by you", gvk.Kind, namespace),
		}
	}
	return nil
}

// helmBindingDigest is the digest of one association. It covers everything the
// association records, so a release that moved between preview and confirmation
// cannot be confirmed under the earlier digest.
func helmBindingDigest(binding appv1.HelmReleaseBinding) (string, error) {
	digest, err := agentapi.ArgsDigest(binding)
	if err != nil {
		return "", fmt.Errorf("computing the Helm binding digest: %w", err)
	}
	return helmBindingDigestPrefix + digest, nil
}

// storeHelmBinding appends the association to the group under an optimistic
// lock, re-reading the group inside the retry so a concurrent association or
// patch cannot be overwritten.
func storeHelmBinding(ctx context.Context, group *appv1.ResourceGroup, binding appv1.HelmReleaseBinding) error {
	pivotClient, err := pivot()
	if err != nil {
		return err
	}
	key := types.NamespacedName{Namespace: group.Namespace, Name: group.Name}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &appv1.ResourceGroup{}
		if err := pivotClient.Direct().Get(ctx, key, current); err != nil {
			return err
		}
		if group.UID != "" && current.UID != group.UID {
			return &helmBindingRefusal{
				status:  http.StatusConflict,
				message: "the resource group was replaced while this association was being made",
			}
		}
		for _, existing := range current.Spec.HelmBindings {
			if existing.Cluster == binding.Cluster && existing.Namespace == binding.Namespace && existing.Name == binding.Name {
				return &helmBindingRefusal{
					status:  http.StatusConflict,
					message: fmt.Sprintf("the Helm release %q is already associated with this group", binding.Name),
				}
			}
		}
		current.Spec.HelmBindings = append(current.Spec.HelmBindings, binding)
		// Update carries the resourceVersion it just read, which is what makes
		// a writer that raced with this one a conflict instead of a lost write.
		return pivotClient.Direct().Update(ctx, current)
	})
}

// helmBindingIn reports the stored association equal to one answer, and whether
// it is still there.
func helmBindingIn(group *appv1.ResourceGroup, binding appv1.HelmReleaseBinding) (appv1.HelmReleaseBinding, bool) {
	for _, stored := range group.Spec.HelmBindings {
		if stored.Cluster == binding.Cluster && stored.Namespace == binding.Namespace && stored.Name == binding.Name {
			return stored, true
		}
	}
	return appv1.HelmReleaseBinding{}, false
}

// helmBindingRemovalOnly reports whether desired keeps only associations the
// current group already holds, unchanged: the ordinary group patch may remove a
// binding but never add or rewrite one.
//
// Association is its own call because it is the only path that reads the live
// release, checks ownership and computes a digest a person confirmed. A patch
// that could add or rewrite a binding would be that whole review bypassed.
func helmBindingRemovalOnly(current, desired []appv1.HelmReleaseBinding) bool {
	if len(desired) > len(current) {
		return false
	}
	for _, want := range desired {
		found := false
		for _, have := range current {
			if reflect.DeepEqual(want, have) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// helmBindingPatchRefusal answers why a group patch may not touch the Helm
// associations as written, or the empty string when the patch only removes some
// of them.
//
// A patch that names no helmBindings field touches none. One that does names the
// complete list it would leave behind: keeping only associations the group
// already holds is a removal, and every other shape — adding one, rewriting a
// revision, chart version or object set — is refused here rather than written and
// left for a controller to notice.
func helmBindingPatchRefusal(group *appv1.ResourceGroup, patch []byte) string {
	if group == nil {
		return ""
	}
	var probe struct {
		Spec struct {
			HelmBindings *[]appv1.HelmReleaseBinding `json:"helmBindings"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(patch, &probe); err != nil {
		// A patch that cannot be read is refused elsewhere; the association
		// check has nothing to add.
		return ""
	}
	if probe.Spec.HelmBindings == nil {
		return ""
	}
	desired := *probe.Spec.HelmBindings
	if helmBindingRemovalOnly(group.Spec.HelmBindings, desired) {
		return ""
	}
	return "a Helm release is associated only through the helm-bindings call, which reads the release and checks ownership; " +
		"a group patch may remove an association but may not add or change one"
}

// helmBindingRefusal is a refusal whose HTTP status the handler answers with.
type helmBindingRefusal struct {
	status  int
	message string
}

func (r *helmBindingRefusal) Error() string { return r.message }

// helmBindingErrorStatus maps one association failure to the status a caller
// reads. A refusal that knows its status keeps it; anything else is a platform
// failure.
func helmBindingErrorStatus(err error) int {
	var refusal *helmBindingRefusal
	if errors.As(err, &refusal) && refusal.status != 0 {
		return refusal.status
	}
	return http.StatusInternalServerError
}
