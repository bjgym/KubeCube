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
	"fmt"
	"net/http"
	"strings"
	"testing"

	"helm.sh/helm/v3/pkg/chart"
	helmrelease "helm.sh/helm/v3/pkg/release"
	helmdriver "helm.sh/helm/v3/pkg/storage/driver"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientSetFake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

// helmBindingPath is the association endpoint of the test group.
func helmBindingPath() string {
	return "/api/v1/cube/resourcegroups/" + testNamespace + "/" + testGroupName + "/helm-bindings"
}

// helmBindingMember installs the member side of the association: one Helm
// release stored by Helm's own Secret driver, so the read path is the
// production one rather than a fixture shaped like its output.
func helmBindingMember(t *testing.T, manifest, releaseUID string, version int) {
	t.Helper()
	member, err := multicluster.Interface().Get(testCluster)
	if err != nil {
		t.Fatalf("reading the member cluster: %v", err)
	}
	member.Client = helmBindingClients(t, manifest, releaseUID, version, nil)
}

// helmBindingClients builds the member client set: the release in the typed
// clientset Helm's driver reads from, and any live objects in the platform's
// direct client.
func helmBindingClients(t *testing.T, manifest, releaseUID string, version int, live []client.Object) mgrclient.Client {
	t.Helper()
	cs := clientSetFake.NewSimpleClientset()
	memberSecrets := cs.CoreV1().Secrets(testNamespace)
	driver := helmdriver.NewSecrets(memberSecrets)
	release := &helmrelease.Release{
		Name:      "frontend",
		Namespace: testNamespace,
		Version:   version,
		Info:      &helmrelease.Info{Status: helmrelease.StatusDeployed},
		Chart:     &chart.Chart{Metadata: &chart.Metadata{Name: "frontend", Version: "1.2.3"}},
		Config:    map[string]interface{}{"dbPassword": "unused-fixture-value"},
		Manifest:  manifest,
	}
	key := agenthelm.StorageObjectName("frontend", version)
	if err := driver.Create(key, release); err != nil {
		t.Fatalf("storing the Helm release fixture: %v", err)
	}
	secret, err := memberSecrets.Get(context.Background(), key, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("reading the Helm release fixture: %v", err)
	}
	secret.UID = types.UID(releaseUID)

	return mcfake.NewFakeClients(&mcfake.Options{
		Scheme:               testScheme(t),
		Objs:                 live,
		ClientSetRuntimeObjs: []runtime.Object{secret},
	})
}

// helmBindingManifest is a release manifest inside the group's namespace, with
// extra document lines appended for the refusal cases.
func helmBindingManifest(extra ...string) string {
	lines := []string{
		"apiVersion: v1",
		"kind: Service",
		"metadata:",
		"  name: frontend",
		"  namespace: " + testNamespace,
	}
	lines = append(lines, extra...)
	return strings.Join(lines, "\n") + "\n"
}

// helmBindingPreviewOf runs the preview the handler runs, for tests that need the digest a
// confirmation has to echo.
func helmBindingPreviewOf(t *testing.T, group *appv1.ResourceGroup, releaseName string) (appv1.HelmReleaseBinding, string) {
	t.Helper()
	binding, digest, err := helmBindingPreview(context.Background(), testUser, group, testNamespace, releaseName)
	if err != nil {
		t.Fatalf("previewing the association: %v", err)
	}
	return binding, digest
}

// A preview reads the release, answers the association and its digest, and
// writes nothing.
func TestHelmBindingPreviewWritesNothingAndAnswersDigest(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusOK {
		t.Fatalf("preview = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer helmBindingAnswer
	decodeInto(t, recorder, &answer)
	if answer.Binding.Name != "frontend" || answer.Binding.Revision != 1 ||
		answer.Binding.UID != "release-uid-1" || answer.Binding.ChartVersion != "1.2.3" {
		t.Fatalf("binding = %+v, want the live revision, storage identity and chart", answer.Binding)
	}
	if answer.Binding.Cluster != testCluster || answer.Binding.Namespace != testNamespace {
		t.Errorf("binding location = %s/%s, want the group's cluster and real namespace", answer.Binding.Cluster, answer.Binding.Namespace)
	}
	if len(answer.Binding.Resources) != 1 || answer.Binding.Resources[0].Kind != "Service" ||
		answer.Binding.Resources[0].Name != "frontend" {
		t.Fatalf("binding resources = %+v, want the managed Service/frontend", answer.Binding.Resources)
	}
	if !strings.HasPrefix(answer.Digest, "sha256:") || len(answer.Digest) <= len("sha256:") {
		t.Errorf("digest = %q, want a sha256 digest", answer.Digest)
	}
	// No release value may travel in the answer.
	if strings.Contains(recorder.Body.String(), "unused-fixture-value") || strings.Contains(recorder.Body.String(), "dbPassword") {
		t.Errorf("the answer disclosed release values")
	}

	if stored := readGroupObject(t); len(stored.Spec.HelmBindings) != 0 {
		t.Errorf("a preview wrote %d associations", len(stored.Spec.HelmBindings))
	}
}

// A confirmation echoing the preview digest writes the association once.
func TestHelmBindingConfirmWritesThePreviewedAssociation(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	_, digest := helmBindingPreviewOf(t, groupObject(), "frontend")
	body := []byte(fmt.Sprintf(`{"name":"frontend","confirm":true,"digest":%q}`, digest))
	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser, body)
	if recorder.Code != http.StatusOK {
		t.Fatalf("confirm = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	var answer helmBindingAnswer
	decodeInto(t, recorder, &answer)
	if answer.Binding.Name != "frontend" || answer.Digest != digest {
		t.Errorf("answer = %+v, want the confirmed association under its digest", answer)
	}

	stored := readGroupObject(t)
	if len(stored.Spec.HelmBindings) != 1 {
		t.Fatalf("associations = %+v, want one", stored.Spec.HelmBindings)
	}
	binding := stored.Spec.HelmBindings[0]
	if binding.Name != "frontend" || binding.Revision != 1 || binding.UID != "release-uid-1" {
		t.Errorf("stored binding = %+v, want the live release identity", binding)
	}
	if binding.Cluster != testCluster || binding.Namespace != testNamespace {
		t.Errorf("stored binding location = %s/%s", binding.Cluster, binding.Namespace)
	}
}

// A confirmation whose digest no longer describes the live release is refused
// and writes nothing.
func TestHelmBindingConfirmRefusesADriftedRelease(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend","confirm":true,"digest":"sha256:another-plan"}`))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("confirm with a stale digest = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	if body := decodeAPIError(t, recorder); !strings.Contains(body.Message, "changed") {
		t.Errorf("drift message = %q", body.Message)
	}
	if items := readGroupObject(t).Spec.HelmBindings; len(items) != 0 {
		t.Errorf("a refused confirmation wrote %+v", items)
	}
}

// A confirmation without the preview digest is refused before any write.
func TestHelmBindingConfirmNeedsThePreviewDigest(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend","confirm":true}`))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("confirm without a digest = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
}

// A release that manages an object in another namespace is refused.
func TestHelmBindingRefusesAnObjectOutsideTheGroupNamespace(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(
		"---",
		"apiVersion: apps/v1",
		"kind: Deployment",
		"metadata:",
		"  name: elsewhere",
		"  namespace: other-namespace",
	), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("cross-namespace release = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	if body := decodeAPIError(t, recorder); !strings.Contains(body.Message, "outside the group namespace") {
		t.Errorf("message = %q, want the cross-namespace refusal", body.Message)
	}
}

// A release that manages a cluster-scoped object is refused.
func TestHelmBindingRefusesAClusterScopedObject(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(
		"---",
		"apiVersion: rbac.authorization.k8s.io/v1",
		"kind: ClusterRole",
		"metadata:",
		"  name: frontend-cluster-role",
	), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("cluster-scoped release = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	if body := decodeAPIError(t, recorder); !strings.Contains(body.Message, "cluster-scoped") {
		t.Errorf("message = %q, want the cluster-scoped refusal", body.Message)
	}
}

// A release managing a platform object is refused.
func TestHelmBindingRefusesAProtectedObject(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(
		"---",
		"apiVersion: app.kubecube.io/v1",
		"kind: AgentSession",
		"metadata:",
		"  name: injected",
		"  namespace: "+testNamespace,
	), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("protected-object release = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	if body := decodeAPIError(t, recorder); !strings.Contains(body.Message, "platform object") {
		t.Errorf("message = %q, want the protected-object refusal", body.Message)
	}
}

// A release managing an object already declared to another group is refused.
func TestHelmBindingRefusesAnOwnershipConflict(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)

	member, err := multicluster.Interface().Get(testCluster)
	if err != nil {
		t.Fatalf("reading the member cluster: %v", err)
	}
	// The live Service carries another group's ownership label.
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name: "frontend", Namespace: testNamespace,
			Labels: map[string]string{resourcegroup.Label: "another-group-uid"},
		},
	}
	member.Client = helmBindingClients(t, helmBindingManifest(), "release-uid-1", 1, []client.Object{service})

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("ownership conflict = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	if body := decodeAPIError(t, recorder); !strings.Contains(body.Message, "another resource group") {
		t.Errorf("message = %q, want the ownership refusal", body.Message)
	}
}

// A caller who cannot read the release's objects cannot associate the release.
func TestHelmBindingRefusesWithoutTheCallersReadRBAC(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, false)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("no read RBAC = %d, want 403: %s", recorder.Code, recorder.Body.String())
	}
}

// An unauthenticated caller cannot reach the endpoint at all.
func TestHelmBindingRefusesAnUnauthenticatedCaller(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), "", []byte(`{"name":"frontend"}`))
	if recorder.Code == http.StatusOK {
		t.Fatalf("an unauthenticated request associated a release")
	}
}

// Two different releases cannot claim the same object through one group.
func TestHelmBindingRefusesAnObjectAlreadyHeldByAnotherAssociation(t *testing.T) {
	group := groupObject()
	group.Spec.HelmBindings = []appv1.HelmReleaseBinding{{
		Cluster: testCluster, Namespace: testNamespace, Name: "nginx", Revision: 1,
		Resources: []appv1.TargetObject{{
			APIVersion: "v1", Kind: "Service", Namespace: testNamespace, Name: "frontend",
		}},
	}}
	startPlatform(t, []client.Object{group}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("overlapping association = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
	if body := decodeAPIError(t, recorder); !strings.Contains(body.Message, "already associated") {
		t.Errorf("message = %q, want the overlap refusal", body.Message)
	}
}

// Associating the same release twice is a conflict, not a second record.
func TestHelmBindingRefusesADuplicateAssociation(t *testing.T) {
	group := groupObject()
	group.Spec.HelmBindings = []appv1.HelmReleaseBinding{{
		Cluster: testCluster, Namespace: testNamespace, Name: "frontend", Revision: 1,
	}}
	startPlatform(t, []client.Object{group}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"frontend"}`))
	if recorder.Code != http.StatusConflict {
		t.Fatalf("duplicate association = %d, want 409: %s", recorder.Code, recorder.Body.String())
	}
}

// A missing release is a 404, not a 500.
func TestHelmBindingAnswersNotFoundForAMissingRelease(t *testing.T) {
	startPlatform(t, []client.Object{groupObject()}, nil)
	withAuthorize(t, allowAll)
	withMemberMapper(t, helmBindingMapper())
	withHelmBindingRBAC(t, true)
	helmBindingMember(t, helmBindingManifest(), "release-uid-1", 1)

	recorder := perform(newManualRouter(), http.MethodPost, helmBindingPath(), testUser,
		[]byte(`{"name":"nginx"}`))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("missing release = %d, want 404: %s", recorder.Code, recorder.Body.String())
	}
}

// A group patch may remove an association but never add or rewrite one.
func TestGroupPatchMayRemoveButNotForgeHelmBindings(t *testing.T) {
	held := appv1.HelmReleaseBinding{
		Cluster: testCluster, Namespace: testNamespace, Name: "frontend",
		UID: "release-uid-1", Revision: 1, ChartVersion: "1.2.3",
		Resources: []appv1.TargetObject{{
			APIVersion: "v1", Kind: "Service", Namespace: testNamespace, Name: "frontend",
		}},
	}
	group := groupObject()
	group.Spec.HelmBindings = []appv1.HelmReleaseBinding{held}
	startPlatform(t, []client.Object{group}, nil)
	withAuthorize(t, allowAll)

	path := "/api/v1/cube/resourcegroups/" + testNamespace + "/" + testGroupName

	// Added under a new name: refused.
	forged := helmBindingPatchBody(t, append([]appv1.HelmReleaseBinding{held}, appv1.HelmReleaseBinding{
		Cluster: testCluster, Namespace: testNamespace, Name: "nginx", UID: "forged-uid", Revision: 2,
	}))
	added := perform(newManualRouter(), http.MethodPatch, path, testUser, forged)
	if added.Code != http.StatusBadRequest {
		t.Fatalf("a patch adding an association = %d, want 400: %s", added.Code, added.Body.String())
	}
	if body := decodeAPIError(t, added); !strings.Contains(body.Message, "helm-bindings") {
		t.Errorf("message = %q, want the association-path refusal", body.Message)
	}

	// Rewritten in place: refused.
	tampered := append([]appv1.HelmReleaseBinding(nil), held)
	tampered[0].Revision = 9
	rewritten := perform(newManualRouter(), http.MethodPatch, path, testUser, helmBindingPatchBody(t, tampered))
	if rewritten.Code != http.StatusBadRequest {
		t.Fatalf("a patch rewriting an association = %d, want 400: %s", rewritten.Code, rewritten.Body.String())
	}

	// Removed: allowed.
	removed := perform(newManualRouter(), http.MethodPatch, path, testUser, helmBindingPatchBody(t, nil))
	if removed.Code != http.StatusOK {
		t.Fatalf("a patch removing an association = %d, want 200: %s", removed.Code, removed.Body.String())
	}
	if items := readGroupObject(t).Spec.HelmBindings; len(items) != 0 {
		t.Errorf("associations after removal = %+v, want none", items)
	}
}

// A group create may not declare Helm associations: that path bypasses the
// live release read, ownership checks and confirmed preview digest.
func TestGroupCreateCannotForgeHelmBindings(t *testing.T) {
	startPlatform(t, nil, []client.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace}}})
	withAuthorize(t, allowAll)

	forged := appv1.HelmReleaseBinding{
		Cluster: testCluster, Namespace: testNamespace, Name: "frontend",
		UID: "forged-uid", Revision: 1, ChartVersion: "1.2.3",
		Resources: []appv1.TargetObject{{
			APIVersion: "v1", Kind: "Service", Namespace: testNamespace, Name: "frontend",
		}},
	}
	body, err := json.Marshal(map[string]interface{}{
		"metadata": map[string]interface{}{"name": "forged-group"},
		"spec": map[string]interface{}{
			"cluster":      testCluster,
			"helmBindings": []appv1.HelmReleaseBinding{forged},
		},
	})
	if err != nil {
		t.Fatalf("encoding the create body: %v", err)
	}
	recorder := perform(newManualRouter(), http.MethodPost, "/api/v1/cube/resourcegroups?namespace="+testNamespace, testUser, body)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("a create naming Helm bindings = %d, want 400: %s", recorder.Code, recorder.Body.String())
	}
	if answer := decodeAPIError(t, recorder); !strings.Contains(answer.Message, "helm-bindings") {
		t.Errorf("create refusal message = %q, want the association-path refusal", answer.Message)
	}
	stored := &appv1.ResourceGroup{}
	if err := clientOfPivot().Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: "forged-group"}, stored); err == nil {
		t.Error("a group with forged Helm bindings was created")
	}
}

// helmBindingPatchBody builds a merge patch naming the complete association list.
func helmBindingPatchBody(t *testing.T, bindings []appv1.HelmReleaseBinding) []byte {
	t.Helper()
	if bindings == nil {
		bindings = []appv1.HelmReleaseBinding{}
	}
	body, err := json.Marshal(map[string]interface{}{
		"spec": map[string]interface{}{"helmBindings": bindings},
	})
	if err != nil {
		t.Fatalf("encoding the patch: %v", err)
	}
	return body
}

// readGroupObject reads the test group from the pivot.
func readGroupObject(t *testing.T) *appv1.ResourceGroup {
	t.Helper()
	stored := &appv1.ResourceGroup{}
	if err := clientOfPivot().Get(context.Background(),
		types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, stored); err != nil {
		t.Fatalf("reading the group: %v", err)
	}
	return stored
}

// withHelmBindingRBAC answers the caller's live member read check.
func withHelmBindingRBAC(t *testing.T, allowed bool) {
	t.Helper()
	previous := authorizeModificationRBAC
	authorizeModificationRBAC = func(_ context.Context, _, _, _, _, _, _, _, _ string) (bool, error) {
		return allowed, nil
	}
	t.Cleanup(func() { authorizeModificationRBAC = previous })
}

// helmBindingMapper serves the kinds the association checks resolve.
func helmBindingMapper() meta.RESTMapper {
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Service"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "", Version: "v1", Kind: "ConfigMap"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "app.kubecube.io", Version: "v1", Kind: "AgentSession"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "ClusterRole"}, meta.RESTScopeRoot)
	return mapper
}
