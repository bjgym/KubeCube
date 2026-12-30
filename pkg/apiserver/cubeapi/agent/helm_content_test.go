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
	"k8s.io/apimachinery/pkg/api/equality"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// helmContentDirect is the pivot client the record lives in.
func helmContentDirect(t *testing.T) client.Client {
	t.Helper()
	return mustPivotClient(t).Direct()
}

// helmContentTestDigest is the plan digest a stored record was reviewed as.
const helmContentTestDigest = "sha256:approved-plan"

// helmContentTestSecretValue is a value that looks like a credential. It is
// never printed: the assertions below read it, and the failure messages name
// only keys, namespaces and kinds.
const helmContentTestSecretValue = "s3cr3t-not-for-logs"

// helmContentTestContent builds one upgrade content record.
func helmContentTestContent() agenthelm.LandingContent {
	return agenthelm.LandingContent{
		Operation: agenthelm.OperationUpgrade,
		Digest:    helmContentTestDigest,
		Values: map[string]interface{}{
			"dbPassword": helmContentTestSecretValue,
			"replicas":   2,
		},
	}
}

// helmContentTestChange builds the accepted Helm change the record belongs to.
func helmContentTestChange(name string, ref *appv1.ObjectRef) *appv1.ChangeRequest {
	return &appv1.ChangeRequest{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: appv1.ChangeRequestSpec{
			Source:     appv1.ChangeSourceHelm,
			SessionRef: appv1.ObjectRef{Namespace: testNamespace, Name: "sess-1", UID: testSessionUID},
			Evidence: appv1.Evidence{
				Source:    appv1.ChangeSourceHelm,
				ChangeRef: ref,
				Helm: &appv1.HelmEvidence{
					Digest: helmContentTestDigest,
					Release: &appv1.HelmReleaseBinding{
						Cluster: testCluster, Namespace: testNamespace, Name: "web",
					},
					Desired: []appv1.ChangeTarget{{
						Cluster: testCluster, APIVersion: "apps/v1", Kind: "Deployment",
						Namespace: testNamespace, Name: "web", Operation: appv1.ChangeTargetUpdate,
					}},
				},
			},
		},
	}
}

// helmContentTestSession is the session the change was proposed from.
func helmContentTestSession() appv1.AgentSession {
	return appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-1", Namespace: testNamespace, UID: types.UID(testSessionUID)},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: testUser},
		},
	}
}

func readHelmContentSecret(t *testing.T, namespace, name string) *corev1.Secret {
	t.Helper()
	secret := &corev1.Secret{}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(
		context.Background(), types.NamespacedName{Namespace: namespace, Name: name}, secret); err != nil {
		t.Fatalf("reading the trusted content record %s/%s: %v", namespace, name, err)
	}
	return secret
}

// A trusted record is an immutable opaque Secret in the platform namespace,
// never a ConfigMap beside the session whose values it holds.
func TestHelmLandingContentIsPlatformSecretNotSessionConfigMap(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()
	changeName := "cr-content-store"

	ref, err := storeHelmLandingContent(ctx, session, changeName, helmContentTestContent())
	if err != nil {
		t.Fatalf("storing the trusted content: %v", err)
	}
	if ref.Namespace != env.CubeNamespace() {
		t.Fatalf("the record was stored in namespace %q, want the platform namespace %q", ref.Namespace, env.CubeNamespace())
	}
	if ref.Name != helmContentName(changeName) {
		t.Fatalf("the record name = %q, want the deterministic change name", ref.Name)
	}

	secret := readHelmContentSecret(t, ref.Namespace, ref.Name)
	if secret.Namespace == session.Namespace {
		t.Fatalf("the record lives in the session namespace %q", session.Namespace)
	}
	if secret.Immutable == nil || !*secret.Immutable {
		t.Errorf("the record is not immutable, so what was approved could be rewritten")
	}
	if secret.Type != corev1.SecretTypeOpaque {
		t.Errorf("the record is of type %q, want Opaque", secret.Type)
	}
	if secret.Labels[constants.LabelSessionUID] != string(session.UID) {
		t.Errorf("the record's session label is not the proposing session")
	}
	if string(secret.Data[helmContentSessionKey]) != string(session.UID) {
		t.Errorf("the record's session data key is not the proposing session")
	}

	// Nothing may live in the session's own namespace: the namespace a
	// session can read must not hold the values it is not allowed to see.
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(ctx,
		types.NamespacedName{Namespace: session.Namespace, Name: ref.Name}, &corev1.ConfigMap{}); err == nil {
		t.Errorf("a ConfigMap was written into the session namespace %q", session.Namespace)
	}
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(ctx,
		types.NamespacedName{Namespace: session.Namespace, Name: ref.Name}, &corev1.Secret{}); err == nil {
		t.Errorf("a Secret was written into the session namespace %q", session.Namespace)
	}
}

// Landing reads the stored record and reproduces the approved plan.
func TestHelmLandingContentReadsTheApprovedRecord(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()
	changeName := "cr-content-read"

	ref, err := storeHelmLandingContent(ctx, session, changeName, helmContentTestContent())
	if err != nil {
		t.Fatalf("storing the trusted content: %v", err)
	}
	change := helmContentTestChange(changeName, ref)

	content, gotRef, err := helmLandingContent(ctx, change, session)
	if err != nil {
		t.Fatalf("landing refused the content it stored itself: %v", err)
	}
	if content.Operation != agenthelm.OperationUpgrade || content.Digest != helmContentTestDigest {
		t.Errorf("landing read operation %q digest %q, want the approved upgrade", content.Operation, content.Digest)
	}
	if gotRef.Namespace != env.CubeNamespace() || gotRef.Name != helmContentName(changeName) {
		t.Errorf("landing answered a reference outside the platform record")
	}
}

// A record made for another session is refused, not adopted.
func TestHelmLandingContentRefusesAnotherSession(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()

	// A record created for a different session under this change's name.
	other := session
	other.UID = types.UID("another-session-uid")
	encoded, err := agenthelm.EncodeLandingContent(helmContentTestContent())
	if err != nil {
		t.Fatalf("encoding the content: %v", err)
	}
	foreign := newHelmLandingSecret(other, "cr-content-foreign", encoded)
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Create(ctx, foreign); err != nil {
		t.Fatalf("creating the foreign record: %v", err)
	}
	ref := helmContentRef(foreign)
	change := helmContentTestChange("cr-content-foreign", ref)

	if _, _, err := helmLandingContent(ctx, change, session); err == nil ||
		!strings.Contains(err.Error(), "another session") {
		t.Fatalf("a record of another session was not refused by session identity: %v", err)
	}
}

// A record pointed at from outside the platform namespace is refused: a
// session must not be able to redirect landing at a value it wrote itself.
func TestHelmLandingContentRefusesARecordOutsideThePlatformNamespace(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()
	changeName := "cr-content-outside"

	encoded, err := agenthelm.EncodeLandingContent(helmContentTestContent())
	if err != nil {
		t.Fatalf("encoding the content: %v", err)
	}
	// The values the session would like landed, written where it can write.
	stray := newHelmLandingSecret(session, changeName, encoded)
	stray.Namespace = session.Namespace
	stray.Immutable = nil
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Create(ctx, stray); err != nil {
		t.Fatalf("creating the stray record: %v", err)
	}
	ref := helmContentRef(stray)
	change := helmContentTestChange(changeName, ref)

	if _, _, err := helmLandingContent(ctx, change, session); err == nil ||
		!strings.Contains(err.Error(), "platform namespace") {
		t.Fatalf("a record outside the platform namespace was not refused: %v", err)
	}
}

// A change may not name another change's record even when that record exists.
func TestHelmLandingContentRefusesAnotherChangesRecord(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()

	encoded, err := agenthelm.EncodeLandingContent(helmContentTestContent())
	if err != nil {
		t.Fatalf("encoding the content: %v", err)
	}
	ownerChange := "cr-content-owner"
	owned := newHelmLandingSecret(session, ownerChange, encoded)
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Create(ctx, owned); err != nil {
		t.Fatalf("creating the owned record: %v", err)
	}
	// A different change points at it.
	change := helmContentTestChange("cr-content-other", helmContentRef(owned))
	if _, _, err := helmLandingContent(ctx, change, session); err == nil ||
		!strings.Contains(err.Error(), "record is") {
		t.Fatalf("another change's record was not refused: %v", err)
	}
}

// A record that was never immutable, or whose content was rewritten, is
// refused before any plan is built; the refusal never repeats the values.
func TestHelmLandingContentRefusesTamperingWithoutDisclosingValues(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()
	changeName := "cr-content-tamper"

	ref, err := storeHelmLandingContent(ctx, session, changeName, helmContentTestContent())
	if err != nil {
		t.Fatalf("storing the trusted content: %v", err)
	}
	change := helmContentTestChange(changeName, ref)
	client := clients.Interface().Kubernetes(constants.LocalCluster).Direct()

	// Mutable record: indistinguishable from one rewritten after approval.
	mutable := readHelmContentSecret(t, ref.Namespace, ref.Name)
	replacement := mutable.DeepCopy()
	replacement.ResourceVersion = ""
	replacement.UID = ""
	replacement.Immutable = nil
	if err := client.Delete(ctx, mutable); err != nil {
		t.Fatalf("removing the immutable record: %v", err)
	}
	if err := client.Create(ctx, replacement); err != nil {
		t.Fatalf("recreating a mutable record: %v", err)
	}
	if _, _, err := helmLandingContent(ctx, change, session); err == nil ||
		!strings.Contains(err.Error(), "immutable") {
		t.Fatalf("a mutable record was not refused: %v", err)
	}

	// Content rewritten and its side digest rewritten to match: the approved
	// plan digest no longer matches, so the record cannot execute.
	edited := newHelmLandingSecret(session, changeName, []byte(`{"operation":"upgrade","digest":"sha256:other"}`))
	if err := client.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: replacement.Namespace, Name: replacement.Name}}); err != nil {
		t.Fatalf("removing the mutable record: %v", err)
	}
	if err := client.Create(ctx, edited); err != nil {
		t.Fatalf("recreating an edited record: %v", err)
	}
	if _, _, err := helmLandingContent(ctx, change, session); err == nil ||
		!strings.Contains(err.Error(), "approved") {
		t.Fatalf("content edited after approval was not refused: %v", err)
	}
}

// Cleanup removes a record in the platform namespace, and refuses a reference
// that points anywhere else.
func TestDiscardHelmLandingContentRemovesOnlyPlatformRecords(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()
	changeName := "cr-content-discard"

	ref, err := storeHelmLandingContent(ctx, session, changeName, helmContentTestContent())
	if err != nil {
		t.Fatalf("storing the trusted content: %v", err)
	}
	discardHelmLandingContent(ctx, ref)
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(ctx,
		types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &corev1.Secret{}); err == nil {
		t.Errorf("the record was not cleaned up")
	}

	// A reference outside the platform namespace is not this platform's record.
	encoded, err := agenthelm.EncodeLandingContent(helmContentTestContent())
	if err != nil {
		t.Fatalf("encoding the content: %v", err)
	}
	foreign := newHelmLandingSecret(session, "cr-content-discard-foreign", encoded)
	foreign.Namespace = session.Namespace
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Create(ctx, foreign); err != nil {
		t.Fatalf("creating the foreign record: %v", err)
	}
	discardHelmLandingContent(ctx, helmContentRef(foreign))
	if err := clients.Interface().Kubernetes(constants.LocalCluster).Direct().Get(ctx,
		types.NamespacedName{Namespace: foreign.Namespace, Name: foreign.Name}, &corev1.Secret{}); err != nil {
		t.Errorf("cleanup removed a record outside the platform namespace: %v", err)
	}
}

// A retry of the same submission adopts the record its first attempt stored,
// and a different submission under the same name is a conflict.
func TestHelmLandingContentStoreIsIdempotentAndRefusesAnotherSubmission(t *testing.T) {
	startPlatform(t, nil, nil)
	ctx := context.Background()
	session := helmContentTestSession()
	changeName := "cr-content-retry"

	first, err := storeHelmLandingContent(ctx, session, changeName, helmContentTestContent())
	if err != nil {
		t.Fatalf("first store: %v", err)
	}
	second, err := storeHelmLandingContent(ctx, session, changeName, helmContentTestContent())
	if err != nil {
		t.Fatalf("a retry of the same submission was refused: %v", err)
	}
	if second.Name != first.Name || second.Namespace != first.Namespace {
		t.Errorf("a retry stored a second record")
	}

	other := helmContentTestContent()
	other.Values = map[string]interface{}{"replicas": 5}
	_, conflictErr := storeHelmLandingContent(ctx, session, changeName, other)
	if conflictErr == nil || !strings.Contains(conflictErr.Error(), "another change") {
		t.Fatalf("a different submission under the same name was not refused: %v", conflictErr)
	}
	if strings.Contains(conflictErr.Error(), helmContentTestSecretValue) {
		t.Errorf("the conflict repeated a credential-bearing value")
	}
}

func TestHelmUnchangedServiceIsNotAnUpdate(t *testing.T) {
	m := agenthelm.Manifest{Ref: agenthelm.ResourceRef{Namespace: "test"}, Object: map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": "web"}, "spec": map[string]any{"ports": []any{map[string]any{"port": float64(80)}}}}}
	target, err := helmDesired(m)
	if err != nil {
		t.Fatal(err)
	}
	live := target.DeepCopy()
	port := live.Object["spec"].(map[string]any)["ports"].([]any)[0].(map[string]any)
	port["port"] = int64(80)
	port["protocol"] = "TCP"
	if !equality.Semantic.DeepDerivative(target.Object, live.Object) {
		t.Fatal("unchanged port required a write")
	}
	port["port"] = int64(81)
	if equality.Semantic.DeepDerivative(target.Object, live.Object) {
		t.Fatal("port drift was ignored")
	}
}
