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

package agentsession

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mcfake "github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	grainClusterName = "sit-98"
	grainClusterUID  = "cluster-uid-sit-98"
	grainMemberNS    = "gym"
	grainGroupName   = "shop-web"
	grainGroupUID    = "group-uid-grain"
	grainSessionName = "sess-grain"
)

func grainStorage() string {
	return agentgrain.StorageNamespaceFor(grainClusterUID, grainMemberNS)
}

func grainAddressAnnotations() map[string]string {
	return map[string]string{
		constants.AgentClusterAnnotation:         grainClusterName,
		constants.AgentMemberNamespaceAnnotation: grainMemberNS,
	}
}

func grainGroupObject(storage string) *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:        grainGroupName,
			Namespace:   storage,
			UID:         types.UID(grainGroupUID),
			Annotations: grainAddressAnnotations(),
		},
		Spec: appv1.ResourceGroupSpec{Cluster: grainClusterName},
	}
}

func grainSessionObject(storage string, mode appv1.SessionMode, tools []appv1.ToolName) *appv1.AgentSession {
	return &appv1.AgentSession{
		ObjectMeta: metav1.ObjectMeta{
			Name:        grainSessionName,
			Namespace:   storage,
			UID:         types.UID("session-uid-grain"),
			Annotations: grainAddressAnnotations(),
		},
		Spec: appv1.AgentSessionSpec{
			Owner: appv1.SessionOwner{User: "root"},
			GroupRef: appv1.GroupRef{
				Name:      grainGroupName,
				UID:       grainGroupUID,
				Cluster:   grainClusterName,
				Namespace: storage,
			},
			Mode:  mode,
			Tools: tools,
		},
	}
}

func reconcileGrainSession(t *testing.T, r *Reconciler, storage string) (ctrl.Result, error) {
	t.Helper()
	return r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: storage, Name: grainSessionName},
	})
}

func readGrainSession(t *testing.T, c client.Client, storage string) *appv1.AgentSession {
	t.Helper()
	session := &appv1.AgentSession{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: storage, Name: grainSessionName}, session); err != nil {
		t.Fatalf("reading the grain session back: %v", err)
	}
	return session
}

func assertNoSandboxCreated(t *testing.T, sandbox *fakeSandboxCluster) {
	t.Helper()
	if _, exists := sandbox.namespaces[resourcegroup.SandboxNamespaceName(grainSessionName)]; exists {
		t.Errorf("a sandbox namespace was created for the grain session")
	}
	if len(sandbox.limitRules) != 0 || len(sandbox.quotas) != 0 || len(sandbox.policies) != 0 {
		t.Errorf("sandbox companion objects were created: limits=%d quotas=%d policies=%d",
			len(sandbox.limitRules), len(sandbox.quotas), len(sandbox.policies))
	}
}

// A namespace-grain sandbox session is held Pending with a clear condition and
// no sandbox namespace is created on the member cluster.
func TestGrainSandboxSessionIsRefusedWithoutSandbox(t *testing.T) {
	storage := grainStorage()
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox,
		grainGroupObject(storage),
		grainSessionObject(storage, appv1.SessionModeSandbox, agentgrain.GrainSessionTools()))

	if _, err := reconcileGrainSession(t, r, storage); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	got := readGrainSession(t, fakeClient, storage)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhasePending)
	}
	condition := conditionOf(got, GrainUnsupportedCondition)
	if condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("grain unsupported condition = %+v, want it true", condition)
	}
	if condition.Reason != "SandboxNotSupported" {
		t.Errorf("condition reason = %q, want SandboxNotSupported", condition.Reason)
	}
	if !strings.Contains(condition.Message, "readonly") {
		t.Errorf("condition message = %q, want it to name the readonly limitation", condition.Message)
	}
	if got.Status.ExpiresAt != nil {
		t.Error("a grain sandbox session was given a Ready expiry")
	}
	if got.Status.SandboxNamespace != "" || got.Status.SandboxNamespaceUID != "" {
		t.Errorf("sandbox status = %q/%q, want none", got.Status.SandboxNamespace, got.Status.SandboxNamespaceUID)
	}
	assertNoSandboxCreated(t, sandbox)
}

// The sandbox path carries its own guard: even a caller that reaches
// ensureSandbox directly with a grain session creates nothing and keeps the
// session Pending.
func TestEnsureSandboxRefusesGrainSession(t *testing.T) {
	storage := grainStorage()
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox,
		grainGroupObject(storage),
		grainSessionObject(storage, appv1.SessionModeSandbox, agentgrain.GrainSessionTools()))
	session := readGrainSession(t, fakeClient, storage)

	if _, err := r.ensureSandbox(context.Background(), session, time.Now()); err != nil {
		t.Fatalf("ensureSandbox for a grain session: %v", err)
	}

	got := readGrainSession(t, fakeClient, storage)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhasePending)
	}
	if condition := conditionOf(got, GrainUnsupportedCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("grain unsupported condition = %+v, want it true", condition)
	}
	assertNoSandboxCreated(t, sandbox)
}

// A namespace-grain readonly session that asks for a write or request tool is
// held Pending and never becomes Ready.
func TestGrainSessionWithDisallowedToolsIsRefused(t *testing.T) {
	storage := grainStorage()
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox,
		grainGroupObject(storage),
		grainSessionObject(storage, appv1.SessionModeReadOnly, []appv1.ToolName{
			appv1.ToolGetResource,
			appv1.ToolSandboxApply,
			appv1.ToolRequestPermission,
		}))

	if _, err := reconcileGrainSession(t, r, storage); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	got := readGrainSession(t, fakeClient, storage)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhasePending)
	}
	condition := conditionOf(got, GrainUnsupportedCondition)
	if condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("grain unsupported condition = %+v, want it true", condition)
	}
	if condition.Reason != "ToolsNotSupported" {
		t.Errorf("condition reason = %q, want ToolsNotSupported", condition.Reason)
	}
	for _, tool := range []string{string(appv1.ToolSandboxApply), string(appv1.ToolRequestPermission)} {
		if !strings.Contains(condition.Message, tool) {
			t.Errorf("condition message %q does not name the disallowed tool %q", condition.Message, tool)
		}
	}
	if got.Status.ExpiresAt != nil {
		t.Error("a grain session with unsupported tools was made usable")
	}
	assertNoSandboxCreated(t, sandbox)
}

// A namespace-grain readonly session carrying the grain tool set becomes Ready,
// with no sandbox namespace and no grain-unsupported condition.
func TestGrainReadonlySessionBecomesReady(t *testing.T) {
	storage := grainStorage()
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox,
		grainGroupObject(storage),
		grainSessionObject(storage, appv1.SessionModeReadOnly, agentgrain.GrainSessionTools()))

	if _, err := reconcileGrainSession(t, r, storage); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	got := readGrainSession(t, fakeClient, storage)
	if got.Status.Phase != appv1.SessionPhaseReady {
		t.Fatalf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhaseReady)
	}
	if got.Status.ExpiresAt == nil {
		t.Fatal("the Ready grain session has no expiry")
	}
	if condition := conditionOf(got, GrainUnsupportedCondition); condition != nil {
		t.Errorf("a Ready grain readonly session carries grain unsupported condition %+v", condition)
	}
	if !controllerutil.ContainsFinalizer(got, Finalizer) {
		t.Error("the grain session has no finalizer")
	}
	assertNoSandboxCreated(t, sandbox)

	// A second pass does not extend the session's life.
	expiresAt := got.Status.ExpiresAt
	if _, err := reconcileGrainSession(t, r, storage); err != nil {
		t.Fatalf("second reconcile failed: %v", err)
	}
	if again := readGrainSession(t, fakeClient, storage); again.Status.ExpiresAt == nil || !again.Status.ExpiresAt.Equal(expiresAt) {
		t.Errorf("expiry moved from %v to %v", expiresAt, again.Status.ExpiresAt)
	}
}

// A grain session that was already Ready stops being Ready when its scope turns
// out to be unsupported: its token id is cleared so the old token stops
// verifying, and no sandbox is created.
func TestGrainReadySessionIsHeldWhenToolsAreNotSupported(t *testing.T) {
	storage := grainStorage()
	expiresAt := metav1.NewTime(metav1.Now().Add(time.Hour))
	session := grainSessionObject(storage, appv1.SessionModeReadOnly, []appv1.ToolName{
		appv1.ToolGetResource,
		appv1.ToolProposeChange,
	})
	session.Status = appv1.AgentSessionStatus{
		Phase:     appv1.SessionPhaseReady,
		ExpiresAt: &expiresAt,
		TokenJTI:  "jti-issued",
	}
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox, grainGroupObject(storage), session)

	if _, err := reconcileGrainSession(t, r, storage); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	got := readGrainSession(t, fakeClient, storage)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhasePending)
	}
	if got.Status.TokenJTI != "" {
		t.Errorf("tokenJTI = %q, want it cleared so the old token stops verifying", got.Status.TokenJTI)
	}
	if condition := conditionOf(got, GrainUnsupportedCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("grain unsupported condition = %+v, want it true", condition)
	}
	assertNoSandboxCreated(t, sandbox)
}

// The grain defense does not touch a cluster-grain sandbox session: it still
// gets its sandbox namespace and carries no grain condition.
func TestNormalSandboxSessionStillGetsItsNamespace(t *testing.T) {
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox,
		newGroup(),
		newSession(appv1.SessionModeSandbox))

	mustReconcile(t, r, testSessionName)

	namespaceName := resourcegroup.SandboxNamespaceName(testSessionName)
	if sandbox.namespaces[namespaceName] == nil {
		t.Fatalf("the normal sandbox namespace %q was not created", namespaceName)
	}
	got := readSession(t, fakeClient)
	if condition := conditionOf(got, GrainUnsupportedCondition); condition != nil {
		t.Errorf("a normal sandbox session carries a grain condition: %+v", condition)
	}
}

// A session created directly in the pivot for a namespace-grain cluster is
// recognised from the runtime cluster record even when it carries no address
// annotation, and is refused the same way.
func TestGrainSessionDetectedFromClusterWithoutAddressAnnotation(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("building the scheme: %v", err)
	}
	multicluster.InitFakeMultiClusterMgrWithOpts(&mcfake.Options{Scheme: scheme})
	clients.InitCubeClientSetWithOpts(nil)

	member := &multicluster.InternalCluster{
		Name:   grainClusterName,
		Client: mcfake.NewFakeClients(&mcfake.Options{Scheme: scheme}),
		RawCluster: &clusterv1.Cluster{
			ObjectMeta: metav1.ObjectMeta{Name: grainClusterName, UID: types.UID(grainClusterUID)},
			Spec: clusterv1.ClusterSpec{
				IsMemberCluster:  true,
				AccessScope:      clusterv1.NamespaceScope,
				ManagedNamespace: grainMemberNS,
			},
		},
	}
	if err := multicluster.Interface().Add(grainClusterName, member); err != nil {
		t.Fatalf("adding the grain cluster: %v", err)
	}

	storage := grainStorage()
	session := grainSessionObject(storage, appv1.SessionModeSandbox, agentgrain.GrainSessionTools())
	session.Annotations = nil
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox, grainGroupObject(storage), session)

	if _, err := reconcileGrainSession(t, r, storage); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}

	got := readGrainSession(t, fakeClient, storage)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhasePending)
	}
	if condition := conditionOf(got, GrainUnsupportedCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("grain unsupported condition = %+v, want it true", condition)
	}
	assertNoSandboxCreated(t, sandbox)
}
