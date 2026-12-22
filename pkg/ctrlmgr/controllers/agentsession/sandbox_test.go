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
	"fmt"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// fakeSandboxCluster is a member cluster's sandbox side, held in maps so a test
// can assert exactly what the controller created.
type fakeSandboxCluster struct {
	namespaces map[string]*corev1.Namespace
	limitRules map[string]*corev1.LimitRange
	quotas     map[string]*corev1.ResourceQuota
	policies   map[string]*networkingv1.NetworkPolicy
	configMaps map[string]*corev1.ConfigMap
	jobs       map[string]*batchv1.Job

	// allowConfigMaps is the SubjectAccessReview's answer.
	allowConfigMaps bool
	// denyReason is what the review explains when it refuses.
	denyReason string
	// quotaErr fails CreateResourceQuota, standing in for an admission webhook.
	quotaErr error

	nextUID int
}

func newFakeSandboxCluster() *fakeSandboxCluster {
	fake := &fakeSandboxCluster{
		namespaces: make(map[string]*corev1.Namespace),
		limitRules: make(map[string]*corev1.LimitRange),
		quotas:     make(map[string]*corev1.ResourceQuota),
		policies:   make(map[string]*networkingv1.NetworkPolicy),
		configMaps: make(map[string]*corev1.ConfigMap),
		jobs:       make(map[string]*batchv1.Job),
	}
	// The group's space is where the sandbox is created, so a member cluster
	// without it would never get that far.
	fake.namespaces[testNamespace] = memberSpace()
	return fake
}

func (f *fakeSandboxCluster) nextNamespaceUID() types.UID {
	f.nextUID++
	return types.UID(fmt.Sprintf("sandbox-uid-%d", f.nextUID))
}

func (f *fakeSandboxCluster) GetNamespace(_ context.Context, _, name string) (*corev1.Namespace, error) {
	namespace, ok := f.namespaces[name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, name)
	}
	return namespace.DeepCopy(), nil
}

func (f *fakeSandboxCluster) CreateNamespace(_ context.Context, _ string, namespace *corev1.Namespace) error {
	if _, ok := f.namespaces[namespace.Name]; ok {
		return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "namespaces"}, namespace.Name)
	}
	created := namespace.DeepCopy()
	if created.UID == "" {
		created.UID = f.nextNamespaceUID()
	}
	f.namespaces[namespace.Name] = created
	return nil
}

func (f *fakeSandboxCluster) CreateLimitRange(_ context.Context, _ string, limitRange *corev1.LimitRange) error {
	if _, ok := f.limitRules[limitRange.Namespace]; ok {
		return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "limitranges"}, limitRange.Name)
	}
	f.limitRules[limitRange.Namespace] = limitRange.DeepCopy()
	return nil
}

func (f *fakeSandboxCluster) CreateResourceQuota(_ context.Context, _ string, quota *corev1.ResourceQuota) error {
	if f.quotaErr != nil {
		return f.quotaErr
	}
	if _, ok := f.quotas[quota.Namespace]; ok {
		return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "resourcequotas"}, quota.Name)
	}
	f.quotas[quota.Namespace] = quota.DeepCopy()
	return nil
}

func (f *fakeSandboxCluster) CreateNetworkPolicy(_ context.Context, _ string, policy *networkingv1.NetworkPolicy) error {
	if _, ok := f.policies[policy.Namespace]; ok {
		return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "networkpolicies"}, policy.Name)
	}
	f.policies[policy.Namespace] = policy.DeepCopy()
	return nil
}

func (f *fakeSandboxCluster) DeleteNamespace(_ context.Context, _, name string) error {
	delete(f.namespaces, name)
	return nil
}

func (f *fakeSandboxCluster) GetConfigMap(_ context.Context, _, namespace, name string) (*corev1.ConfigMap, error) {
	configMap, ok := f.configMaps[namespace+"/"+name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "configmaps"}, name)
	}
	return configMap.DeepCopy(), nil
}

func (f *fakeSandboxCluster) DeleteConfigMap(_ context.Context, _, namespace, name string) error {
	delete(f.configMaps, namespace+"/"+name)
	return nil
}

func (f *fakeSandboxCluster) GetJob(_ context.Context, _, namespace, name string) (*batchv1.Job, error) {
	job, ok := f.jobs[namespace+"/"+name]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "jobs"}, name)
	}
	return job.DeepCopy(), nil
}

func (f *fakeSandboxCluster) CanCreateConfigMaps(_ context.Context, _, _, _ string) (bool, string, error) {
	return f.allowConfigMaps, f.denyReason, nil
}

var _ SandboxCluster = (*fakeSandboxCluster)(nil)

// memberSpace is the namespace of the group's members, as the member cluster
// holds it: the tenancy labels a sandbox inherits its quota chain from.
func memberSpace() *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   testNamespace,
		Labels: ownership.SpaceLabels("t1", "p1"),
	}}
}

// newSandboxReconciler builds a reconciler whose member side is the given fake.
func newSandboxReconciler(t *testing.T, sandbox *fakeSandboxCluster, objects ...client.Object) (*Reconciler, client.Client) {
	t.Helper()
	r, fakeClient := newReconciler(t, objects...)
	r.Sandbox = sandbox
	return r, fakeClient
}

// The four objects a sandbox is made of exist before the session is called
// Ready, and the session waits for its owner's RBAC rather than assuming it.
func TestSandboxIsBuiltThenWaitsForOwnerRBAC(t *testing.T) {
	group := newGroup()
	group.Spec.Agent.SandboxQuotaCap = corev1.ResourceList{
		corev1.ResourceRequestsCPU: resource.MustParse("500m"),
	}
	session := newSession(appv1.SessionModeSandbox)
	session.Spec.Sandbox.QuotaCap = corev1.ResourceList{
		corev1.ResourceRequestsCPU: resource.MustParse("2"),
	}
	sandbox := newFakeSandboxCluster()
	r, fakeClient := newSandboxReconciler(t, sandbox, group, session)

	// First pass: the namespace, then a look again once it exists.
	result := mustReconcile(t, r, testSessionName)
	if result.RequeueAfter <= 0 {
		t.Errorf("the first pass is not repeated after %v", result.RequeueAfter)
	}

	namespaceName := resourcegroup.SandboxNamespaceName(testSessionName)
	created := sandbox.namespaces[namespaceName]
	if created == nil {
		t.Fatalf("the sandbox namespace %q was not created", namespaceName)
	}
	if created.Labels[resourcegroup.SandboxLabel] != "session-uid" {
		t.Errorf("the sandbox namespace carries session label %q, want the session's UID", created.Labels[resourcegroup.SandboxLabel])
	}
	if created.Labels[ownership.LevelKey] != string(ownership.LevelSandbox) {
		t.Errorf("the sandbox namespace records level %q, want %q", created.Labels[ownership.LevelKey], ownership.LevelSandbox)
	}
	if created.Labels[ownership.Label] != ownership.Project("p1") {
		t.Errorf("the sandbox namespace owner = %q, want the project", created.Labels[ownership.Label])
	}
	if created.Labels[constants.NamespaceOwnerTenantLabel] != "t1" {
		t.Errorf("the sandbox namespace tenant = %q, want t1", created.Labels[constants.NamespaceOwnerTenantLabel])
	}

	// Second pass: the namespace already exists, so the companions and the RBAC
	// check run.
	mustReconcile(t, r, testSessionName)
	if sandbox.limitRules[namespaceName] == nil {
		t.Error("the sandbox has no LimitRange")
	}
	if sandbox.policies[namespaceName] == nil {
		t.Error("the sandbox has no NetworkPolicy")
	}
	quota := sandbox.quotas[namespaceName]
	if quota == nil {
		t.Fatal("the sandbox has no ResourceQuota")
	}
	if got := quota.Labels[constants.CubeQuotaLabel]; got != testCluster+".t1" {
		t.Errorf("the quota's parent = %q, want %q", got, testCluster+".t1")
	}
	if got := quota.Spec.Hard[corev1.ResourceRequestsCPU]; got.Cmp(resource.MustParse("500m")) != 0 {
		t.Errorf("the sandbox's requests.cpu = %s, want the group's 500m cap", got.String())
	}
	if got := quota.Spec.Hard[corev1.ResourceRequestsMemory]; got.Cmp(resource.MustParse("1Gi")) != 0 {
		t.Errorf("the sandbox's requests.memory = %s, want the platform default 1Gi", got.String())
	}

	pending := readSession(t, fakeClient)
	if pending.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("the session is %q before its owner has RBAC, want %q", pending.Status.Phase, appv1.SessionPhasePending)
	}
	if condition := conditionOf(pending, SandboxRBACPendingCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the RBAC-pending condition = %+v, want it true", condition)
	}
	if condition := conditionOf(pending, SandboxProvisioningCondition); condition != nil {
		t.Errorf("the provisioning condition stayed after the sandbox's objects existed: %+v", condition)
	}
	if pending.Status.SandboxNamespaceUID == "" {
		t.Error("the sandbox's UID is not recorded before the session is Ready")
	}

	// The owner's binding arrives; the next pass makes the session Ready.
	sandbox.allowConfigMaps = true
	mustReconcile(t, r, testSessionName)

	ready := readSession(t, fakeClient)
	if ready.Status.Phase != appv1.SessionPhaseReady {
		t.Fatalf("phase = %q, want %q: %v", ready.Status.Phase, appv1.SessionPhaseReady, ready.Status.Conditions)
	}
	if ready.Status.SandboxNamespace != namespaceName {
		t.Errorf("the session records sandbox %q, want %q", ready.Status.SandboxNamespace, namespaceName)
	}
	if ready.Status.SandboxNamespaceUID != string(created.UID) {
		t.Errorf("the session records sandbox UID %q, want %q", ready.Status.SandboxNamespaceUID, created.UID)
	}
	if ready.Status.ExpiresAt == nil {
		t.Error("the Ready session has no expiry")
	}
	if conditionOf(ready, SandboxRBACPendingCondition) != nil {
		t.Error("the RBAC-pending condition stayed on a Ready session")
	}
}

// A rejected sandbox object (for example the ResourceQuota webhook refusing
// the quota) must be visible on the session itself; leaving the last
// NamespaceCreated message would make the failure look like a slow start.
func TestSandboxObjectFailureIsRecordedOnItsCondition(t *testing.T) {
	group := newGroup()
	session := newSession(appv1.SessionModeSandbox)
	sandbox := newFakeSandboxCluster()
	quotaErr := fmt.Errorf("admission webhook denied: parent quota not found")
	sandbox.quotaErr = quotaErr
	r, fakeClient := newSandboxReconciler(t, sandbox, group, session)

	// First pass: the namespace, then a look again once it exists.
	mustReconcile(t, r, testSessionName)

	// Second pass: the namespace exists, so the quota is attempted and refused.
	_, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: testSessionName},
	})
	if err == nil {
		t.Fatal("the reconcile that could not create the ResourceQuota returned no error")
	}

	got := readSession(t, fakeClient)
	condition := conditionOf(got, SandboxProvisioningCondition)
	if condition == nil {
		t.Fatalf("the failed ResourceQuota is not recorded on the session: %v", got.Status.Conditions)
	}
	if condition.Status != metav1.ConditionTrue || condition.Reason != sandboxObjectsNotCreatedReason {
		t.Errorf("the failure condition = %+v, want reason %q", condition, sandboxObjectsNotCreatedReason)
	}
	if !strings.Contains(condition.Message, quotaErr.Error()) {
		t.Errorf("the failure condition message = %q, want the admission error %q", condition.Message, quotaErr)
	}
}

// The quota is the minimum of the three ceilings, per key, and a key nobody caps
// keeps the default.
func TestSandboxQuotaIsTheMinimumOfTheCeilings(t *testing.T) {
	group := &appv1.ResourceGroup{Spec: appv1.ResourceGroupSpec{Agent: appv1.AgentPolicy{
		SandboxQuotaCap: corev1.ResourceList{
			corev1.ResourceRequestsCPU:    resource.MustParse("500m"),
			corev1.ResourceRequestsMemory: resource.MustParse("2Gi"),
		},
	}}}
	session := &appv1.AgentSession{Spec: appv1.AgentSessionSpec{Sandbox: appv1.SandboxSpec{
		QuotaCap: corev1.ResourceList{
			corev1.ResourceRequestsCPU: resource.MustParse("2"),
			corev1.ResourcePods:        resource.MustParse("5"),
		},
	}}}

	hard := sandboxHard(group, session)

	if got := hard[corev1.ResourceRequestsCPU]; got.Cmp(resource.MustParse("500m")) != 0 {
		t.Errorf("requests.cpu = %s, want the group's 500m", got.String())
	}
	if got := hard[corev1.ResourceRequestsMemory]; got.Cmp(resource.MustParse("1Gi")) != 0 {
		t.Errorf("requests.memory = %s, want the platform default 1Gi", got.String())
	}
	if got := hard[corev1.ResourcePods]; got.Cmp(resource.MustParse("5")) != 0 {
		t.Errorf("pods = %s, want the session's 5", got.String())
	}
	if _, ok := hard[corev1.ResourceLimitsCPU]; !ok {
		t.Error("a key only the default caps was dropped")
	}
}

// A namespace under the sandbox's name that is not this session's sandbox is
// never adopted.
func TestSandboxNamespaceOfAnotherSessionIsNotAdopted(t *testing.T) {
	group := newGroup()
	session := newSession(appv1.SessionModeSandbox)
	sandbox := newFakeSandboxCluster()
	namespaceName := resourcegroup.SandboxNamespaceName(testSessionName)
	sandbox.namespaces[namespaceName] = &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespaceName, UID: types.UID("other-uid"),
			Labels: resourcegroup.SandboxNamespaceLabels("t1", "p1", "another-session")},
	}
	r, fakeClient := newSandboxReconciler(t, sandbox, group, session)

	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhasePending {
		t.Errorf("phase = %q, want %q for a namespace that is not the session's sandbox", got.Status.Phase, appv1.SessionPhasePending)
	}
	if condition := conditionOf(got, SandboxObjectConflictCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the conflict condition = %+v, want it true", condition)
	}
}

// A sandbox replaced under the same name invalidates the token issued against
// the old one (N14).
func TestReplacedSandboxClearsTheToken(t *testing.T) {
	group := newGroup()
	session := newSession(appv1.SessionModeSandbox)
	namespaceName := resourcegroup.SandboxNamespaceName(testSessionName)
	session.Status = appv1.AgentSessionStatus{
		Phase:               appv1.SessionPhasePending,
		SandboxNamespace:    namespaceName,
		SandboxNamespaceUID: "old-uid",
		TokenJTI:            "issued-jti",
	}
	sandbox := newFakeSandboxCluster()
	sandbox.allowConfigMaps = true
	sandbox.namespaces[namespaceName] = &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespaceName, UID: types.UID("new-uid"),
			Labels: resourcegroup.SandboxNamespaceLabels("t1", "p1", "session-uid")},
	}
	r, fakeClient := newSandboxReconciler(t, sandbox, group, session)

	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.TokenJTI != "" {
		t.Errorf("tokenJTI = %q, want it cleared when the sandbox was replaced", got.Status.TokenJTI)
	}
	if got.Status.SandboxNamespaceUID != "new-uid" {
		t.Errorf("the session records sandbox UID %q, want the new one", got.Status.SandboxNamespaceUID)
	}
	if condition := conditionOf(got, SandboxReplacedCondition); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("the replaced condition = %+v, want it true", condition)
	}
}

// Reaching the expiry deletes the sandbox as well as retiring the token.
func TestSandboxExpiryDeletesTheNamespace(t *testing.T) {
	expired := metav1.NewTime(time.Now().Add(-time.Minute))
	namespaceName := resourcegroup.SandboxNamespaceName(testSessionName)
	session := newSession(appv1.SessionModeSandbox)
	session.Status = appv1.AgentSessionStatus{
		Phase:               appv1.SessionPhaseReady,
		ExpiresAt:           &expired,
		SandboxNamespace:    namespaceName,
		SandboxNamespaceUID: "sandbox-uid-1",
		TokenJTI:            "issued-jti",
	}
	sandbox := newFakeSandboxCluster()
	sandbox.namespaces[namespaceName] = &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespaceName, UID: types.UID("sandbox-uid-1")},
	}
	r, fakeClient := newSandboxReconciler(t, sandbox, newGroup(), session)

	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseExpired {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhaseExpired)
	}
	if got.Status.TokenJTI != "" {
		t.Errorf("tokenJTI = %q, want it cleared", got.Status.TokenJTI)
	}
	if _, ok := sandbox.namespaces[namespaceName]; ok {
		t.Error("the sandbox namespace outlived the session that owned it")
	}
}

// Deleting a session disposes of its sandbox before the object goes.
func TestSandboxDeleteDeletesTheNamespace(t *testing.T) {
	namespaceName := resourcegroup.SandboxNamespaceName(testSessionName)
	session := newSession(appv1.SessionModeSandbox)
	session.Finalizers = []string{holdFinalizer}
	session.Status = appv1.AgentSessionStatus{
		Phase:            appv1.SessionPhaseReady,
		SandboxNamespace: namespaceName,
		TokenJTI:         "issued-jti",
	}
	sandbox := newFakeSandboxCluster()
	sandbox.namespaces[namespaceName] = &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespaceName, UID: types.UID("sandbox-uid-1")},
	}
	r, fakeClient := newSandboxReconciler(t, sandbox, newGroup(), session)

	if err := fakeClient.Delete(context.Background(), readSession(t, fakeClient)); err != nil {
		t.Fatalf("cannot delete the session: %v", err)
	}
	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if got.Status.Phase != appv1.SessionPhaseRevoked {
		t.Errorf("phase = %q, want %q", got.Status.Phase, appv1.SessionPhaseRevoked)
	}
	if _, ok := sandbox.namespaces[namespaceName]; ok {
		t.Error("the sandbox namespace outlived the deleted session")
	}
}

// A smoke test's Job result is written back into the session's record.
func TestPendingSmokeTestIsRefreshedFromItsJob(t *testing.T) {
	namespaceName := resourcegroup.SandboxNamespaceName(testSessionName)
	session := newSession(appv1.SessionModeSandbox)
	session.Status = appv1.AgentSessionStatus{
		Phase:               appv1.SessionPhaseReady,
		SandboxNamespace:    namespaceName,
		SandboxNamespaceUID: "sandbox-uid-1",
		SmokeTests: []appv1.SmokeTestRecord{{
			Name:    "st-abc",
			JobName: "smoke-abc",
			Phase:   "Pending",
		}},
	}
	sandbox := newFakeSandboxCluster()
	sandbox.allowConfigMaps = true
	sandbox.namespaces[namespaceName] = &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespaceName, UID: types.UID("sandbox-uid-1"),
			Labels: resourcegroup.SandboxNamespaceLabels("t1", "p1", "session-uid")},
	}
	finished := metav1.NewTime(time.Now())
	sandbox.jobs[namespaceName+"/smoke-abc"] = &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "smoke-abc", Namespace: namespaceName},
		Status: batchv1.JobStatus{
			Succeeded: 1,
			Conditions: []batchv1.JobCondition{{
				Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastTransitionTime: finished,
			}},
		},
	}
	r, fakeClient := newSandboxReconciler(t, sandbox, newGroup(), session)

	mustReconcile(t, r, testSessionName)

	got := readSession(t, fakeClient)
	if len(got.Status.SmokeTests) != 1 {
		t.Fatalf("the session records %d smoke tests, want 1", len(got.Status.SmokeTests))
	}
	if got.Status.SmokeTests[0].Phase != "Succeeded" {
		t.Errorf("the smoke test is %q, want Succeeded", got.Status.SmokeTests[0].Phase)
	}
}
