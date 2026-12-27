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

package resourcegroup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/yaml"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	clusterclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	rg "github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	testGroupName = "shop-web"
	testNamespace = "demo-space1"
	testCluster   = "member-a"
	testGroupUID  = "8f2c-4d91-77aa-0001"
)

// fakeMemberLister is the cluster the controller reads, handed over directly.
type fakeMemberLister struct {
	objects []*unstructured.Unstructured
	err     error

	cluster   string
	namespace string
}

func (f *fakeMemberLister) List(_ context.Context, cluster, namespace string) ([]*unstructured.Unstructured, error) {
	f.cluster = cluster
	f.namespace = namespace
	return f.objects, f.err
}

func newResourceGroup() *appv1.ResourceGroup {
	return &appv1.ResourceGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testGroupName,
			Namespace: testNamespace,
			UID:       types.UID(testGroupUID),
		},
		Spec: appv1.ResourceGroupSpec{Cluster: testCluster},
	}
}

func member(apiVersion, kind, name, uid string, labels map[string]string, owners ...metav1.OwnerReference) *unstructured.Unstructured {
	object := &unstructured.Unstructured{}
	object.SetAPIVersion(apiVersion)
	object.SetKind(kind)
	object.SetNamespace(testNamespace)
	object.SetName(name)
	object.SetUID(types.UID(uid))
	object.SetLabels(labels)
	object.SetOwnerReferences(owners)
	return object
}

func labelled(name, uid string, owners ...metav1.OwnerReference) *unstructured.Unstructured {
	return member("apps/v1", "Deployment", name, uid, map[string]string{rg.Label: testGroupUID}, owners...)
}

// anchor is the environment anchor the group declares. The declared members are
// anchors; what an environment owns joins through its ownerReference.
func anchor(name, uid, template string) *unstructured.Unstructured {
	o := member("app.kubecube.io/v1", "AgentEnvironment", name, uid, map[string]string{rg.Label: testGroupUID})
	_ = unstructured.SetNestedField(o.Object, template, "spec", "templateName")
	return o
}

func owned(apiVersion, kind, name, uid, ownerAPIVersion, ownerKind, ownerName, ownerUID string) *unstructured.Unstructured {
	return member(apiVersion, kind, name, uid, nil, metav1.OwnerReference{
		APIVersion: ownerAPIVersion,
		Kind:       ownerKind,
		Name:       ownerName,
		UID:        types.UID(ownerUID),
	})
}

func newReconciler(t *testing.T, lister MemberLister) (*Reconciler, client.Client, *record.FakeRecorder) {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := appv1.AddToScheme(scheme); err != nil {
		t.Fatalf("cannot build the scheme: %v", err)
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(newResourceGroup()).
		WithStatusSubresource(&appv1.ResourceGroup{}).
		Build()
	recorder := record.NewFakeRecorder(10)

	return &Reconciler{Client: fakeClient, Members: lister, Recorder: recorder}, fakeClient, recorder
}

func mustReconcile(t *testing.T, r *Reconciler) ctrl.Result {
	t.Helper()

	result, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: testGroupName},
	})
	if err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	return result
}

func readGroup(t *testing.T, c client.Client) *appv1.ResourceGroup {
	t.Helper()

	group := &appv1.ResourceGroup{}
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, group); err != nil {
		t.Fatalf("cannot read the group back: %v", err)
	}
	return group
}

type inventoryCluster struct {
	clusterclient.Client
	direct client.Client
}

func (c inventoryCluster) Kubernetes(string) clusterclient.Client { return c }
func (c inventoryCluster) Direct() client.Client                  { return c.direct }
func (c inventoryCluster) CacheDiscovery() discovery.CachedDiscoveryInterface {
	return inventoryDiscovery{}
}

type inventoryDiscovery struct {
	discovery.CachedDiscoveryInterface
}

func (inventoryDiscovery) ServerPreferredNamespacedResources() ([]*metav1.APIResourceList, error) {
	return []*metav1.APIResourceList{
		{GroupVersion: "app.kubecube.io/v1", APIResources: []metav1.APIResource{
			{Name: "agentenvironments", Kind: "AgentEnvironment", Verbs: metav1.Verbs{"list"}},
		}},
		{GroupVersion: "v1", APIResources: []metav1.APIResource{
			{Name: "configmaps", Kind: "ConfigMap", Verbs: metav1.Verbs{"list"}},
			{Name: "secrets", Kind: "Secret", Verbs: metav1.Verbs{"list"}},
			{Name: "events", Kind: "Event", Verbs: metav1.Verbs{"list"}},
		}},
	}, nil
}

func TestReconcileCountsOnlyInventoryResources(t *testing.T) {
	env := anchor("env", "env-uid", "default")
	child := func(kind, name string) *unstructured.Unstructured {
		return owned("v1", kind, name, name+"-uid", env.GetAPIVersion(), env.GetKind(), env.GetName(), string(env.GetUID()))
	}
	direct := fake.NewClientBuilder().WithObjects(env, child("ConfigMap", "settings"),
		child("Secret", "one"), child("Secret", "two"), child("Secret", "three"), child("Event", "started")).Build()
	r, store, _ := newReconciler(t, ClusterLister{Clients: inventoryCluster{direct: direct}})
	mustReconcile(t, r)
	if got := readGroup(t, store).Status.Members; got.Declared != 1 || got.Derived != 1 {
		t.Fatalf("members = %+v, want the environment and only its ConfigMap", got)
	}
}

// A declared member and the two objects it owns through its owner chain are the
// whole inventory, and each half is counted separately.
func TestReconcileRecordsTheMembership(t *testing.T) {
	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{
		anchor("env-1", "env-uid", "node-mysql"),
		owned("apps/v1", "Deployment", "web", "dep-uid", "app.kubecube.io/v1", "AgentEnvironment", "env-1", "env-uid"),
		owned("apps/v1", "ReplicaSet", "web-6d4f", "rs-uid", "apps/v1", "Deployment", "web", "dep-uid"),
		owned("v1", "Pod", "web-6d4f-x2k", "pod-uid", "apps/v1", "ReplicaSet", "web-6d4f", "rs-uid"),
	}}
	r, fakeClient, _ := newReconciler(t, lister)

	result := mustReconcile(t, r)
	if result.RequeueAfter != resyncInterval {
		t.Errorf("the group is looked at again after %v, want %v: a label removal changes no group field", result.RequeueAfter, resyncInterval)
	}

	group := readGroup(t, fakeClient)
	if group.Status.GroupUID != testGroupUID {
		t.Errorf("status.groupUID = %q, want %q", group.Status.GroupUID, testGroupUID)
	}
	if group.Status.Members.Declared != 1 || group.Status.Members.Derived != 3 {
		t.Errorf("members = %+v, want 1 declared anchor and its three derived objects", group.Status.Members)
	}
	if group.Status.Members.UnlabelledWarnings != 0 {
		t.Errorf("unlabelledWarnings = %d, want 0", group.Status.Members.UnlabelledWarnings)
	}
	if group.Status.Phase != appv1.GroupPhaseReady {
		t.Errorf("phase = %q, want %q", group.Status.Phase, appv1.GroupPhaseReady)
	}
	if !controllerutil.ContainsFinalizer(group, Finalizer) {
		t.Error("the group has no finalizer, so it could be deleted before its last observation was recorded")
	}
	if lister.cluster != testCluster || lister.namespace != testNamespace {
		t.Errorf("the members were read from %s/%s, want %s/%s", lister.cluster, lister.namespace, testCluster, testNamespace)
	}

	declared := decodeDeclared(group.Annotations[DeclaredAnnotation])
	if len(declared) != 1 || declared[0].Name != "env-1" {
		t.Errorf("recorded members = %v, want the declared environment anchor env-1", declared)
	}
}

// An object that keeps existing without the label is reported; one that was
// deleted is not, because an ordinary deletion is not a mistake.
func TestReconcileReportsAMemberThatLostTheLabel(t *testing.T) {
	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{
		anchor("env-1", "env-uid", "node-mysql"),
		anchor("env-2", "env2-uid", "node-mysql"),
	}}
	r, fakeClient, recorder := newReconciler(t, lister)
	mustReconcile(t, r)

	// the label is removed from one member, the object stays
	lister.objects = []*unstructured.Unstructured{
		member("app.kubecube.io/v1", "AgentEnvironment", "env-1", "env-uid", nil),
		anchor("env-2", "env2-uid", "node-mysql"),
	}
	mustReconcile(t, r)

	group := readGroup(t, fakeClient)
	condition := conditionOf(group, MembershipStrippedCondition)
	if condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("membership stripped condition = %+v, want it true", condition)
	}
	if !strings.Contains(condition.Message, "AgentEnvironment demo-space1/env-1") {
		t.Errorf("condition message %q does not name the member", condition.Message)
	}
	if group.Status.Members.UnlabelledWarnings != 1 {
		t.Errorf("unlabelledWarnings = %d, want 1", group.Status.Members.UnlabelledWarnings)
	}
	if group.Status.Phase != appv1.GroupPhaseDegraded {
		t.Errorf("phase = %q, want %q", group.Status.Phase, appv1.GroupPhaseDegraded)
	}
	if event := nextEvent(recorder); !strings.Contains(event, MembershipStrippedCondition) {
		t.Errorf("event = %q, want a %s warning", event, MembershipStrippedCondition)
	}

	// a second pass over the same stripped member does not repeat the warning
	mustReconcile(t, r)
	if event := nextEvent(recorder); event != "" {
		t.Errorf("the warning was repeated: %q", event)
	}

	// a different stripped set is a new warning
	lister.objects = []*unstructured.Unstructured{
		member("app.kubecube.io/v1", "AgentEnvironment", "env-2", "env2-uid", nil),
		anchor("env-3", "env3-uid", "node-mysql"),
	}
	mustReconcile(t, r)
	if event := nextEvent(recorder); !strings.Contains(event, MembershipStrippedCondition) {
		t.Errorf("event = %q, want a warning for the changed stripped set", event)
	}

	// the deletion of a member is not a stripped label
	lister.objects = nil
	mustReconcile(t, r)
	group = readGroup(t, fakeClient)
	if group.Status.Members.UnlabelledWarnings != 0 {
		t.Errorf("a deleted member was reported as stripped: %+v", group.Status.Members)
	}
	if event := nextEvent(recorder); event != "" {
		t.Errorf("a deleted member produced a warning: %q", event)
	}
}

// The label coming back clears the condition, so recovery needs no manual edit.
func TestReconcileClearsTheConditionWhenTheLabelComesBack(t *testing.T) {
	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{anchor("env-1", "env-uid", "node-mysql")}}
	r, fakeClient, _ := newReconciler(t, lister)
	mustReconcile(t, r)

	lister.objects = []*unstructured.Unstructured{member("app.kubecube.io/v1", "AgentEnvironment", "env-1", "env-uid", nil)}
	mustReconcile(t, r)

	lister.objects = []*unstructured.Unstructured{anchor("env-1", "env-uid", "node-mysql")}
	mustReconcile(t, r)

	group := readGroup(t, fakeClient)
	if condition := conditionOf(group, MembershipStrippedCondition); condition == nil || condition.Status != metav1.ConditionFalse {
		t.Errorf("membership stripped condition = %+v, want it cleared", condition)
	}
	if group.Status.Members.UnlabelledWarnings != 0 || group.Status.Members.Declared != 1 {
		t.Errorf("members = %+v, want the member back and no warning", group.Status.Members)
	}
	if group.Status.Phase != appv1.GroupPhaseReady {
		t.Errorf("phase = %q, want %q", group.Status.Phase, appv1.GroupPhaseReady)
	}
}

// A cluster that cannot be read is not an empty cluster: the failure is returned
// and nothing is written down as if the scope had shrunk.
func TestReconcileRefusesToRecordAFailedRead(t *testing.T) {
	lister := &fakeMemberLister{err: context.DeadlineExceeded}
	r, fakeClient, _ := newReconciler(t, lister)

	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: testGroupName},
	}); err == nil {
		t.Fatal("a failed member read was recorded as the group's state")
	}

	group := readGroup(t, fakeClient)
	if group.Status.GroupUID != "" || group.Status.Members != (appv1.MemberSummary{}) {
		t.Errorf("status = %+v, want nothing recorded from a failed read", group.Status)
	}
}

// Deleting a group is not held forever: the controller records nothing else and
// lets the object go.
func TestReconcileReleasesADeletedGroup(t *testing.T) {
	lister := &fakeMemberLister{}
	r, fakeClient, _ := newReconciler(t, lister)
	mustReconcile(t, r)

	group := readGroup(t, fakeClient)
	if err := fakeClient.Delete(context.Background(), group); err != nil {
		t.Fatalf("cannot delete the group: %v", err)
	}

	mustReconcile(t, r)

	err := fakeClient.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testGroupName}, &appv1.ResourceGroup{})
	if err == nil {
		t.Fatal("the group is still held after its deletion")
	}
}

// The generated role is what the manager actually runs with; a missing /status
// or /finalizers rule would make the controller fail at runtime, not at build.
func TestGeneratedRoleCoversTheAgentResources(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "config", "rbac", "role.yaml")
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cannot read %s: %v", path, err)
	}
	var role rbacv1.ClusterRole
	if err := yaml.Unmarshal(payload, &role); err != nil {
		t.Fatalf("cannot parse %s: %v", path, err)
	}
	// Parse exact resource names independently of indentation and line endings.
	resources := sets.NewString()
	for _, rule := range role.Rules {
		if sets.NewString(rule.APIGroups...).Has("app.kubecube.io") && len(rule.Verbs) > 0 {
			resources.Insert(rule.Resources...)
		}
	}
	for _, resource := range []string{"resourcegroups", "agentsessions", "agentpermissions"} {
		for _, suffix := range []string{"", "/status", "/finalizers"} {
			if !resources.Has(resource + suffix) {
				t.Errorf("%s carries no rule for %s", path, resource+suffix)
			}
		}
	}
}

func conditionOf(group *appv1.ResourceGroup, conditionType string) *metav1.Condition {
	for i := range group.Status.Conditions {
		if group.Status.Conditions[i].Type == conditionType {
			return &group.Status.Conditions[i]
		}
	}
	return nil
}

func nextEvent(recorder *record.FakeRecorder) string {
	select {
	case event := <-recorder.Events:
		return event
	default:
		return ""
	}
}

// Ready is a condition, not a phase word: the three facts a reader needs — is
// the group usable, why not, what makes it usable — travel in the reason and
// message the K8s condition shape carries. The phase field stays for display,
// but the condition is what a reader consults, and the empty case is where the
// phase word said least.
func TestReconcileWritesAReadyConditionWithTheReason(t *testing.T) {
	// An empty group is not a healthy one: the condition says False and names
	// the one thing that makes it ready.
	lister := &fakeMemberLister{}
	r, fakeClient, _ := newReconciler(t, lister)
	mustReconcile(t, r)

	group := readGroup(t, fakeClient)
	condition := conditionOf(group, ReadyCondition)
	if condition == nil {
		t.Fatal("an empty group carried no ready condition, so a reader has only the phase word to guess from")
	}
	if condition.Status != metav1.ConditionFalse {
		t.Errorf("ready condition = %+v, want False for a group with nothing declared", condition)
	}
	if condition.Reason != "NoMembers" {
		t.Errorf("reason = %q, want NoMembers", condition.Reason)
	}
	if !strings.Contains(condition.Message, "bind an environment anchor") {
		t.Errorf("message = %q, want it to name the action that makes the group ready", condition.Message)
	}

	// Binding an environment anchor flips it, and the message stops carrying the advice.
	lister.objects = []*unstructured.Unstructured{anchor("env-1", "env-uid", "node-mysql")}
	mustReconcile(t, r)

	group = readGroup(t, fakeClient)
	condition = conditionOf(group, ReadyCondition)
	if condition == nil || condition.Status != metav1.ConditionTrue {
		t.Errorf("ready condition after a declaration = %+v, want True", condition)
	}
	if condition != nil && condition.Reason != "MembersDeclared" {
		t.Errorf("reason = %q, want MembersDeclared", condition.Reason)
	}

	// A degraded inventory turns it False again, naming what broke: the
	// condition carries the degradation rather than leaving it to a word.
	lister.objects = []*unstructured.Unstructured{member("app.kubecube.io/v1", "AgentEnvironment", "env-1", "env-uid", nil)}
	mustReconcile(t, r)

	group = readGroup(t, fakeClient)
	condition = conditionOf(group, ReadyCondition)
	if condition == nil || condition.Status != metav1.ConditionFalse {
		t.Errorf("ready condition after a lost label = %+v, want False", condition)
	}
	if condition != nil && condition.Reason != "InventoryDegraded" {
		t.Errorf("reason = %q, want InventoryDegraded: the detail is in the stripped and conflict conditions", condition.Reason)
	}
}

// A group's environment is where its namespace, project and cluster say it
// sits, and it is written down: every approval threshold in the platform reads
// this field, so a group that never recorded one would make every change and
// every request look like production.
func TestReconcileRecordsTheEnvironmentOfTheNamespace(t *testing.T) {
	viewer := &fakeNamespaceViewer{
		namespaceLabels: map[string]string{constants.EnvironmentLabel: "staging"},
	}
	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{anchor("env-1", "env-uid", "node-mysql")}}
	r, fakeClient, _ := newReconciler(t, lister)
	r.Namespaces = viewer

	mustReconcile(t, r)

	group := readGroup(t, fakeClient)
	if group.Status.Environment != appv1.EnvironmentStaging {
		t.Errorf("status.environment = %q, want %q: the namespace records one",
			group.Status.Environment, appv1.EnvironmentStaging)
	}
}

// Nothing labels a location, so the answer is production. Recording the default
// is what the field is for: an empty value is not "unknown", it is a threshold
// nobody can derive, and every reader treats a missing value as the strictest
// rule.
func TestReconcileRecordsProductionWhenNothingIsLabelled(t *testing.T) {
	viewer := &fakeNamespaceViewer{}
	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{anchor("env-1", "env-uid", "node-mysql")}}
	r, fakeClient, _ := newReconciler(t, lister)
	r.Namespaces = viewer

	mustReconcile(t, r)

	group := readGroup(t, fakeClient)
	if group.Status.Environment != appv1.EnvironmentProd {
		t.Errorf("status.environment = %q, want %q as the default",
			group.Status.Environment, appv1.EnvironmentProd)
	}
}

// A namespace that cannot be read does not discard the last recorded answer:
// the field is an observation, and a failed read is not an observation of
// "production".
func TestReconcileKeepsTheLastEnvironmentWhenTheNamespaceCannotBeRead(t *testing.T) {
	viewer := &fakeNamespaceViewer{err: context.DeadlineExceeded}
	lister := &fakeMemberLister{objects: []*unstructured.Unstructured{anchor("env-1", "env-uid", "node-mysql")}}
	r, fakeClient, _ := newReconciler(t, lister)
	r.Namespaces = viewer

	group := readGroup(t, fakeClient)
	group.Status.Environment = appv1.EnvironmentDev
	if err := fakeClient.Status().Update(context.Background(), group); err != nil {
		t.Fatalf("cannot seed the recorded environment: %v", err)
	}

	mustReconcile(t, r)

	if got := readGroup(t, fakeClient); got.Status.Environment != appv1.EnvironmentDev {
		t.Errorf("status.environment = %q, want the recorded %q kept",
			got.Status.Environment, appv1.EnvironmentDev)
	}
}

// fakeNamespaceViewer is the platform's own cluster, handed over directly.
type fakeNamespaceViewer struct {
	namespaceLabels map[string]string
	projectLabels   map[string]string
	clusterLabels   map[string]string
	err             error

	projectName string
	clusterName string
}

func (f *fakeNamespaceViewer) NamespaceLabels(_ context.Context, _, _ string) (map[string]string, error) {
	return f.namespaceLabels, f.err
}

func (f *fakeNamespaceViewer) ProjectLabels(_ context.Context, _ string) (map[string]string, error) {
	return f.projectLabels, f.err
}

func (f *fakeNamespaceViewer) ClusterLabels(_ context.Context, _ string) (map[string]string, error) {
	return f.clusterLabels, f.err
}
