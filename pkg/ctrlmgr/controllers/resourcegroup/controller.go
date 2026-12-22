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

// Package resourcegroup observes a group's membership.
//
// A group is a container a person fills: its members are the objects a human
// labelled with the group's UID, plus the objects those members own. Nothing
// here creates, updates or deletes a member; the controller reads a cluster and
// records what it saw, because the group's scope is only trustworthy when a
// person can see what the platform thinks it holds and correct it.
package resourcegroup

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ctrlmgr/options"
	rg "github.com/kubecube-io/kubecube/pkg/resourcegroup"
)

const (
	// Finalizer holds a group until its last observation is recorded. The
	// controller writes only status and its own bookkeeping annotation, so the
	// finalizer is what makes a delete wait for one last look rather than racing
	// it.
	Finalizer = "resourcegroup.finalizers.kubecube.io"

	// DeclaredAnnotation records the members one pass found declared, so the
	// next pass can tell an object that lost the label (still there, no label)
	// from one that was deleted (not there at all). The frozen status schema
	// carries only counts, and a count cannot say which member lost its label.
	DeclaredAnnotation = "kubecube.io/resource-group-declared"

	// MembershipStrippedCondition reports declared members that stopped carrying
	// the group label. Losing the label takes an object out of scope, and the
	// platform reports that instead of re-labelling: a CI run applying a manifest
	// without the label is the ordinary case, and only the object's owner knows
	// whether it still belongs.
	MembershipStrippedCondition = "MembershipStripped"

	// InventoryConflictedCondition reports walks that stopped at an object
	// another group declared. It is reported rather than resolved, because two
	// groups claiming one object means one declaration is wrong.
	InventoryConflictedCondition = "InventoryConflicted"

	// ReadyCondition is the standard-condition answer to "is this group
	// usable": True once members are declared, False with a reason and a
	// message naming the next action while they are not. The phase field stays
	// for display, but the reason and message are what a reader — a person or a
	// model — consults, because "Pending" alone is a word to guess at, not an
	// instruction.
	ReadyCondition = "Ready"

	// resyncInterval is how often a group is looked at even when the group object
	// did not change. An object losing its label changes no group field, so a
	// label removal would otherwise only be noticed when something else moved.
	// The acceptance path asks for the stripped condition within 30s.
	resyncInterval = 30 * time.Second

	// membersNamedInMessage bounds how many members a condition message names, so
	// a group with a thousand stripped members still produces a readable one.
	membersNamedInMessage = 5

	// annotationSeparator joins the four parts of one recorded member. None of
	// the parts (API version, kind, namespace, name) contains it.
	annotationSeparator = "|"
)

//+kubebuilder:rbac:groups=app.kubecube.io,resources=resourcegroups,verbs=get;list;watch;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=resourcegroups/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=app.kubecube.io,resources=resourcegroups/finalizers,verbs=update
//+kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// Reconciler observes one group's membership.
type Reconciler struct {
	client.Client

	// Members reads the objects of one namespace from the cluster the group's
	// members live in. The pivot's own client cannot: a group names a member
	// cluster, and its objects live there.
	Members MemberLister

	// Namespaces reads where the group sits: the labels of its namespace, its
	// project and its cluster. Without it the environment stays whatever was
	// recorded last, because a threshold is not something to guess at.
	Namespaces LocationReader

	// Recorder carries the warning a stripped membership produces.
	Recorder record.EventRecorder
}

// Reconcile records what a group holds.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	group := &appv1.ResourceGroup{}
	if err := r.Get(ctx, req.NamespacedName, group); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !group.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.removeFinalizer(ctx, req.NamespacedName)
	}

	if err := r.ensureFinalizer(ctx, req.NamespacedName); err != nil {
		return ctrl.Result{}, err
	}

	// The group's UID is the scope key every member carries, so it is written
	// down before anything is looked up by it.
	if group.Status.GroupUID == "" && group.UID != "" {
		group.Status.GroupUID = string(group.UID)
	}

	return r.observe(ctx, group)
}

// observe computes the membership and records it.
func (r *Reconciler) observe(ctx context.Context, group *appv1.ResourceGroup) (ctrl.Result, error) {
	groupUID := group.Status.GroupUID
	if groupUID == "" {
		return ctrl.Result{}, fmt.Errorf("resource group %s/%s has no UID, so its members cannot be found", group.Namespace, group.Name)
	}
	if r.Members == nil {
		return ctrl.Result{}, fmt.Errorf("resource group %s/%s cannot be observed: no member lister is configured", group.Namespace, group.Name)
	}

	// The members live in the group's logical member namespace. A namespace-grain
	// group's metadata.namespace is the synthetic pivot storage key, so the member
	// namespace is read from its address annotation; a missing or mismatched
	// annotation fails the pass rather than walking the storage namespace or
	// silently recording an empty scope. A cluster-grain group resolves to its own
	// namespace, exactly as before.
	namespace, err := agentgrain.TargetNamespaceOfGroup(group)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("resource group %s/%s has no address to observe: %w",
			group.Namespace, group.Name, err)
	}

	objects, err := r.Members.List(ctx, group.Spec.Cluster, namespace)
	if err != nil {
		// A cluster that cannot be read is not an empty cluster. Recording the
		// failure as "no members" would silently shrink a scope, so the reconcile
		// fails and is retried instead.
		return ctrl.Result{}, fmt.Errorf("cannot list the members of resource group %s/%s in namespace %q: %w",
			group.Namespace, group.Name, namespace, err)
	}

	inventory := rg.TakeInventory(objects, groupUID)
	declared := inventory.Declared
	previous := decodeDeclared(group.Annotations[DeclaredAnnotation])
	stripped := lostLabel(previous, declared, objects)

	status := group.Status
	status.GroupUID = groupUID
	status.ObservedGeneration = group.Generation
	status.Members = appv1.MemberSummary{
		Declared:           len(inventory.Declared),
		Derived:            len(inventory.Derived),
		UnlabelledWarnings: len(stripped),
	}
	// Where the group sits decides every approval threshold in the platform, so
	// it is recorded here rather than derived again by each reader. An
	// unanswered read keeps the last answer instead of asserting production.
	if environment, answered := r.environmentOf(ctx, group); answered {
		status.Environment = environment
	}
	status.Phase = phaseOf(inventory, len(stripped))
	r.setMembershipCondition(group, &status, stripped)
	setConflictedCondition(group, &status, inventory.Conflicts)
	setReadyCondition(group, &status, len(inventory.Declared), len(stripped), len(inventory.Conflicts))

	if err := r.persist(ctx, client.ObjectKeyFromObject(group), encodeDeclared(declared), status); err != nil {
		return ctrl.Result{}, err
	}

	// The next look happens on the resync interval, because a label removal
	// changes nothing about the group object and so never triggers a watch.
	return ctrl.Result{RequeueAfter: resyncInterval}, nil
}

// lostLabel answers which previously declared members still exist but no longer
// carry the label. A member that was deleted is not "stripped": it left the
// group the way it was meant to, and reporting it as a warning would make every
// ordinary deletion look like a mistake.
func lostLabel(previous, declared []rg.Ref, objects []*unstructured.Unstructured) []rg.Ref {
	stripped := rg.Stripped(previous, declared)
	if len(stripped) == 0 {
		return nil
	}

	present := make(map[rg.Ref]bool, len(objects))
	for _, object := range objects {
		if object == nil {
			continue
		}
		present[rg.RefOf(object)] = true
	}

	kept := make([]rg.Ref, 0, len(stripped))
	for _, ref := range stripped {
		if present[ref] {
			kept = append(kept, ref)
		}
	}
	return kept
}

// phaseOf reads the group's phase off what it holds.
//
// Pending is a group nobody has declared a member into yet. Degraded says the
// record is not trustworthy as it stands: a member lost its label, or a walk met
// another group's member. Ready says the scope was observed cleanly.
func phaseOf(inventory rg.Inventory, stripped int) appv1.GroupPhase {
	if stripped > 0 || len(inventory.Conflicts) > 0 {
		return appv1.GroupPhaseDegraded
	}
	if len(inventory.Declared) == 0 {
		return appv1.GroupPhasePending
	}
	return appv1.GroupPhaseReady
}

// setMembershipCondition writes the stripped condition and emits one warning
// event per new set of stripped members.
func (r *Reconciler) setMembershipCondition(group *appv1.ResourceGroup, status *appv1.ResourceGroupStatus, stripped []rg.Ref) {
	previous := meta.FindStatusCondition(status.Conditions, MembershipStrippedCondition)

	if len(stripped) == 0 {
		if previous == nil {
			return
		}
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               MembershipStrippedCondition,
			Status:             metav1.ConditionFalse,
			Reason:             "AllMembersLabelled",
			Message:            "every declared member still carries the group label",
			ObservedGeneration: group.Generation,
		})
		return
	}

	message := strippedMessage(stripped)
	// Read the previous state before SetStatusCondition updates the condition in
	// place: the pointer it returns aliases the slice element the write replaces.
	alreadyReported := previous != nil && previous.Status == metav1.ConditionTrue && previous.Message == message

	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               MembershipStrippedCondition,
		Status:             metav1.ConditionTrue,
		Reason:             "MemberLostLabel",
		Message:            message,
		ObservedGeneration: group.Generation,
	})

	// The condition is refreshed on every resync; the warning is not. Emitting it
	// again for the same set would bury a real removal under repeats.
	if r.Recorder == nil || alreadyReported {
		return
	}
	r.Recorder.Event(group, corev1.EventTypeWarning, MembershipStrippedCondition, message)
}

// setReadyCondition states whether the group is usable, in the K8s condition
// shape a reader does not have to guess at.
//
// The phase field carries the same three answers as one word each, and the word
// is where the reading went wrong: "Pending" reads like the Kubernetes kind,
// one that moves on its own, while a group's pending state ends only when a
// person declares a member. The condition says so — the reason names the state
// and the message names the action — and the degraded case points at the
// stripped and conflict conditions that carry the detail.
func setReadyCondition(group *appv1.ResourceGroup, status *appv1.ResourceGroupStatus, declared, stripped, conflicts int) {
	var reason, message string
	conditionTrue := false

	switch {
	case stripped > 0 || conflicts > 0:
		reason = "InventoryDegraded"
		message = "the inventory is not trustworthy: a member lost its label or another group's member stopped the walk; see the membership-stripped and inventory-conflict conditions"
	case declared == 0:
		reason = "NoMembers"
		message = "no member is declared into this group yet, so its members reach nothing: declare a member (label an existing namespaced Kubernetes or custom resource, or bind an environment anchor) and the group becomes ready"
	default:
		reason = "MembersDeclared"
		message = fmt.Sprintf("%d declared member(s) and their owner chains are the group's reach", declared)
		conditionTrue = true
	}

	previous := meta.FindStatusCondition(status.Conditions, ReadyCondition)
	if previous != nil && previous.Status == conditionStatus(conditionTrue) && previous.Reason == reason && previous.Message == message {
		return
	}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               ReadyCondition,
		Status:             conditionStatus(conditionTrue),
		Reason:             reason,
		Message:            message,
		ObservedGeneration: group.Generation,
	})
}

func conditionStatus(ready bool) metav1.ConditionStatus {
	if ready {
		return metav1.ConditionTrue
	}
	return metav1.ConditionFalse
}

// setConflictedCondition records walks that another group's member stopped.
func setConflictedCondition(group *appv1.ResourceGroup, status *appv1.ResourceGroupStatus, conflicts []rg.Conflict) {
	if len(conflicts) == 0 {
		if meta.FindStatusCondition(status.Conditions, InventoryConflictedCondition) == nil {
			return
		}
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               InventoryConflictedCondition,
			Status:             metav1.ConditionFalse,
			Reason:             "NoConflict",
			Message:            "no membership walk met another group's member",
			ObservedGeneration: group.Generation,
		})
		return
	}

	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:   InventoryConflictedCondition,
		Status: metav1.ConditionTrue,
		Reason: "MembershipConflict",
		Message: fmt.Sprintf("%d membership walk(s) stopped at an object another group declared, the first at %s",
			len(conflicts), conflicts[0].At),
		ObservedGeneration: group.Generation,
	})
}

// strippedMessage names the members a person has to look at.
func strippedMessage(stripped []rg.Ref) string {
	names := make([]string, 0, membersNamedInMessage)
	for i, ref := range stripped {
		if i == membersNamedInMessage {
			break
		}
		names = append(names, ref.String())
	}

	message := fmt.Sprintf("%d declared member(s) no longer carry the %s label: %s",
		len(stripped), rg.Label, strings.Join(names, ", "))
	if len(stripped) > membersNamedInMessage {
		message += fmt.Sprintf(", and %d more", len(stripped)-membersNamedInMessage)
	}
	return message
}

// encodeDeclared writes the declared members into one annotation value.
//
// The encoding is sorted so two passes that found the same members write the
// same string and produce no update.
func encodeDeclared(refs []rg.Ref) string {
	values := make([]string, 0, len(refs))
	for _, ref := range refs {
		values = append(values, strings.Join([]string{ref.APIVersion, ref.Kind, ref.Namespace, ref.Name}, annotationSeparator))
	}
	sort.Strings(values)

	// Marshalling a []string cannot fail.
	payload, _ := json.Marshal(values)
	return string(payload)
}

// decodeDeclared reads the members the previous pass recorded.
func decodeDeclared(value string) []rg.Ref {
	if value == "" {
		return nil
	}

	var values []string
	if err := json.Unmarshal([]byte(value), &values); err != nil {
		clog.Warn("resourcegroup: cannot read the recorded members: %v", err)
		return nil
	}

	refs := make([]rg.Ref, 0, len(values))
	for _, value := range values {
		parts := strings.Split(value, annotationSeparator)
		if len(parts) != 4 {
			clog.Warn("resourcegroup: the recorded member %q is not a reference", value)
			continue
		}
		refs = append(refs, rg.Ref{APIVersion: parts[0], Kind: parts[1], Namespace: parts[2], Name: parts[3]})
	}
	return refs
}

// persist writes the status and then the declared set.
//
// The status goes first: the condition and the warning are what a person sees, so
// a failure between the two writes must leave the observation visible rather than
// recorded only in the controller's own bookkeeping. Writing the status again on
// the retry is idempotent, and the warning is not repeated because the condition
// message is unchanged.
func (r *Reconciler) persist(ctx context.Context, key types.NamespacedName, declared string, status appv1.ResourceGroupStatus) error {
	if err := r.writeStatus(ctx, key, status); err != nil {
		return err
	}
	return r.recordDeclared(ctx, key, declared)
}

func (r *Reconciler) recordDeclared(ctx context.Context, key types.NamespacedName, declared string) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		group := &appv1.ResourceGroup{}
		if err := r.Get(ctx, key, group); err != nil {
			return client.IgnoreNotFound(err)
		}
		if group.Annotations[DeclaredAnnotation] == declared {
			return nil
		}
		if group.Annotations == nil {
			group.Annotations = make(map[string]string, 1)
		}
		group.Annotations[DeclaredAnnotation] = declared
		return r.Update(ctx, group)
	})
}

func (r *Reconciler) writeStatus(ctx context.Context, key types.NamespacedName, status appv1.ResourceGroupStatus) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		group := &appv1.ResourceGroup{}
		if err := r.Get(ctx, key, group); err != nil {
			return client.IgnoreNotFound(err)
		}
		if reflect.DeepEqual(group.Status, status) {
			return nil
		}
		group.Status = status
		return r.Status().Update(ctx, group)
	})
}

func (r *Reconciler) ensureFinalizer(ctx context.Context, key types.NamespacedName) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		group := &appv1.ResourceGroup{}
		if err := r.Get(ctx, key, group); err != nil {
			return client.IgnoreNotFound(err)
		}
		if controllerutil.ContainsFinalizer(group, Finalizer) {
			return nil
		}
		controllerutil.AddFinalizer(group, Finalizer)
		return r.Update(ctx, group)
	})
}

func (r *Reconciler) removeFinalizer(ctx context.Context, key types.NamespacedName) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		group := &appv1.ResourceGroup{}
		if err := r.Get(ctx, key, group); err != nil {
			return client.IgnoreNotFound(err)
		}
		if !controllerutil.ContainsFinalizer(group, Finalizer) {
			return nil
		}
		clog.Info("resourcegroup: releasing group %s/%s", group.Namespace, group.Name)
		controllerutil.RemoveFinalizer(group, Finalizer)
		return r.Update(ctx, group)
	})
}

// SetupWithManager sets up the controller with the Manager.
func SetupWithManager(mgr ctrl.Manager, _ *options.Options) error {
	r := &Reconciler{
		Client:     mgr.GetClient(),
		Members:    ClusterLister{Clients: clients.Interface()},
		Namespaces: ClusterLocationReader{Clients: clients.Interface()},
		Recorder:   mgr.GetEventRecorderFor("resourcegroup-controller"),
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&appv1.ResourceGroup{}).
		Complete(r)
}
