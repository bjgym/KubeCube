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
	replica "github.com/kubecube-io/kubecube/pkg/sandbox"
	"os"
	"strings"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

const (
	// SandboxProvisioningCondition says the session's namespace and its three
	// companions are being created, which is the ordinary first pass.
	SandboxProvisioningCondition = "SandboxProvisioning"

	// SandboxRBACPendingCondition says the sandbox exists but its owner cannot
	// write in it yet: the member-side RoleBinding the warden spreads into a
	// project's namespaces is written asynchronously, and the session is not
	// made Ready until a SubjectAccessReview says the owner may create
	// ConfigMaps there.
	SandboxRBACPendingCondition = "SandboxRBACPending"

	// SandboxReplacedCondition records that the sandbox namespace a session had
	// been given no longer exists under the same UID. The session is given a new
	// one, and the token issued against the old UID stops verifying (N14).
	SandboxReplacedCondition = "SandboxReplaced"

	// SandboxObjectConflictCondition says the namespace the session would use
	// already exists and is not this session's sandbox. It is not adopted: a
	// namespace created by somebody else carries no promise about what is in it.
	SandboxObjectConflictCondition = "SandboxObjectConflict"

	// sandboxRBACTimeout is how long the controller waits for the owner's RBAC
	// to appear before it says so loudly. The session stays Pending: the CRD's
	// phase set has no Degraded value, so the slowness is recorded on the
	// condition rather than invented as a phase.
	sandboxRBACTimeout = 5 * time.Minute

	// sandboxObjectsNotCreatedReason is the SandboxProvisioning condition
	// reason used when creating the sandbox's LimitRange, ResourceQuota or
	// NetworkPolicy failed. The message is the admission or API error verbatim,
	// so an operator does not have to infer it from cube logs.
	sandboxObjectsNotCreatedReason = "SandboxObjectsNotCreated"

	// sandboxSweepInterval is how often a Ready sandbox is looked at even when
	// nothing about the session changed: it is when a lock object left behind by
	// a crashed process is cleared and when a smoke test's Job is read.
	sandboxSweepInterval = time.Minute

	// smokePollInterval is how often a session with a running smoke test is
	// looked at.
	smokePollInterval = 5 * time.Second

	// staleLockAge is how old a sandbox lock has to be before the controller
	// removes it. The executor deletes its own lock; this only clears one a
	// crashed process left.
	staleLockAge = 5 * time.Minute

	// maxSmokeTests bounds the record list on the session, newest last.
	maxSmokeTests = 8
)

// Names of the objects a sandbox is made of. They are constants because the
// executor reads some of them back (the lock) and a second literal is how the
// two sides drift.
const (
	limitRangeName    = "sandbox-limits"
	resourceQuotaName = "sandbox-quota"
	networkPolicyName = "sandbox-deny"
)

// defaultSandboxQuota is what a sandbox may consume when nobody caps it further.
// It is the first of the three ceilings D4 takes the minimum of.
var defaultSandboxQuota = corev1.ResourceList{
	corev1.ResourceRequestsCPU:    resource.MustParse("1"),
	corev1.ResourceRequestsMemory: resource.MustParse("1Gi"),
	corev1.ResourceLimitsCPU:      resource.MustParse("2"),
	corev1.ResourceLimitsMemory:   resource.MustParse("2Gi"),
	corev1.ResourcePods:           resource.MustParse("20"),
}

// SandboxCluster is the member cluster's side of a sandbox: the objects the
// controller creates for one session and the one question it asks about the
// owner's RBAC.
//
// It is an interface because the pivot's own client cannot reach a member
// cluster and because a unit test supplies the answers directly instead of
// standing up a cluster.
type SandboxCluster interface {
	GetNamespace(ctx context.Context, cluster, name string) (*corev1.Namespace, error)
	CreateNamespace(ctx context.Context, cluster string, namespace *corev1.Namespace) error
	CreateLimitRange(ctx context.Context, cluster string, limitRange *corev1.LimitRange) error
	CreateResourceQuota(ctx context.Context, cluster string, quota *corev1.ResourceQuota) error
	CreateNetworkPolicy(ctx context.Context, cluster string, policy *networkingv1.NetworkPolicy) error
	DeleteNamespace(ctx context.Context, cluster, name string) error
	GetConfigMap(ctx context.Context, cluster, namespace, name string) (*corev1.ConfigMap, error)
	DeleteConfigMap(ctx context.Context, cluster, namespace, name string) error
	GetJob(ctx context.Context, cluster, namespace, name string) (*batchv1.Job, error)
	CanCreateConfigMaps(ctx context.Context, cluster, namespace, user string) (bool, string, error)
}

// memberSandboxCluster is the SandboxCluster the controller runs with: the
// platform's own client for the member cluster, which is the credential the
// member-side Role and ClusterRole grants were written for.
type memberSandboxCluster struct {
	Clients clients.Clients
}

func (m memberSandboxCluster) kube(cluster string) (client.Client, kubernetes.Interface, error) {
	if m.Clients == nil {
		return nil, nil, fmt.Errorf("no client set is configured")
	}
	cli := m.Clients.Kubernetes(cluster)
	if cli == nil {
		return nil, nil, fmt.Errorf("cluster %q has no client", cluster)
	}
	return cli.Direct(), cli.ClientSet(), nil
}

func (m memberSandboxCluster) GetNamespace(ctx context.Context, cluster, name string) (*corev1.Namespace, error) {
	c, _, err := m.kube(cluster)
	if err != nil {
		return nil, err
	}
	namespace := &corev1.Namespace{}
	if err := c.Get(ctx, types.NamespacedName{Name: name}, namespace); err != nil {
		return nil, err
	}
	return namespace, nil
}

func (m memberSandboxCluster) CreateNamespace(ctx context.Context, cluster string, namespace *corev1.Namespace) error {
	c, _, err := m.kube(cluster)
	if err != nil {
		return err
	}
	return ignoreAlreadyExists(c.Create(ctx, namespace))
}

func (m memberSandboxCluster) CreateLimitRange(ctx context.Context, cluster string, limitRange *corev1.LimitRange) error {
	c, _, err := m.kube(cluster)
	if err != nil {
		return err
	}
	return ignoreAlreadyExists(c.Create(ctx, limitRange))
}

func (m memberSandboxCluster) CreateResourceQuota(ctx context.Context, cluster string, quota *corev1.ResourceQuota) error {
	c, _, err := m.kube(cluster)
	if err != nil {
		return err
	}
	return ignoreAlreadyExists(c.Create(ctx, quota))
}

func (m memberSandboxCluster) CreateNetworkPolicy(ctx context.Context, cluster string, policy *networkingv1.NetworkPolicy) error {
	c, _, err := m.kube(cluster)
	if err != nil {
		return err
	}
	createErr := c.Create(ctx, policy)
	if createErr == nil {
		return nil
	}
	if !apierrors.IsAlreadyExists(createErr) {
		return createErr
	}
	existing := &networkingv1.NetworkPolicy{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(policy), existing); err != nil {
		return err
	}
	desired := policy.DeepCopy()
	desired.ResourceVersion = existing.ResourceVersion
	desired.UID = existing.UID
	desired.CreationTimestamp = existing.CreationTimestamp
	return c.Update(ctx, desired)
}

func (m memberSandboxCluster) DeleteNamespace(ctx context.Context, cluster, name string) error {
	c, _, err := m.kube(cluster)
	if err != nil {
		return err
	}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
	return client.IgnoreNotFound(c.Delete(ctx, namespace))
}

func (m memberSandboxCluster) GetConfigMap(ctx context.Context, cluster, namespace, name string) (*corev1.ConfigMap, error) {
	c, _, err := m.kube(cluster)
	if err != nil {
		return nil, err
	}
	configMap := &corev1.ConfigMap{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, configMap); err != nil {
		return nil, err
	}
	return configMap, nil
}

func (m memberSandboxCluster) DeleteConfigMap(ctx context.Context, cluster, namespace, name string) error {
	c, _, err := m.kube(cluster)
	if err != nil {
		return err
	}
	configMap := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
	return client.IgnoreNotFound(c.Delete(ctx, configMap))
}

func (m memberSandboxCluster) GetJob(ctx context.Context, cluster, namespace, name string) (*batchv1.Job, error) {
	c, _, err := m.kube(cluster)
	if err != nil {
		return nil, err
	}
	job := &batchv1.Job{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, job); err != nil {
		return nil, err
	}
	return job, nil
}

func (m memberSandboxCluster) CanCreateConfigMaps(ctx context.Context, cluster, namespace, user string) (bool, string, error) {
	_, clientset, err := m.kube(cluster)
	if err != nil {
		return false, "", err
	}
	review := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: user,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace,
				Verb:      "create",
				Resource:  "configmaps",
			},
		},
	}
	answer, err := clientset.AuthorizationV1().SubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return false, "", fmt.Errorf("checking whether %q may create configmaps in %q: %w", user, namespace, err)
	}
	if answer.Status.Allowed {
		return true, "", nil
	}
	reason := answer.Status.Reason
	if reason == "" {
		reason = "the member cluster's authorization model refused the request"
	}
	return false, reason, nil
}

// ignoreAlreadyExists reads a create that found the object already there as
// success: every object of a sandbox is created from facts that do not change,
// so a repeat pass has nothing left to do.
func ignoreAlreadyExists(err error) error {
	if err == nil || isAlreadyExists(err) {
		return nil
	}
	return err
}

// ensureSandbox advances a sandbox session.
//
// The order is fixed: the namespace exists, its companions exist, the owner can
// write in it, and only then is the session Ready. The last step is the one that
// cannot be assumed — the RoleBinding that gives the owner its grant is written
// by another controller — so it is asked about with a SubjectAccessReview rather
// than inferred from the namespace existing.
func (r *Reconciler) ensureSandbox(ctx context.Context, session *appv1.AgentSession, now time.Time) (ctrl.Result, error) {
	scope, _ := session.EffectiveScope()
	if scope.Kind != appv1.SessionScopeKindResourceGroup {
		return r.holdScopeUnsupported(ctx, session, "SandboxNotSupported",
			"only a resource-group session can have a sandbox; tenant and project sessions are for reading and requesting access")
	}
	// A namespace-grain session never gets a sandbox namespace. The API refuses
	// the mode and the controller's observe path holds the session Pending; this
	// guard is the last line so no future caller of ensureSandbox can create a
	// member namespace for a grain session even if the session reached this path.
	if grainSession(session) {
		reason, message, unsupported := grainUnsupportedOf(session)
		if !unsupported {
			reason = "SandboxNotSupported"
			message = "namespace-grain workspaces support readonly sessions only; no sandbox namespace is created for a grain session"
		}
		return r.holdGrainUnsupported(ctx, session, reason, message)
	}

	group, reason, err := r.groupOf(ctx, session)
	if err != nil {
		return ctrl.Result{}, err
	}
	if group == nil {
		return r.sandboxWithoutGroup(ctx, session, reason)
	}
	if r.Sandbox == nil {
		return ctrl.Result{}, fmt.Errorf("the session %s/%s cannot be given a sandbox: no member cluster client is configured", session.Namespace, session.Name)
	}

	groupRef := groupRefOfSession(session)
	cluster := groupRef.Cluster
	if cluster == "" {
		return ctrl.Result{}, r.holdSandbox(ctx, session, SandboxProvisioningCondition, "NoCluster",
			"the session names no cluster, so no sandbox can be created for it")
	}

	managed := session.Annotations[replica.ReplicaSelection] != ""
	if managed && session.Status.ExpiresAt != nil && !replica.IsolationAvailable(cluster) {
		if session.Status.SandboxNamespaceUID != "" {
			return ctrl.Result{}, r.expire(ctx, session)
		}
		return ctrl.Result{RequeueAfter: groupLookupInterval}, r.holdSandbox(ctx, session, SandboxProvisioningCondition, "IsolationUnavailable", "Cluster network and runtime isolation must be verified before provisioning")
	}
	if managed && session.Status.ExpiresAt == nil {
		status := session.Status
		setSessionExpiry(session, group, now, &status)
		status.SandboxExpiresAt = status.ExpiresAt.DeepCopy()
		return ctrl.Result{Requeue: true}, r.writeStatus(ctx, client.ObjectKeyFromObject(session), status)
	}
	namespaceName := resourcegroup.SandboxNamespaceName(session.Name)

	// The sandbox is labelled from the namespace of the group's space, because
	// the quota chain and the ownership labels are facts of that namespace. They
	// are read live rather than copied from the session: a session records the
	// group by UID, not the tenancy of a namespace.
	space, err := r.Sandbox.GetNamespace(ctx, cluster, groupRef.Namespace)
	if err != nil {
		if isNotFound(err) {
			return ctrl.Result{RequeueAfter: groupLookupInterval}, r.holdSandbox(ctx, session, SandboxProvisioningCondition,
				"SpaceUnavailable", fmt.Sprintf("the namespace %q of the group is not in cluster %q", groupRef.Namespace, cluster))
		}
		return ctrl.Result{}, fmt.Errorf("reading the group's namespace %q in cluster %q: %w", groupRef.Namespace, cluster, err)
	}

	tenant, hasTenant := ownership.TenantOf(space)
	project, hasProject := ownership.ProjectOf(space)
	if !hasTenant || !hasProject {
		return ctrl.Result{RequeueAfter: groupLookupInterval}, r.holdSandbox(ctx, session, SandboxProvisioningCondition,
			"SpaceUnlabelled", fmt.Sprintf("the namespace %q carries no tenant and project labels, so a sandbox cannot inherit its quota", space.Name))
	}

	sandbox, err := r.Sandbox.GetNamespace(ctx, cluster, namespaceName)
	switch {
	case isNotFound(err):
		if managed && session.Status.SandboxNamespaceUID != "" {
			return ctrl.Result{}, r.expire(ctx, session)
		}
		namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   namespaceName,
			Labels: resourcegroup.SandboxNamespaceLabels(tenant, project, string(session.UID)),
		}}
		if session.Annotations[replica.ReplicaSelection] != "" {
			namespace.Labels["pod-security.kubernetes.io/enforce"] = "restricted"
		}
		if err := r.Sandbox.CreateNamespace(ctx, cluster, namespace); err != nil {
			return ctrl.Result{}, fmt.Errorf("creating the sandbox namespace %q: %w", namespaceName, err)
		}
		clog.Info("agentsession: created sandbox %s for session %s/%s", namespaceName, session.Namespace, session.Name)
		// The namespace is created; its companions and the RBAC check are the
		// next pass, which is not a poll but the consequence of an object
		// appearing.
		return ctrl.Result{RequeueAfter: time.Second}, r.holdSandbox(ctx, session, SandboxProvisioningCondition, "NamespaceCreated",
			fmt.Sprintf("the sandbox namespace %q was created", namespaceName))
	case err != nil:
		return ctrl.Result{}, fmt.Errorf("reading the sandbox namespace %q: %w", namespaceName, err)
	}

	// A namespace under the session's sandbox name that is not this session's
	// sandbox is never adopted.
	if got := sandbox.Labels[resourcegroup.SandboxLabel]; got != string(session.UID) {
		return ctrl.Result{RequeueAfter: groupLookupInterval}, r.holdSandbox(ctx, session, SandboxObjectConflictCondition, "NotThisSessionsSandbox",
			fmt.Sprintf("the namespace %q carries sandbox label %q, and this session is %q", namespaceName, got, session.UID))
	}

	status := session.Status
	replaced := status.SandboxNamespaceUID != "" && status.SandboxNamespaceUID != string(sandbox.UID)
	if managed && (replaced || sandbox.DeletionTimestamp != nil || sandbox.Labels["pod-security.kubernetes.io/enforce"] != "restricted") {
		return ctrl.Result{}, r.expire(ctx, session)
	}
	if replaced {
		// The sandbox the session was given is gone and its name was reused. The
		// token issued against the old UID must stop verifying, which is what
		// clearing the jti and rewriting the UID does (N14).
		clog.Warn("agentsession: sandbox %s of session %s/%s was replaced (uid %s -> %s)",
			namespaceName, session.Namespace, session.Name, status.SandboxNamespaceUID, sandbox.UID)
		status.TokenJTI = ""
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               SandboxReplacedCondition,
			Status:             metav1.ConditionTrue,
			Reason:             "SandboxRecreated",
			Message:            fmt.Sprintf("the sandbox namespace was recreated under UID %s, and the token issued for the old one no longer verifies", sandbox.UID),
			ObservedGeneration: session.Generation,
		})
	}
	status.SandboxNamespace = namespaceName
	status.SandboxNamespaceUID = string(sandbox.UID)

	if err := r.ensureSandboxObjects(ctx, cluster, namespaceName, tenant, project, group, session); err != nil {
		if recordErr := r.recordSandboxObjectsFailure(ctx, session, err); recordErr != nil {
			return ctrl.Result{}, fmt.Errorf("%v (recording the failure on the session: %w)", err, recordErr)
		}
		return ctrl.Result{}, err
	}
	// The objects exist now. Any failure recorded for a previous pass is stale
	// and must not keep pointing at an admission error the next pass may not hit.
	meta.RemoveStatusCondition(&status.Conditions, SandboxProvisioningCondition)

	allowed, reason, err := r.Sandbox.CanCreateConfigMaps(ctx, cluster, namespaceName, session.Spec.Owner.User)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !allowed {
		status.Phase = appv1.SessionPhasePending
		status.ObservedGeneration = session.Generation
		condition := metav1.Condition{
			Type:               SandboxRBACPendingCondition,
			Status:             metav1.ConditionTrue,
			Reason:             "WaitingForOwnerRBAC",
			Message:            fmt.Sprintf("the owner %q cannot create configmaps in the sandbox yet: %s", session.Spec.Owner.User, reason),
			ObservedGeneration: session.Generation,
		}
		backoff := rbacBackoff(session, now)
		if now.Sub(session.CreationTimestamp.Time) >= sandboxRBACTimeout {
			condition.Reason = "OwnerRBACTimeout"
			condition.Message = fmt.Sprintf("the owner %q still cannot create configmaps in the sandbox after %s: %s",
				session.Spec.Owner.User, sandboxRBACTimeout, reason)
			backoff = groupLookupInterval
		}
		meta.SetStatusCondition(&status.Conditions, condition)
		if err := r.writeStatus(ctx, client.ObjectKeyFromObject(session), status); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: backoff}, nil
	}

	if session.Annotations[replica.ReplicaSelection] != "" {
		state := session.DeepCopy()
		state.Status = status
		setSessionExpiry(session, group, now, &state.Status)
		state.Status.SandboxExpiresAt = state.Status.ExpiresAt.DeepCopy()
		if err := r.provisionReplicas(ctx, state, group); err != nil {
			if recordErr := r.recordSandboxObjectsFailure(ctx, state, err); recordErr != nil {
				return ctrl.Result{}, recordErr
			}
			return ctrl.Result{RequeueAfter: groupLookupInterval}, nil
		}
		status = state.Status
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{Type: replica.Initialized, Status: metav1.ConditionTrue, Reason: "ReplicaBaselineCreated", Message: "Initial business replicas are recorded", ObservedGeneration: session.Generation})
	}
	status.Phase = appv1.SessionPhaseReady
	status.ObservedGeneration = session.Generation
	setSessionExpiry(session, group, now, &status)
	status.SandboxExpiresAt = sandboxExpiresAtOf(session, status.ExpiresAt.Time, now)
	status.ExpiresAt = status.SandboxExpiresAt.DeepCopy()
	meta.RemoveStatusCondition(&status.Conditions, SandboxProvisioningCondition)
	meta.RemoveStatusCondition(&status.Conditions, SandboxRBACPendingCondition)
	meta.RemoveStatusCondition(&status.Conditions, SandboxObjectConflictCondition)
	meta.RemoveStatusCondition(&status.Conditions, SandboxUnsupportedCondition)
	meta.RemoveStatusCondition(&status.Conditions, GroupUnavailableCondition)
	meta.RemoveStatusCondition(&status.Conditions, GrainUnsupportedCondition)
	meta.RemoveStatusCondition(&status.Conditions, ScopeUnsupportedCondition)
	meta.RemoveStatusCondition(&status.Conditions, SandboxExpiredCondition)

	if err := r.writeStatus(ctx, client.ObjectKeyFromObject(session), status); err != nil {
		return ctrl.Result{}, err
	}

	deadline := status.ExpiresAt.Time
	if status.SandboxExpiresAt != nil && status.SandboxExpiresAt.Time.Before(deadline) {
		deadline = status.SandboxExpiresAt.Time
	}
	requeue := time.Until(deadline)
	if requeue > sandboxSweepInterval {
		requeue = sandboxSweepInterval
	}
	r.sweepLock(ctx, cluster, namespaceName)
	if r.refreshSmokeTests(ctx, session) {
		requeue = smokePollInterval
	}
	if requeue < 0 {
		requeue = 0
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// sandboxWithoutGroup records that the sandbox cannot be decided because the
// group it is scoped to cannot be read, and retires a session that was Ready: a
// sandbox whose group is gone has no scope left to write in.
func (r *Reconciler) sandboxWithoutGroup(ctx context.Context, session *appv1.AgentSession, reason string) (ctrl.Result, error) {
	status := session.Status
	status.ObservedGeneration = session.Generation
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               GroupUnavailableCondition,
		Status:             metav1.ConditionTrue,
		Reason:             "GroupUnavailable",
		Message:            reason,
		ObservedGeneration: session.Generation,
	})

	if status.Phase == appv1.SessionPhaseReady {
		status.Phase = appv1.SessionPhaseRevoked
		status.TokenJTI = ""
		if err := r.writeStatus(ctx, client.ObjectKeyFromObject(session), status); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.destroySandbox(ctx, session)
	}

	status.Phase = appv1.SessionPhasePending
	if err := r.writeStatus(ctx, client.ObjectKeyFromObject(session), status); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: groupLookupInterval}, nil
}

// holdSandbox writes a Pending session with the reason its sandbox is not ready.
func (r *Reconciler) holdSandbox(ctx context.Context, session *appv1.AgentSession, conditionType, reason, message string) error {
	status := session.Status
	status.Phase = appv1.SessionPhasePending
	status.ObservedGeneration = session.Generation
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type:               conditionType,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: session.Generation,
	})
	return r.writeStatus(ctx, client.ObjectKeyFromObject(session), status)
}

// recordSandboxObjectsFailure puts the admission or client error on the
// session where the API and the console can show it. A repeat of the same
// failure is not rewritten: the reconcile itself is already being retried, and
// a status update per retry would feed another reconcile.
func (r *Reconciler) recordSandboxObjectsFailure(ctx context.Context, session *appv1.AgentSession, cause error) error {
	message := cause.Error()
	existing := meta.FindStatusCondition(session.Status.Conditions, SandboxProvisioningCondition)
	if existing != nil && existing.Status == metav1.ConditionTrue &&
		existing.Reason == sandboxObjectsNotCreatedReason && existing.Message == message &&
		session.Status.Phase == appv1.SessionPhasePending {
		return nil
	}

	return r.holdSandbox(ctx, session, SandboxProvisioningCondition, sandboxObjectsNotCreatedReason, message)
}

// ensureSandboxObjects creates the LimitRange, the ResourceQuota and the default
// deny NetworkPolicy. Each is created from facts that do not change, so a repeat
// pass finds them and does nothing.
func (r *Reconciler) ensureSandboxObjects(ctx context.Context, cluster, namespace, tenant, project string, group *appv1.ResourceGroup, session *appv1.AgentSession) error {
	networkPolicy, err := r.sandboxNetworkPolicyFor(ctx, session, namespace)
	if session.Annotations[replica.ReplicaSelection] != "" && err == nil {
		if sandboxEgressAllowed() {
			return fmt.Errorf("unrestricted sandbox egress must be disabled")
		}
		networkPolicy.Spec = replica.ReplicaNetwork()
	}
	if err != nil {
		return err
	}
	for _, create := range []func() error{
		func() error { return r.Sandbox.CreateLimitRange(ctx, cluster, sandboxLimitRange(namespace)) },
		func() error {
			return r.Sandbox.CreateResourceQuota(ctx, cluster, sandboxResourceQuota(namespace, cluster, tenant, sandboxHard(group, session)))
		},
		func() error { return r.Sandbox.CreateNetworkPolicy(ctx, cluster, networkPolicy) },
	} {
		if err := create(); err != nil && !isAlreadyExists(err) {
			return fmt.Errorf("creating the sandbox's objects: %w", err)
		}
	}
	return nil
}

// sandboxHard composes the sandbox quota: per key, the smallest of the platform
// default, the group's cap and the session's cap. A key one of them does not
// mention does not constrain that key; a key none of them mentions is absent.
//
// A group's cap is enforced here rather than merely read: before this, a group
// could state a ceiling that no session ever had to honour.
func sandboxHard(group *appv1.ResourceGroup, session *appv1.AgentSession) corev1.ResourceList {
	var groupCap corev1.ResourceList
	if group != nil {
		groupCap = group.Spec.Agent.SandboxQuotaCap
	}
	return composeSandboxHard(defaultSandboxQuota, groupCap, session.Spec.Sandbox.QuotaCap)
}

// composeSandboxHard takes the minimum of the ceilings for each key in their
// union. A nil or empty list is "no opinion" rather than "zero": a ceiling
// nobody states must not make the sandbox unusable.
func composeSandboxHard(ceilings ...corev1.ResourceList) corev1.ResourceList {
	keys := make(map[corev1.ResourceName]bool)
	for _, ceiling := range ceilings {
		for key := range ceiling {
			keys[key] = true
		}
	}

	hard := make(corev1.ResourceList, len(keys))
	for key := range keys {
		var smallest *resource.Quantity
		for _, ceiling := range ceilings {
			value, ok := ceiling[key]
			if !ok {
				continue
			}
			if smallest == nil || value.Cmp(*smallest) < 0 {
				copied := value.DeepCopy()
				smallest = &copied
			}
		}
		if smallest != nil {
			hard[key] = *smallest
		}
	}
	return hard
}

// sandboxLimitRange bounds one container in the sandbox. The defaults are the
// plan's, and they matter mostly to a manifest applied without resources: the
// quota above cannot account for a pod that asks for nothing.
func sandboxLimitRange(namespace string) *corev1.LimitRange {
	return &corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{Name: limitRangeName, Namespace: namespace},
		Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
			Type: corev1.LimitTypeContainer,
			Default: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("500m"),
				corev1.ResourceMemory: resource.MustParse("512Mi"),
			},
			DefaultRequest: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("100m"),
				corev1.ResourceMemory: resource.MustParse("128Mi"),
			},
		}}},
	}
}

// sandboxResourceQuota is the quota the member's quota webhook finds through its
// parent label, and the object the controller rewrites when the group changes
// its cap.
func sandboxResourceQuota(namespace, cluster, tenant string, hard corev1.ResourceList) *corev1.ResourceQuota {
	return &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resourceQuotaName,
			Namespace: namespace,
			Labels: map[string]string{
				constants.CubeQuotaLabel: cluster + "." + tenant,
				constants.ClusterLabel:   cluster,
				constants.TenantLabel:    tenant,
			},
		},
		Spec: corev1.ResourceQuotaSpec{Hard: hard},
	}
}

// sandboxNetworkPolicy denies everything in and out of the sandbox, with one
// exception: DNS. A sandbox whose workloads cannot resolve a name cannot run a
// smoke test, and the resolver is the one dependency a sandbox shares with the
// cluster it sits in.
//
// The class is empty (all pods) on purpose: a manifest can create any workload,
// and a policy scoped to a label would let one without the label out.
func sandboxNetworkPolicy(namespace string) *networkingv1.NetworkPolicy {
	policy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: networkPolicyName, Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}

	if sandboxEgressAllowed() {
		policy.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
		return policy
	}

	udp, tcp := corev1.ProtocolUDP, corev1.ProtocolTCP
	port := intstr.FromInt(53)
	policy.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{
		Ports: []networkingv1.NetworkPolicyPort{
			{Protocol: &udp, Port: &port},
			{Protocol: &tcp, Port: &port},
		},
	}}
	return policy
}

// sandboxEgressAllowed reads the one switch that opens a sandbox's egress. The
// default is the closed one: an environment that does not say otherwise gets a
// sandbox that can reach nothing but DNS.
func sandboxEgressAllowed() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MCP_SANDBOX_ALLOW_EGRESS"))) {
	case constants.TrueStr:
		return true
	default:
		return false
	}
}

// rbacBackoff is how long the controller waits before asking about the owner's
// RBAC again. It grows with the session's age so that an owner whose binding is
// simply late is asked about a rising number of times rather than in a tight
// loop, and it is derived from the session's own timestamps rather than held in
// the process, because more than one replica may serve the session.
func rbacBackoff(session *appv1.AgentSession, now time.Time) time.Duration {
	age := now.Sub(session.CreationTimestamp.Time)
	switch {
	case age < 15*time.Second:
		return 2 * time.Second
	case age < time.Minute:
		return 5 * time.Second
	case age < 3*time.Minute:
		return 10 * time.Second
	default:
		return 20 * time.Second
	}
}

// sandboxExpiresAtOf never extends a running sandbox. A permanent session
// with no sandbox TTL gets the usual finite platform default for its sandbox.
func sandboxExpiresAtOf(session *appv1.AgentSession, sessionExpiresAt, now time.Time) *metav1.Time {
	if current := session.Status.SandboxExpiresAt; current != nil {
		if current.Time.Before(sessionExpiresAt) {
			return current
		}
		return &metav1.Time{Time: sessionExpiresAt}
	}
	var ttl time.Duration
	if requested := session.Spec.Sandbox.TTL; requested != nil && requested.Duration > 0 {
		ttl = requested.Duration
	} else if session.Spec.TTL != nil && session.Spec.TTL.Duration == 0 {
		ttl = sessionTTL(nil, nil)
	}
	if ttl > permission.MaxSessionTTL {
		ttl = permission.MaxSessionTTL
	}
	if ttl > 0 && now.Add(ttl).Before(sessionExpiresAt) {
		return &metav1.Time{Time: now.Add(ttl)}
	}
	return &metav1.Time{Time: sessionExpiresAt}
}

// refreshSmokeTests reads the Jobs of smoke tests still marked Pending and
// records what they finished with. It reports whether anything is still running,
// which is what makes the controller look again soon.
func (r *Reconciler) refreshSmokeTests(ctx context.Context, session *appv1.AgentSession) bool {
	if len(session.Status.SmokeTests) == 0 || r.Sandbox == nil {
		return false
	}

	cluster := groupRefOfSession(session).Cluster
	namespace := session.Status.SandboxNamespace
	running := false
	status := session.Status

	for i := range status.SmokeTests {
		record := &status.SmokeTests[i]
		if record.Phase != "Pending" && record.Phase != "" {
			continue
		}
		if record.JobName == "" {
			continue
		}

		job, err := r.Sandbox.GetJob(ctx, cluster, namespace, record.JobName)
		if err != nil {
			if isNotFound(err) {
				continue
			}
			clog.Warn("agentsession: cannot read the smoke test job %s/%s: %v", namespace, record.JobName, err)
			running = true
			continue
		}

		phase, exitCode, startedAt, finishedAt := smokeOutcomeOf(job)
		if phase == "Pending" {
			running = true
		}
		record.Phase = phase
		record.ExitCode = exitCode
		record.StartedAt = startedAt
		record.FinishedAt = finishedAt
	}

	if err := r.writeStatus(ctx, client.ObjectKeyFromObject(session), status); err != nil {
		clog.Warn("agentsession: cannot record the smoke test result: %v", err)
	}
	return running
}

// smokeOutcomeOf maps a Job to the smoke test record's phase.
func smokeOutcomeOf(job *batchv1.Job) (string, *int32, *metav1.Time, *metav1.Time) {
	var startedAt, finishedAt *metav1.Time
	if job.Status.StartTime != nil {
		startedAt = job.Status.StartTime
	}
	for i := range job.Status.Conditions {
		condition := &job.Status.Conditions[i]
		if condition.Type != batchv1.JobComplete && condition.Type != batchv1.JobFailed {
			continue
		}
		if !condition.LastTransitionTime.IsZero() {
			finishedAt = &condition.LastTransitionTime
		}
		phase := "Succeeded"
		if condition.Type == batchv1.JobFailed {
			phase = "Failed"
		}
		var exitCode *int32
		if condition.Type == batchv1.JobFailed && condition.Reason == "DeadlineExceeded" {
			code := int32(124)
			exitCode = &code
		}
		return phase, exitCode, startedAt, finishedAt
	}
	return "Pending", nil, startedAt, nil
}

// sweepLock clears a sandbox lock an executor left behind. The executor deletes
// its own lock; this covers the process that died between creating it and
// deleting it, which would otherwise make the session's sandbox unwritable for
// good.
func (r *Reconciler) sweepLock(ctx context.Context, cluster, namespace string) {
	lock, err := r.Sandbox.GetConfigMap(ctx, cluster, namespace, constants.SandboxLockName)
	if err != nil {
		return
	}
	if time.Since(lock.CreationTimestamp.Time) < staleLockAge {
		return
	}
	clog.Warn("agentsession: clearing the stale sandbox lock %s/%s", namespace, constants.SandboxLockName)
	if err := r.Sandbox.DeleteConfigMap(ctx, cluster, namespace, constants.SandboxLockName); err != nil {
		clog.Warn("agentsession: cannot clear the stale sandbox lock: %v", err)
	}
}

// destroySandbox removes the namespace a session writes in. It is the reverse of
// ensureSandbox and runs when the session stops being usable: a phantom sandbox
// would keep its quota reserved and would still be labelled with a session that
// no longer exists.
func (r *Reconciler) destroySandbox(ctx context.Context, session *appv1.AgentSession) error {
	if session.Annotations[replica.ReplicaSelection] != "" {
		proof := replica.ProofKey(session)
		if err := client.IgnoreNotFound(r.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: proof.Namespace, Name: proof.Name}})); err != nil {
			return err
		}
		key := replica.BaselineKey(session)
		if err := client.IgnoreNotFound(r.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}})); err != nil {
			return err
		}
		if session.Status.SandboxNamespace == "" {
			session.Status.SandboxNamespace = resourcegroup.SandboxNamespaceName(session.Name)
		}
	}
	if session.Status.SandboxNamespace == "" || r.Sandbox == nil {
		return nil
	}
	cluster := groupRefOfSession(session).Cluster
	if cluster == "" {
		return nil
	}
	if session.Annotations[replica.ReplicaSelection] != "" {
		ns, err := r.Sandbox.GetNamespace(ctx, cluster, session.Status.SandboxNamespace)
		if err != nil {
			return client.IgnoreNotFound(err)
		}
		if ns.Labels[resourcegroup.SandboxLabel] != string(session.UID) || session.Status.SandboxNamespaceUID != "" && session.Status.SandboxNamespaceUID != string(ns.UID) {
			return nil
		}
		mc, ok := r.Sandbox.(memberSandboxCluster)
		if !ok {
			return fmt.Errorf("member client unavailable")
		}
		member, _, err := mc.kube(cluster)
		if err != nil {
			return err
		}
		return client.IgnoreNotFound(member.Delete(ctx, ns, client.Preconditions{UID: &ns.UID}))
	}
	if err := r.Sandbox.DeleteNamespace(ctx, cluster, session.Status.SandboxNamespace); err != nil {
		return fmt.Errorf("deleting the sandbox namespace %q: %w", session.Status.SandboxNamespace, err)
	}
	clog.Info("agentsession: deleted sandbox %s of session %s/%s", session.Status.SandboxNamespace, session.Namespace, session.Name)
	return nil
}

// smokeTestsOf appends one record, newest last, bounded so the status cannot
// grow without limit.
func smokeTestsOf(existing []appv1.SmokeTestRecord, record appv1.SmokeTestRecord) []appv1.SmokeTestRecord {
	out := append(existing, record)
	if len(out) > maxSmokeTests {
		out = out[len(out)-maxSmokeTests:]
	}
	return out
}

// SetupSandbox is a compile-time assertion that the production adapter still
// satisfies the interface the reconciler uses.
var _ SandboxCluster = memberSandboxCluster{}

// isNotFound and isAlreadyExists name the two answers a create or a read can
// give that are facts rather than failures.
func isNotFound(err error) bool { return apierrors.IsNotFound(err) }

func isAlreadyExists(err error) bool { return apierrors.IsAlreadyExists(err) }

// NewSandboxCluster builds the production SandboxCluster. It is a function so
// that a test can hand the reconciler a double without a member cluster.
func NewSandboxCluster() SandboxCluster {
	return memberSandboxCluster{Clients: clients.Interface()}
}

func (r *Reconciler) provisionReplicas(ctx context.Context, s *appv1.AgentSession, g *appv1.ResourceGroup) error {
	mc, ok := r.Sandbox.(memberSandboxCluster)
	if !ok {
		return fmt.Errorf("member client unavailable")
	}
	member, _, err := mc.kube(g.Spec.Cluster)
	if err != nil {
		return err
	}
	if err := replica.CheckIsolation(ctx, member, s); err != nil {
		return err
	}
	return replica.Provision(ctx, r.Client, member, s, g)
}
