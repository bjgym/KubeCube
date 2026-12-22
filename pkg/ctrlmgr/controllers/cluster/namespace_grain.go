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

package controllers

import (
	"context"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrl "sigs.k8s.io/controller-runtime/pkg/reconcile"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
)

// namespaceGrainRetryInterval is how long a namespace-grain member waits before
// rechecking a state that is expected to change on its own: an unreachable
// member, an agent Deployment that is not available yet, or a scout that could
// not start. The cluster controller's update predicate deliberately ignores
// status-only updates, so without this requeue a pending L2 install would never
// be revisited.
const namespaceGrainRetryInterval = 15 * time.Second

// syncNamespaceGrain is the reconcile path for a member whose AccessScope is
// "namespace": the platform owns one namespace of a cluster it does not manage.
//
// The design (see the namespace-grain membership note) expresses restriction as
// a capability ladder rather than an error state:
//
//	L0 recorded    — the record exists; the console lists it
//	L1 observed    — anchor verified and discovery answered
//	L2 operational — the namespace-scoped agent is deployed and reporting
//
// Every step re-verifies with the member's own credential, and a member that
// stops below L2 is working and restricted, not failed: cluster-grain's
// initFailed state does not exist on this path. The one failure that matters is
// anchor drift — the managed namespace was deleted and recreated under the same
// name — and that is recorded in status.reason rather than by tearing the
// membership down, because the credential may still be valid for the *new*
// namespace and the operator gets to decide.
func (r *ClusterReconciler) syncNamespaceGrain(ctx context.Context, cluster *clusterv1.Cluster) (ctrl.Result, error) {
	namespace := cluster.Spec.ManagedNamespace
	if namespace == "" {
		// A namespace-grain member without a namespace is a malformed record;
		// say so on the object instead of refusing to converge silently.
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
			"record is malformed: accessScope=namespace but managedNamespace is empty")
	}

	retryResult := ctrl.Result{RequeueAfter: namespaceGrainRetryInterval}

	tempClient, err := tryConnectCluster(*cluster)
	if err != nil {
		// Unreachable is not drift: the record stays, the reason says what was
		// last known, and a requeue keeps trying — the same posture the
		// cluster-grain path takes toward a temporarily dark cluster, without
		// the initFailed state. The update predicate ignores status-only
		// updates, so the requeue is the retry.
		return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
			fmt.Sprintf("cluster unreachable: %v", err))
	}

	// Anchor verification and backfill. A uid mismatch is drift: the namespace
	// this record pinned to no longer exists under that identity, and
	// continuing would silently operate against a different namespace.
	currentUID, err := namespaceUIDOf(ctx, tempClient, namespace)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
				fmt.Sprintf("the stored credential can no longer read namespace %v; the credential may have been revoked", namespace))
		}
		if apierrors.IsNotFound(err) {
			return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
				fmt.Sprintf("namespace %v not found with the stored credential; the namespace may have been deleted", namespace))
		}
		return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
			fmt.Sprintf("namespace %v unreadable: %v", namespace, err))
	}

	if anchor := cluster.Status.Anchor; anchor != nil && anchor.NamespaceUID != "" && anchor.NamespaceUID != currentUID {
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
			fmt.Sprintf("anchor drift: namespace %v was deleted and recreated (uid %v now, %v at onboarding); "+
				"re-onboard the member to re-pin it, or update the anchor if this recreation is expected", namespace, currentUID, anchor.NamespaceUID))
	}

	// The admission path's status write can be lost: the Create that writes the
	// record passes through a status-subresource resource, and a Create cannot
	// set status. Backfill the anchor here so drift detection is armed even when
	// admission could not persist it (or for a record written before it did).
	if cluster.Status.Anchor == nil || cluster.Status.Anchor.NamespaceUID == "" {
		if err := r.backfillNamespaceGrainAnchor(ctx, cluster, currentUID); err != nil {
			return ctrl.Result{}, err
		}
	}

	// L1: observation. Discovery is verified by the client construction above
	// (tryConnectCluster asks the apiserver), so from here namespace-scoped
	// reads through the proxy are proven.
	if err := r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved, ""); err != nil {
		return ctrl.Result{}, err
	}

	// Register the member as soon as observation is proven. Proxy requests are
	// gated on the multicluster manager holding the member; waiting for L2 would
	// make the "restricted but working" L1 layer unreachable whenever the agent
	// cannot be installed. No scout is attached yet — an L1 member has no
	// warden to heartbeat, and a scout would mark it abnormal after its timeout.
	// The L2 step below attaches the scout to this existing entry.
	if err := multicluster.AddInternalCluster(*cluster); err != nil {
		log.Error(err.Error())
		return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved,
			fmt.Sprintf("member client registration failed: %v", err))
	}

	if env.WardenRegisterModeEnable() == "true" {
		// Register mode means the platform installs nothing anywhere,
		// namespaces included; a namespace-grain member in this mode stays at
		// L1, which is a complete and usable posture.
		clog.Info("cluster %v is namespace-grain in register mode; staying at %v", cluster.Name, clusterv1.LevelObserved)
		return ctrl.Result{}, nil
	}

	// L2: ensure the namespace-scoped install set. Idempotent creates, the same
	// AlreadyExists tolerance the cluster-grain path applies. Deployment
	// readiness is not immediate, so a pending agent is a requeue, not a
	// terminal status: the controller's predicate ignores status updates, and
	// without this requeue the member would stay at L1 forever.
	if err := ensureNamespaceGrainResources(ctx, tempClient, cluster); err != nil {
		return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved,
			fmt.Sprintf("agent deployment pending: %v", err))
	}

	// The agent reports through the same scout channel cluster-grain members
	// use; warden running in ns mode announces the same birth cry. Attaching the
	// scout and starting it happen only now: before this point there is no
	// warden, so a scout would read silence as an outage and reject L1 reads.
	// Status normalization stays with the scout loop — L2 members show normal,
	// and a heartbeat that stops shows abnormal exactly as a cluster-grain one
	// does.
	if err := multicluster.AddInternalClusterWithScoutOpts(*cluster, r.ScoutInitialDelaySeconds, r.ScoutWaitTimeoutSeconds); err != nil {
		log.Error(err.Error())
		return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved,
			fmt.Sprintf("agent client registration failed: %v", err))
	}
	if err := multicluster.Interface().ScoutFor(context.Background(), cluster.Name); err != nil {
		log.Error("start scout for namespace-grain cluster %v failed", cluster.Name)
		return retryResult, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved,
			fmt.Sprintf("scout start failed: %v", err))
	}
	return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelOperational, "")
}

// ensureNamespaceGrainResources applies the namespace-scoped install set: every
// object here is created inside managedNamespace and nothing else. This is the
// boundary that makes a namespace-only credential sufficient: RBAC has no way
// to delegate cluster-scoped creates to a namespace Role, so the grain's
// manifest simply never asks for one.
func ensureNamespaceGrainResources(ctx context.Context, cli client.Client, cluster *clusterv1.Cluster) error {
	namespace := cluster.Spec.ManagedNamespace

	objects := []struct {
		obj  client.Object
		kind string
	}{
		{namespacegrain.Role(namespace), "Role"},
		{namespacegrain.RoleBinding(namespace), "RoleBinding"},
		{namespacegrain.ServiceAccount(namespace), "ServiceAccount"},
		{namespacegrain.KubeConfigSecret(cluster, namespace), "Secret"},
	}
	for _, object := range objects {
		if err := createResource(ctx, object.obj, cli, cluster.Name, object.kind); err != nil {
			return err
		}
	}

	deployment := namespacegrain.AgentDeployment(cluster, namespace)
	if err := createResource(ctx, deployment, cli, cluster.Name, "Deployment"); err != nil {
		return err
	}

	// L2 is only claimed when the workload is actually up: an agent that
	// cannot schedule or pull reports through the scout channel, and until it
	// does the member stays honestly at L1.
	return waitNamespaceGrainAgentReady(ctx, cli, namespace, deployment.Name)
}

// waitNamespaceGrainAgentReady reports whether the agent Deployment reports the
// observed generation ready. The caller requeues when it is not; a slower agent
// keeps the member at L1 and the next reconcile checks again.
func waitNamespaceGrainAgentReady(ctx context.Context, cli client.Client, namespace, name string) error {
	deployment := &appsv1.Deployment{}
	key := types.NamespacedName{Namespace: namespace, Name: name}
	if err := cli.Get(ctx, key, deployment); err != nil {
		return fmt.Errorf("read agent deployment: %v", err)
	}
	replicas := int32(1)
	if deployment.Spec.Replicas != nil {
		replicas = *deployment.Spec.Replicas
	}
	if deployment.Status.ObservedGeneration == deployment.Generation &&
		deployment.Status.UpdatedReplicas == replicas &&
		deployment.Status.AvailableReplicas >= 1 {
		return nil
	}
	return fmt.Errorf("agent deployment %v/%v is not ready yet (available=%d)", namespace, name, deployment.Status.AvailableReplicas)
}

// setNamespaceGrainStatus writes the verified level and the human-facing reason
// onto the Cluster object. An empty reason means the level is healthy; a
// non-empty reason names what is unlit without ever using cluster-grain's
// initFailed — the member is restricted, not broken.
func (r *ClusterReconciler) setNamespaceGrainStatus(ctx context.Context, cluster *clusterv1.Cluster, level clusterv1.CapabilityLevel, reason string) error {
	fresh := &clusterv1.Cluster{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(cluster), fresh); err != nil {
		return err
	}
	fresh.Status.VerifiedLevel = level
	if reason != "" {
		fresh.Status.Reason = fmt.Sprintf("cluster(%v) is %v: %v", cluster.Name, level, reason)
		fresh.Status.State = nil
	} else {
		fresh.Status.Reason = fmt.Sprintf("cluster(%v) is %v", cluster.Name, level)
		if level == clusterv1.LevelOperational {
			normal := clusterv1.ClusterNormal
			fresh.Status.State = &normal
		}
	}
	return r.Status().Update(ctx, fresh)
}

// namespaceUIDOf reads the managed namespace's uid with the member's own
// credential — the drift check's fact.
func namespaceUIDOf(ctx context.Context, cli client.Client, namespace string) (string, error) {
	ns := &corev1.Namespace{}
	if err := cli.Get(ctx, client.ObjectKey{Name: namespace}, ns); err != nil {
		return "", err
	}
	return string(ns.UID), nil
}

// backfillNamespaceGrainAnchor records the identity triple observed with the
// member's own credential when the record does not carry one. Admission writes
// it, but a Cluster create cannot set status (the CRD has a status subresource),
// so the controller must be able to fill it in; drift detection is only as good
// as the anchor it compares against. The update is conflict-retried because
// admission and the first reconcile can race on the same status.
func (r *ClusterReconciler) backfillNamespaceGrainAnchor(ctx context.Context, cluster *clusterv1.Cluster, currentUID string) error {
	observed := &clusterv1.MemberAnchor{
		ServerURL:    cluster.Spec.KubernetesAPIEndpoint,
		NamespaceUID: currentUID,
	}
	if cfg, err := kubeconfig.LoadKubeConfigFromBytes(cluster.Spec.KubeConfig); err == nil && cfg.Host != "" {
		observed.ServerURL = cfg.Host
	}
	observed.ServiceAccountUID = kubeconfig.ServiceAccountUIDFromKubeConfig(cluster.Spec.KubeConfig, cluster.Spec.ManagedNamespace)

	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &clusterv1.Cluster{}
		if err := r.Get(ctx, client.ObjectKey{Name: cluster.Name}, fresh); err != nil {
			return err
		}
		// Someone (admission or another reconcile) already wrote the anchor:
		// keep it and do not overwrite a value drift detection is comparing.
		if fresh.Status.Anchor != nil && fresh.Status.Anchor.NamespaceUID != "" {
			cluster.Status.Anchor = fresh.Status.Anchor
			return nil
		}
		fresh.Status.Anchor = observed
		if fresh.Status.VerifiedLevel == "" {
			fresh.Status.VerifiedLevel = clusterv1.LevelRecorded
		}
		if err := r.Status().Update(ctx, fresh); err != nil {
			return err
		}
		cluster.Status.Anchor = observed
		return nil
	})
	if err != nil {
		return fmt.Errorf("persist namespace-grain anchor for cluster %v: %w", cluster.Name, err)
	}
	return nil
}

// deleteNamespaceGrainResources removes the objects the grain installed, from
// inside the managed namespace, and never the namespace itself — it is the
// user's. Every delete tolerates NotFound: the reinstall-free path is deletion
// of a member whose agent never reached L2.
func deleteNamespaceGrainResources(ctx context.Context, cli kubernetes.Interface, namespace string) error {
	del := func(kind string, fn func() error) {
		if err := fn(); err != nil && !apierrors.IsNotFound(err) {
			log.Warn("delete namespace-grain %v in %v: %v", kind, namespace, err)
		}
	}
	del("Deployment", func() error {
		return cli.AppsV1().Deployments(namespace).Delete(ctx, namespacegrain.AgentName, metav1.DeleteOptions{})
	})
	del("Secret", func() error {
		return cli.CoreV1().Secrets(namespace).Delete(ctx, namespacegrain.KubeConfigSecretName, metav1.DeleteOptions{})
	})
	del("RoleBinding", func() error {
		return cli.RbacV1().RoleBindings(namespace).Delete(ctx, namespacegrain.RoleBindingName, metav1.DeleteOptions{})
	})
	del("Role", func() error {
		return cli.RbacV1().Roles(namespace).Delete(ctx, namespacegrain.RoleName, metav1.DeleteOptions{})
	})
	del("ServiceAccount", func() error {
		return cli.CoreV1().ServiceAccounts(namespace).Delete(ctx, namespacegrain.ServiceAccountName, metav1.DeleteOptions{})
	})
	// The agent writes this one rather than the controller installing it; it is
	// still the grain's object. Leaving it behind would let a re-onboarded
	// member read an old payload as its first heartbeat, so it is removed with
	// the rest of the install set.
	del("HeartbeatConfigMap", func() error {
		return cli.CoreV1().ConfigMaps(namespace).Delete(ctx, namespacegrain.HeartbeatConfigMapName, metav1.DeleteOptions{})
	})
	return nil
}
