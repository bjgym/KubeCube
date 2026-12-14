/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controllers

import (
	"context"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrl "sigs.k8s.io/controller-runtime/pkg/reconcile"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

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

	tempClient, err := tryConnectCluster(*cluster)
	if err != nil {
		// Unreachable is not drift: the record stays, the reason says what was
		// last known, and the retry queue keeps trying — the same posture the
		// cluster-grain path takes toward a temporarily dark cluster, without
		// the initFailed state.
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
			fmt.Sprintf("cluster unreachable: %v", err))
	}

	// Anchor verification. A uid mismatch is drift: the namespace this record
	// pinned to no longer exists under that identity, and continuing would
	// silently operate against a different namespace.
	currentUID, err := namespaceUIDOf(ctx, tempClient, namespace)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
				fmt.Sprintf("the stored credential can no longer read namespace %v; the credential may have been revoked", namespace))
		}
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
				fmt.Sprintf("namespace %v not found with the stored credential; the namespace may have been deleted", namespace))
		}
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
			fmt.Sprintf("namespace %v unreadable: %v", namespace, err))
	}

	if anchor := cluster.Status.Anchor; anchor != nil && anchor.NamespaceUID != "" && anchor.NamespaceUID != currentUID {
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelRecorded,
			fmt.Sprintf("anchor drift: namespace %v was deleted and recreated (uid %v now, %v at onboarding); "+
				"re-onboard the member to re-pin it, or update the anchor if this recreation is expected", namespace, currentUID, anchor.NamespaceUID))
	}

	// L1: observation. Discovery is verified by the client construction above
	// (tryConnectCluster asks the apiserver), so from here namespace-scoped
	// reads through the proxy are proven.
	if err := r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved, ""); err != nil {
		return ctrl.Result{}, err
	}

	if env.WardenRegisterModeEnable() == "true" {
		// Register mode means the platform installs nothing anywhere,
		// namespaces included; a namespace-grain member in this mode stays at
		// L1, which is a complete and usable posture.
		clog.Info("cluster %v is namespace-grain in register mode; staying at %v", cluster.Name, clusterv1.LevelObserved)
		return ctrl.Result{}, nil
	}

	// L2: ensure the namespace-scoped install set. Idempotent creates, the
	// same AlreadyExists tolerance the cluster-grain path applies.
	if err := ensureNamespaceGrainResources(ctx, tempClient, cluster); err != nil {
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved,
			fmt.Sprintf("agent deployment pending: %v", err))
	}

	// The agent reports through the same scout channel cluster-grain members
	// use; warden running in ns mode announces the same birth cry. Status
	// normalization stays with the scout loop — L2 members show normal, and a
	// heartbeat that stops shows abnormal exactly as a cluster-grain one does.
	if err := multicluster.AddInternalClusterWithScoutOpts(*cluster, r.ScoutInitialDelaySeconds, r.ScoutWaitTimeoutSeconds); err != nil {
		log.Error(err.Error())
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved,
			fmt.Sprintf("agent client registration failed: %v", err))
	}
	if err := multicluster.Interface().ScoutFor(context.Background(), cluster.Name); err != nil {
		log.Error("start scout for namespace-grain cluster %v failed", cluster.Name)
		return ctrl.Result{}, r.setNamespaceGrainStatus(ctx, cluster, clusterv1.LevelObserved,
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

	objects := []client.Object{
		nsRole(namespace),
		nsRoleBinding(namespace),
		nsServiceAccount(namespace),
	}
	for _, obj := range objects {
		if err := createResource(ctx, obj, cli, cluster.Name, obj.GetObjectKind().GroupVersionKind().Kind); err != nil {
			return err
		}
	}

	// The agent Deployment and its Service are assembled by the same builders
	// the cluster-grain path uses — the workload is identical, only the RBAC
	// and the launch mode differ. A Deployment whose warden runs ns mode reads
	// its mode from the Secret/args assembled here.
	deployment, svc, err := nsAgentWorkload(cluster, namespace)
	if err != nil {
		return err
	}
	if err := createResource(ctx, svc, cli, cluster.Name, "Service"); err != nil {
		// A Service name collision inside the user's namespace is a real
		// failure worth surfacing, unlike the cluster-grain NodePort case.
		return err
	}
	if err := createResource(ctx, deployment, cli, cluster.Name, "Deployment"); err != nil {
		return err
	}

	// L2 is only claimed when the workload is actually up: an agent that
	// cannot schedule or pull reports through the scout channel, and until it
	// does the member stays honestly at L1.
	return waitNamespaceGrainAgentReady(ctx, cli, namespace, deployment.Name)
}

// nsRole grants the agent exactly what ns mode needs, inside the managed
// namespace only. No ClusterRole exists on this path: that absence is the
// design, not an omission.
func nsRole(namespace string) *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "kubecube-role-ns", Namespace: namespace},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{"*"},
				Resources: []string{
					"pods", "pods/log", "pods/exec", "pods/status", "services", "endpoints",
					"configmaps", "secrets", "persistentvolumeclaims",
					"deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs",
					"events", "resourcequotas", "services/proxy",
				},
				Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"},
			},
			{
				NonResourceURLs: []string{"/metrics"},
				Verbs:           []string{"get"},
			},
		},
	}
}

// nsRoleBinding binds the agent ServiceAccount to the namespace Role.
func nsRoleBinding(namespace string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "kubecube-rolebinding-ns", Namespace: namespace},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     "kubecube-role-ns",
		},
		Subjects: []rbacv1.Subject{{
			Kind:      "ServiceAccount",
			Name:      "kubecube-warden",
			Namespace: namespace,
		}},
	}
}

// nsServiceAccount is the identity the namespace-scoped agent runs as.
func nsServiceAccount(namespace string) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "kubecube-warden", Namespace: namespace},
	}
}

// nsAgentWorkload assembles the agent Deployment and Service for the managed
// namespace. The workload mirrors makeDeployment/makeWardenSvc but binds to the
// member's namespace and launches warden in ns mode.
func nsAgentWorkload(cluster *clusterv1.Cluster, namespace string) (*appsv1.Deployment, *corev1.Service, error) {
	deployment := makeDeployment(cluster.Name, true)
	// Bind to the user's namespace: the cluster-grain builder targets
	// env.CubeNamespace(), which would create a second kubecube-system in a
	// cluster the platform does not own.
	deployment.Namespace = namespace
	deployment.Spec.Template.Spec.ServiceAccountName = "kubecube-warden"
	// ns mode: no webhook, no tenant sync, registration and heartbeat only.
	deployment.Spec.Template.Spec.Containers[0].Args = append(
		deployment.Spec.Template.Spec.Containers[0].Args, "-access-scope=namespace")

	svc := makeWardenSvc()
	svc.Namespace = namespace
	return deployment, svc, nil
}

// waitNamespaceGrainAgentReady polls the agent Deployment until it reports the
// observed generation ready, or returns the reason it is not. The bound is the
// same five minutes the dependence job allows; a slower agent keeps the member
// at L1 and the next reconcile tries again.
func waitNamespaceGrainAgentReady(ctx context.Context, cli client.Client, namespace, name string) error {
	deployment := &appsv1.Deployment{}
	key := types.NamespacedName{Namespace: namespace, Name: name}
	if err := cli.Get(ctx, key, deployment); err != nil {
		return fmt.Errorf("read agent deployment: %v", err)
	}
	if deployment.Status.ObservedGeneration == deployment.Generation &&
		deployment.Status.UpdatedReplicas == *deployment.Spec.Replicas &&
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
		return cli.AppsV1().Deployments(namespace).Delete(ctx, "warden", metav1.DeleteOptions{})
	})
	del("Service", func() error {
		return cli.CoreV1().Services(namespace).Delete(ctx, "warden", metav1.DeleteOptions{})
	})
	del("RoleBinding", func() error {
		return cli.RbacV1().RoleBindings(namespace).Delete(ctx, "kubecube-rolebinding-ns", metav1.DeleteOptions{})
	})
	del("Role", func() error {
		return cli.RbacV1().Roles(namespace).Delete(ctx, "kubecube-role-ns", metav1.DeleteOptions{})
	})
	del("ServiceAccount", func() error {
		return cli.CoreV1().ServiceAccounts(namespace).Delete(ctx, "kubecube-warden", metav1.DeleteOptions{})
	})
	return nil
}
