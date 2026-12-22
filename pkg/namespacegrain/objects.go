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

// Package namespacegrain contains the objects a namespace-grain member installs
// inside its one managed namespace, and the authorization model those objects
// are built for.
//
// The objects are shared by admission preflight and the cluster controller on
// purpose: preflight dry-runs the same Role rules the controller will create,
// so a rule Kubernetes refuses can never pass admission and then strand the
// controller. Everything here is namespace-scoped by construction; nothing in
// this package may name a cluster-scoped object or a cluster-scoped verb.
package namespacegrain

import (
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const (
	// RoleName is the Role the agent runs with inside the managed namespace.
	RoleName = "kubecube-role-ns"

	// RoleBindingName binds the agent ServiceAccount to RoleName.
	RoleBindingName = "kubecube-rolebinding-ns"

	// ServiceAccountName is the agent's identity. The Deployment, the
	// RoleBinding subject and the ServiceAccount share it.
	ServiceAccountName = "kubecube-warden"

	// AgentName is the Deployment name. It is prefixed rather than plain
	// "warden" because this Deployment lives in a namespace the platform does
	// not own: taking over a user's own Deployment named "warden" would make
	// the grain report a foreign workload as its agent.
	AgentName = "kubecube-warden"

	// KubeConfigSecretName carries the one kubeconfig the namespace warden
	// needs. It contains the submitted namespace credential only — the pivot
	// kubeconfig and the platform JWT secret must never be copied into a
	// namespace its owner can read.
	KubeConfigSecretName = "kubecube-warden-kubeconfig"

	// LocalKubeConfigKey is the key in KubeConfigSecretName that holds the
	// namespace credential.
	LocalKubeConfigKey = "localCluster"

	// LocalKubeConfigFile is the file the mounted Secret projects the key to.
	LocalKubeConfigFile = "local-kubeconfig"

	// HeartbeatConfigMapName is the ConfigMap in the managed namespace that
	// carries the namespace warden's heartbeat. The pivot reads it with the
	// stored namespace credential: the credential is used in the
	// pivot-to-member direction, and a member may have no route back to the
	// pivot's HTTP API. The agent's Role already allows ConfigMap writes in
	// this namespace, so the channel adds no RBAC to the install set.
	HeartbeatConfigMapName = "kubecube-warden-heartbeat"

	// HeartbeatDataKey is the ConfigMap data key holding the JSON-encoded
	// heartbeat (cluster, report time, capability profile).
	HeartbeatDataKey = "heartbeat"

	// KubeConfigMountPath is where the agent reads its local kubeconfig.
	KubeConfigMountPath = "/etc/kubeconfigs"

	// AppLabelKey is the selector label shared by the agent's resources.
	AppLabelKey = "kubecube.io/app"

	masterNodeTaintKey = "node-role.kubernetes.io/master"
)

// RoleRules is the namespace-scoped authorization the agent runs with.
//
// There is deliberately no NonResourceURLs rule: Kubernetes rejects
// non-resource URLs in a namespaced Role ("namespaced rules cannot apply to
// non-resource URLs"), and a namespaced credential cannot read /metrics
// cluster-wide anyway. Discovery endpoints (/api, /apis, /version) are granted
// to every authenticated identity by the default discovery bindings.
//
// The list is exported so admission preflight dry-runs the exact rules the
// controller installs. A probe Role that names a harmless ConfigMap rule
// proves only that "create roles" is allowed; it would have accepted the
// invalid /metrics rule that broke sit-98.
func RoleRules() []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{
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
	}
}

// Role builds the agent's namespaced Role.
func Role(namespace string) *rbacv1.Role {
	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: RoleName, Namespace: namespace},
		Rules:      RoleRules(),
	}
}

// RoleBinding binds the agent ServiceAccount to Role.
func RoleBinding(namespace string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: RoleBindingName, Namespace: namespace},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     RoleName,
		},
		Subjects: []rbacv1.Subject{{
			Kind:      "ServiceAccount",
			Name:      ServiceAccountName,
			Namespace: namespace,
		}},
	}
}

// ServiceAccount is the identity the namespace-scoped agent runs as.
func ServiceAccount(namespace string) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: ServiceAccountName, Namespace: namespace},
	}
}

// KubeConfigSecret mounts the submitted namespace credential as the agent's
// local kubeconfig. The credential already belongs to the namespace owner and
// is already stored on the Cluster record; this copy adds no new reach.
func KubeConfigSecret(cluster *clusterv1.Cluster, namespace string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: KubeConfigSecretName, Namespace: namespace},
		Data: map[string][]byte{
			LocalKubeConfigKey: cluster.Spec.KubeConfig,
		},
	}
}

// AgentDeployment is the namespace-mode warden workload.
//
// It is deliberately not built on the cluster-grain Deployment. That workload
// mounts a TLS secret and the pivot admin kubeconfig, starts the auth proxy,
// runs a chart-download init container, and asks for privileged/root and a
// hostPath. None of it is available to — or safe for — a namespace-grain
// credential:
//
//   - the namespace credential cannot create cluster-scoped resources the
//     auth proxy and webhooks need, and it cannot impersonate console users;
//   - a pivot admin kubeconfig or the platform JWT secret placed in a namespace
//     its owner can read would be a privilege leak;
//   - the chart downloader is a cluster-grain tenant-sync concern.
//
// The ns-mode warden therefore needs one kubeconfig (the namespace credential)
// and sends heartbeats over its outbound channel. No Service is installed: it
// does not listen for inbound traffic in this mode.
func AgentDeployment(cluster *clusterv1.Cluster, namespace string) *appsv1.Deployment {
	labels := map[string]string{AppLabelKey: constants.Warden}
	replicas := int32(1)

	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      AgentName,
			Namespace: namespace,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					ServiceAccountName: ServiceAccountName,
					Containers: []corev1.Container{{
						Name:  constants.Warden,
						Image: env.WardenImage(),
						Args: []string{
							"-local-cluster-kubeconfig=" + KubeConfigMountPath + "/" + LocalKubeConfigFile,
							"-in-member-cluster=true",
							fmt.Sprintf("-cluster=%s", cluster.Name),
							fmt.Sprintf("-pivot-cube-host=%s", env.PivotCubeHost()),
							"-access-scope=namespace",
							// The image has no /etc/logs and the grain does not mount
							// one; the default log-file path would be unwritable.
							"-log-file=",
						},
						Env: []corev1.EnvVar{{Name: "GIN_MODE", Value: "release"}},
						SecurityContext: &corev1.SecurityContext{
							Privileged:               boolPtr(false),
							AllowPrivilegeEscalation: boolPtr(false),
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
						},
						VolumeMounts: []corev1.VolumeMount{{
							Name:      "kubeconfigs",
							MountPath: KubeConfigMountPath,
							ReadOnly:  true,
						}},
					}},
					Tolerations: []corev1.Toleration{
						{
							Key:      masterNodeTaintKey,
							Operator: corev1.TolerationOpExists,
						},
						{
							Key:      constants.CubeNodeTaint,
							Operator: corev1.TolerationOpExists,
							Effect:   corev1.TaintEffectNoSchedule,
						},
					},
					Volumes: []corev1.Volume{{
						Name: "kubeconfigs",
						VolumeSource: corev1.VolumeSource{
							Secret: &corev1.SecretVolumeSource{
								SecretName: KubeConfigSecretName,
								Items: []corev1.KeyToPath{{
									Key:  LocalKubeConfigKey,
									Path: LocalKubeConfigFile,
								}},
							},
						},
					}},
				},
			},
		},
	}
}

func boolPtr(b bool) *bool {
	return &b
}
