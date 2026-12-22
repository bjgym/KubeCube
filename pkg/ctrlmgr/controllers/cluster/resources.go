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
	"errors"
	"fmt"
	"time"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	v1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const (
	configMapName        = "kubeconfig-pivot-cluster"
	kubeConfigSecretName = "kubeconfigs"
	tlsSecretName        = "cube-tls-secret"
	webhookName          = "warden-validating-webhook-configuration"
	appKey               = "kubecube.io/app"
	masterMark           = "node-role.kubernetes.io/master"
	existsOp             = "Exists"
	mountPki             = "/etc/kubernetes/pki"
	mountName            = "pki-mount"
	helmVolumeName       = "helm-pkg"
)

func deployResources(ctx context.Context, cli client.Client, memberCluster, pivotCluster *clusterv1.Cluster) error {
	isMemberCluster := memberCluster.Spec.IsMemberCluster

	// The environment anchor is the one agent app type a member cluster needs.
	// A member may already run its own warden (dating) or have registered in
	// register mode, in which case the rest of the install below is skipped,
	// but a cluster created before this CRD existed still has to receive it.
	if isMemberCluster {
		if err := deployAgentEnvironmentCRD(ctx, cli, memberCluster.Name); err != nil {
			return err
		}
	}

	// if target cluster is dating with KubeCube
	// or warden use register mode, return directly
	if isDatingCluster(ctx, cli, memberCluster.Name) || env.WardenRegisterModeEnable() == "true" {
		return nil
	}

	// create resource below when cluster is member
	if isMemberCluster {
		if pivotCluster == nil {
			return fmt.Errorf("pivot cluster not ready")
		}

		// create crds to target cluster
		crds := makeCRDs()
		for _, crd := range crds {
			err := createResource(ctx, crd, cli, memberCluster.Name, "crd")
			if err != nil {
				return err
			}
		}

		// create namespace to member cluster
		ns := makeNamespace()
		err := createResource(ctx, ns, cli, memberCluster.Name, "namespace")
		if err != nil {
			return err
		}

		clusterRole := makeClusterRole()
		err = createResource(ctx, clusterRole, cli, memberCluster.Name, "ClusterRole")
		if err != nil {
			return err
		}

		clusterRoleBinding := makeClusterRoleBinding()
		err = createResource(ctx, clusterRoleBinding, cli, memberCluster.Name, "ClusterRoleBinding")
		if err != nil {
			return err
		}

		// create tls secret to target cluster
		tlsSecret := makeTLSSecret()
		err = createResource(ctx, tlsSecret, cli, memberCluster.Name, "secret")
		if err != nil {
			return err
		}

		// create kubeConfig cm to target cluster
		cm := makeKubeConfigCM(pivotCluster)
		err = createResource(ctx, cm, cli, memberCluster.Name, "configmap")
		if err != nil {
			return err
		}

		// install dependence into target cluster by job
		done, err := ensureDependenceJob(ctx, cli, memberCluster.Name)
		if err != nil {
			return err
		}
		if !done {
			// The job has not reported a result yet. End this pass and let the
			// reconciler come back: holding it open here stalled onboarding for
			// up to five minutes and told the operator nothing.
			return errDependenceJobRunning
		}
	}

	// create kubeConfig secret to target cluster
	secret := makeKubeConfigSecret(pivotCluster, memberCluster)
	err := createResource(ctx, secret, cli, memberCluster.Name, "secret")
	if err != nil {
		return err
	}

	// create warden deployment to target cluster
	deployment := makeDeployment(memberCluster.Name, isMemberCluster)
	err = createResource(ctx, deployment, cli, memberCluster.Name, "deployment")
	if err != nil {
		return err
	}

	// create warden service to target cluster
	npSvc := makeWardenSvc()
	err = createResource(ctx, npSvc, cli, memberCluster.Name, "service")
	if err != nil {
		clog.Warn("NodePort service %v already exist: %v", npSvc.Name, err)
	}

	// create validate webhook to target cluster
	wh := makeWardenWebhook()
	err = createResource(ctx, wh, cli, memberCluster.Name, "validateWebhookConfiguration")
	if err != nil {
		return err
	}

	return nil
}

// makeDeployment set kubeconfig and jwt secret for warden
func makeDeployment(cluster string, isMemberCluster bool) *appsv1.Deployment {
	var (
		label = map[string]string{appKey: constants.Warden}

		args = []string{
			"-pivot-cluster-kubeconfig=/etc/kubeconfigs/pivot-kubeconfig",
			"-local-cluster-kubeconfig=/etc/kubeconfigs/local-kubeconfig",
			"-tls-cert=/etc/tls/tls.crt",
			"-tls-key=/etc/tls/tls.key",
			fmt.Sprintf("-in-member-cluster=%v", isMemberCluster),
			fmt.Sprintf("-cluster=%s", cluster),
			fmt.Sprintf("-pivot-cube-host=%s", env.PivotCubeHost()),
		}

		kubeConfigVolume = corev1.Volume{
			Name: kubeConfigSecretName,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: kubeConfigSecretName,
					Items: []corev1.KeyToPath{
						{
							Key:  "pivotCluster",
							Path: "pivot-kubeconfig",
						},
						{
							Key:  "localCluster",
							Path: "local-kubeconfig",
						},
					},
				},
			},
		}

		tlsVolume = corev1.Volume{
			Name: tlsSecretName,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: tlsSecretName,
				},
			},
		}

		helmVolume = corev1.Volume{
			Name: helmVolumeName,
			VolumeSource: corev1.VolumeSource{
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
		}

		timeZoneVolume = corev1.Volume{
			Name: "localtime",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{
					Path: "/etc/localtime",
				},
			},
		}

		//configVolume = corev1.Volume{
		//	Name: "config-volume",
		//	VolumeSource: corev1.VolumeSource{
		//		ConfigMap: &corev1.ConfigMapVolumeSource{
		//			LocalObjectReference: corev1.LocalObjectReference{
		//				Name: configMapName,
		//			},
		//			Items: []corev1.KeyToPath{
		//				{
		//					Key:  "config",
		//					Path: "kubeconfig",
		//				},
		//			},
		//		},
		//	},
		//}

		kubeConfigVolumeMount = corev1.VolumeMount{Name: kubeConfigSecretName, MountPath: "/etc/kubeconfigs", ReadOnly: true}
		tlsVolumeMount        = corev1.VolumeMount{Name: tlsSecretName, MountPath: "/etc/tls", ReadOnly: true}
		helmVolumeMount       = corev1.VolumeMount{Name: helmVolumeName, MountPath: "/root/helmchartpkg"}
		timeZoneVolumeMount   = corev1.VolumeMount{Name: "localtime", MountPath: "/etc/localtime"}
		//configVolumeMount     = corev1.VolumeMount{Name: "config-volume", MountPath: "/etc/config", ReadOnly: true}

		volumeMounts = []corev1.VolumeMount{
			//configVolumeMount,
			kubeConfigVolumeMount,
			timeZoneVolumeMount,
			helmVolumeMount,
			tlsVolumeMount,
		}

		volumes = []corev1.Volume{
			//configVolume,
			kubeConfigVolume,
			helmVolume,
			tlsVolume,
			timeZoneVolume,
		}
	)

	if !isMemberCluster {
		volumeMounts = []corev1.VolumeMount{kubeConfigVolumeMount, tlsVolumeMount, helmVolumeMount, timeZoneVolumeMount}
		volumes = []corev1.Volume{kubeConfigVolume, tlsVolume, helmVolume, timeZoneVolume}
		args = []string{
			"-pivot-cluster-kubeconfig=/etc/kubeconfigs/pivot-kubeconfig",
			"-local-cluster-kubeconfig=/etc/kubeconfigs/local-kubeconfig",
			"-in-member-cluster=false",
			"-tls-cert=/etc/tls/tls.crt",
			"-tls-key=/etc/tls/tls.key",
			fmt.Sprintf("-cluster=%s", cluster),
			fmt.Sprintf("-pivot-cube-host=%s", env.PivotCubeClusterIPSvc()),
		}
	}

	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      constants.Warden,
			Namespace: env.CubeNamespace(),
			Labels:    label,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: int32Ptr(1),
			Selector: &metav1.LabelSelector{
				MatchLabels: label,
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: label,
				},
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{
						{
							Name:  "downloader",
							Image: env.WardenInitImage(),
							Env: []corev1.EnvVar{
								{Name: "DOWNLOAD_CHARTS", Value: env.ChartsDownload()},
								{Name: "DOWNLOAD_URL", Value: env.ChartsDownloadUrl()},
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      helmVolumeName,
									MountPath: "/root/helmchartpkg",
								},
							},
						},
					},
					Containers: []corev1.Container{
						{
							Name:  constants.Warden,
							Image: env.WardenImage(),
							SecurityContext: &corev1.SecurityContext{
								RunAsUser:  int64Ptr(0),
								Privileged: boolPtr(true),
							},
							Args: args,
							Env: []corev1.EnvVar{
								{Name: "JWT_SECRET", Value: env.JwtSecret()},
								{Name: "GIN_MODE", Value: "release"},
							},
							VolumeMounts: volumeMounts,
						},
					},
					Tolerations: []corev1.Toleration{
						{
							Key:      masterMark,
							Operator: existsOp,
						},
						{
							Key:      constants.CubeNodeTaint,
							Operator: existsOp,
							Effect:   "NoSchedule",
						},
					},
					Volumes: volumes,
				},
			},
		},
	}
	return d
}

// makeKubeConfigCM make configmap container kubeConfig of pivot cluster
func makeKubeConfigCM(pivotCluster *clusterv1.Cluster) *corev1.ConfigMap {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      configMapName,
			Namespace: env.CubeNamespace(),
		},
		Data: map[string]string{"config": string(pivotCluster.Spec.KubeConfig)},
	}

	return cm
}

func makeKubeConfigSecret(pivotCluster, targetCluster *clusterv1.Cluster) *corev1.Secret {
	if pivotCluster == nil || targetCluster == nil {
		return nil
	}

	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name:      "kubeconfigs",
		Namespace: env.CubeNamespace(),
	},
		Data: map[string][]byte{
			"localCluster": targetCluster.Spec.KubeConfig,
			"pivotCluster": pivotCluster.Spec.KubeConfig,
		},
	}

	return s
}

// makePrevJob make prev job that used to install dependence into target cluster
func makePrevJob() *batchv1.Job {
	directoryType := corev1.HostPathDirectory

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "install-dependence",
			Namespace: env.CubeNamespace(),
		},
		Spec: batchv1.JobSpec{
			BackoffLimit: int32Ptr(4),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "install-dependence",
							Image: env.DependenceJobImage(),
							VolumeMounts: []corev1.VolumeMount{
								{
									MountPath: mountPki,
									Name:      mountName,
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: mountName,
							VolumeSource: corev1.VolumeSource{
								HostPath: &corev1.HostPathVolumeSource{
									Path: mountPki,
									Type: &directoryType,
								},
							},
						},
					},
					RestartPolicy: corev1.RestartPolicyNever,
					Affinity: &corev1.Affinity{
						NodeAffinity: &corev1.NodeAffinity{
							RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
								NodeSelectorTerms: []corev1.NodeSelectorTerm{
									{
										MatchExpressions: []corev1.NodeSelectorRequirement{
											{
												Key:      masterMark,
												Operator: existsOp,
											},
										},
									},
								},
							},
						},
					},
					Tolerations: []corev1.Toleration{
						{
							Key:      masterMark,
							Operator: existsOp,
						},
						{
							Key:      constants.CubeNodeTaint,
							Operator: existsOp,
							Effect:   "NoSchedule",
						},
					},
				},
			},
		},
	}
}

// dependenceJobTimeout bounds how long a member cluster's bootstrap job may run
// before the platform calls it failed. It is the same five minutes the
// reconcile used to spend blocked inside a poll, now named, and now a reason an
// operator can read instead of a bare context deadline.
const dependenceJobTimeout = 5 * time.Minute

// errDependenceJobRunning means the bootstrap job has not reported a result yet.
// It is not a failure: the caller requeues and comes back rather than holding
// the reconcile open for it.
var errDependenceJobRunning = errors.New("install-dependence job is still running")

// dependenceJobState is what the bootstrap job is, as far as one read can tell.
type dependenceJobState int

const (
	// dependenceJobAbsent means the job has not been created yet.
	dependenceJobAbsent dependenceJobState = iota
	// dependenceJobRunning means it exists and has not reported a result.
	dependenceJobRunning
	// dependenceJobSucceeded means it completed.
	dependenceJobSucceeded
	// dependenceJobFailed means it reported a failure, or ran past its bound.
	dependenceJobFailed
)

// readDependenceJob reports the state of the bootstrap job without waiting for
// it, plus a reason when it failed. The job mutates a member cluster's control
// plane, so the platform must wait for a result rather than assume one; what it
// must not do is the waiting inside a reconcile, where the operator sees
// nothing for five minutes and the cluster sits in a processing state.
func readDependenceJob(ctx context.Context, cli client.Client, name types.NamespacedName) (dependenceJobState, string, error) {
	job := batchv1.Job{}
	if err := cli.Get(ctx, name, &job); err != nil {
		if apierrors.IsNotFound(err) {
			return dependenceJobAbsent, "", nil
		}
		return dependenceJobAbsent, "", err
	}

	for _, c := range job.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case batchv1.JobComplete:
			return dependenceJobSucceeded, "", nil
		case batchv1.JobFailed:
			return dependenceJobFailed, fmt.Sprintf("%v: %v", c.Reason, c.Message), nil
		}
	}

	// A job that has run past its bound is a failure even though it has not said
	// so. Without this the reconcile would requeue forever on a job that never
	// reports, which would be worse than the timeout this replaced.
	started := job.CreationTimestamp.Time
	if job.Status.StartTime != nil {
		started = job.Status.StartTime.Time
	}
	if !started.IsZero() && time.Since(started) > dependenceJobTimeout {
		return dependenceJobFailed, fmt.Sprintf("still running after %s", dependenceJobTimeout), nil
	}

	return dependenceJobRunning, "", nil
}

// ensureDependenceJob creates the bootstrap job when the cluster has none and
// reports whether it has finished. It never waits, and it never re-creates a
// job that already reported a result, so a cluster that has been bootstrapped is
// not bootstrapped a second time by a later reconcile.
func ensureDependenceJob(ctx context.Context, cli client.Client, cluster string) (bool, error) {
	if env.DependenceJobImage() == "" {
		return false, fmt.Errorf("DEPENDENCE_JOB_IMAGE is empty, refusing to bootstrap cluster %v with an image that does not exist", cluster)
	}

	job := makePrevJob()
	name := types.NamespacedName{Name: job.Name, Namespace: job.Namespace}

	state, reason, err := readDependenceJob(ctx, cli, name)
	if err != nil {
		return false, err
	}

	switch state {
	case dependenceJobSucceeded:
		clog.Info("install dependence job(%v/%v) meet completed", name.Namespace, name.Name)
		return true, nil
	case dependenceJobFailed:
		return false, fmt.Errorf("install dependence job(%v/%v) failed: %v", name.Namespace, name.Name, reason)
	case dependenceJobRunning:
		clog.Info("install dependence job(%v/%v) is still running", name.Namespace, name.Name)
		return false, nil
	}

	if err := createResource(ctx, job, cli, cluster, "job"); err != nil {
		return false, err
	}

	return false, nil
}

func makeWardenSvc() *corev1.Service {
	label := map[string]string{
		appKey: constants.Warden,
	}

	s := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "warden",
			Namespace: env.CubeNamespace(),
			Labels:    label,
		},
		Spec: corev1.ServiceSpec{
			Selector: label,
			Type:     corev1.ServiceTypeNodePort,
			Ports: []corev1.ServicePort{
				{
					Name:       "https",
					Port:       7443,
					TargetPort: intstr.FromInt(7443),
					NodePort:   31443,
				},
				{
					Name:       "webhook",
					Port:       8443,
					TargetPort: intstr.FromInt(8443),
					NodePort:   32444,
				},
				{
					Name:       "health",
					Port:       9778,
					TargetPort: intstr.FromInt(9778),
					NodePort:   32445,
				},
			},
		},
	}

	return s
}

func makeNamespace() *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: env.CubeNamespace(),
		},
	}
}

const agentEnvironmentCRDName = "agentenvironments.app.kubecube.io"

// deployAgentEnvironmentCRD copies the environment anchor CRD from the pivot
// to a member, so a member does not depend on having received the chart
// upgrade's CRD pass. It is create-only like the other remote resources: an
// existing CRD is left to the chart's own upgrade path.
func deployAgentEnvironmentCRD(ctx context.Context, cli client.Client, cluster string) error {
	crd := makeAgentEnvironmentCRD()
	if crd == nil {
		return fmt.Errorf("the pivot cluster has no %s CRD, so a member cannot be prepared for environments", agentEnvironmentCRDName)
	}
	return createResource(ctx, crd, cli, cluster, "crd")
}

func makeAgentEnvironmentCRD() *apiextensionsv1.CustomResourceDefinition {
	pClient := clients.Interface().Kubernetes(constants.LocalCluster).Cache()
	crd := apiextensionsv1.CustomResourceDefinition{}
	if err := pClient.Get(context.Background(), types.NamespacedName{Name: agentEnvironmentCRDName}, &crd); err != nil {
		log.Error(err.Error())
		return nil
	}
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name:   crd.Name,
			Labels: crd.Labels,
		},
		Spec: crd.Spec,
	}
}

// makeCRDs install crds which labels contains "kubecube.io/crds=true", plus the
// environment anchor CRD the member clusters host themselves.
func makeCRDs() (crds []*apiextensionsv1.CustomResourceDefinition) {
	pClient := clients.Interface().Kubernetes(constants.LocalCluster).Cache()
	crdList := apiextensionsv1.CustomResourceDefinitionList{}

	labelSelector, err := labels.Parse(fmt.Sprintf("%v=%v", constants.CrdLabel, true))
	if err != nil {
		log.Error(err.Error())
	}

	err = pClient.List(context.Background(), &crdList, &client.ListOptions{LabelSelector: labelSelector})
	if err != nil {
		log.Error(err.Error())
	}

	for _, crd := range crdList.Items {
		if crd.Name == agentEnvironmentCRDName {
			continue
		}
		crds = append(crds, &apiextensionsv1.CustomResourceDefinition{
			ObjectMeta: metav1.ObjectMeta{
				Name:   crd.Name,
				Labels: crd.Labels,
			},
			Spec:   crd.Spec,
			Status: crd.Status,
		})
	}
	if anchor := makeAgentEnvironmentCRD(); anchor != nil {
		crds = append(crds, anchor)
	}

	return
}

func makeWardenWebhook() *v1.ValidatingWebhookConfiguration {
	pClient := clients.Interface().Kubernetes(constants.LocalCluster).Cache()
	wh := v1.ValidatingWebhookConfiguration{}
	key := types.NamespacedName{Name: webhookName}
	err := pClient.Get(context.Background(), key, &wh)
	if err != nil {
		log.Error(err.Error())
		return nil
	}

	return &v1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name: wh.Name,
		},
		Webhooks: wh.Webhooks,
	}
}

func makeTLSSecret() *corev1.Secret {
	pClient := clients.Interface().Kubernetes(constants.LocalCluster).Cache()
	secret := corev1.Secret{}
	key := types.NamespacedName{
		Name:      tlsSecretName,
		Namespace: env.CubeNamespace(),
	}
	err := pClient.Get(context.Background(), key, &secret)
	if err != nil {
		log.Error(err.Error())
	}

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secret.Name,
			Namespace: secret.Namespace,
		},
		Type: secret.Type,
		Data: secret.Data,
	}
}

func makeClusterRole() *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name: "kubecube-role",
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{"*"},
				Resources: []string{"*"},
				Verbs:     []string{"*"},
			},
			{
				NonResourceURLs: []string{"*"},
				Verbs:           []string{"*"},
			},
		},
	}
}

func makeClusterRoleBinding() *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name: "kubecube-rolebinding",
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: constants.K8sGroupRBAC,
			Kind:     constants.K8sKindClusterRole,
			Name:     "kubecube-role",
		},
		Subjects: []rbacv1.Subject{
			{
				Name:      "default",
				Kind:      constants.K8sKindServiceAccount,
				Namespace: env.CubeNamespace(),
			},
		},
	}
}
