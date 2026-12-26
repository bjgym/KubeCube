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

package cluster

import (
	"context"
	"errors"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	"github.com/kubecube-io/kubecube/pkg/namespacegrain"
	"github.com/kubecube-io/kubecube/pkg/utils/kubeconfig"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// preflightObject is one concrete probe. Dry-run needs a real typed object;
// the list below returns client-go types directly.
type preflightObject struct {
	name string
	obj  interface{}
}

// preflightProbes is the set of creates namespace-grain onboarding will perform
// through the submitted credential. Each probe mirrors one kind of object the
// namespace-scoped install set creates: a Role (with the exact rules the
// controller will install), a RoleBinding, a ServiceAccount, a Secret and a
// Deployment. A credential that cannot dry-run-create all of them cannot
// complete onboarding, and admission is the place that answer belongs — after
// it, the record would land and the controller would loop on Forbidden forever
// (the sit-98 failure).
//
// The probes are deliberately NOT SelfSubjectAccessReviews. SSAR answers what
// the authorizer would decide, and some authorizer chains answer it wrong: the
// lab member whose onboarding motivated this preflight answers SSAR "yes" for
// CRD creation while a real create is Forbidden. A dry-run create is the ground
// truth because it walks the identical authorization path as the real one.
func preflightProbes(namespace string) []preflightObject {
	return []preflightObject{
		{
			name: "Role",
			obj: &rbacv1.Role{
				ObjectMeta: metav1.ObjectMeta{Name: "kubecube-preflight-role", Namespace: namespace},
				Rules:      namespacegrain.RoleRules(),
			},
		},
		{
			name: "RoleBinding",
			obj: &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "kubecube-preflight-binding", Namespace: namespace},
				RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "kubecube-preflight-role"},
				Subjects: []rbacv1.Subject{{
					Kind: "ServiceAccount", Name: "default", Namespace: namespace,
				}},
			},
		},
		{
			name: "ServiceAccount",
			obj: &corev1.ServiceAccount{
				ObjectMeta: metav1.ObjectMeta{Name: "kubecube-preflight-sa", Namespace: namespace},
			},
		},
		{
			name: "Secret",
			obj: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "kubecube-preflight-secret", Namespace: namespace},
				Type:       corev1.SecretTypeOpaque,
				Data:       map[string][]byte{"probe": []byte("probe")},
			},
		},
		{
			name: "Deployment",
			obj: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "kubecube-preflight-deploy", Namespace: namespace},
				Spec: appsv1.DeploymentSpec{
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "kubecube-preflight"}},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "kubecube-preflight"}},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{
								Name:  "pause",
								Image: "registry.k8s.io/pause:3.9",
							}},
						},
					},
				},
			},
		},
	}
}

// readAnchor answers the identity triple of the (cluster, namespace) pair the
// credential names. Every field is read with the member's own credential, which
// is why the anchor is always observable no matter how restricted that
// credential is: the server URL comes from the kubeconfig itself, reading one's
// own namespace is allowed to any authenticated identity, and the token's
// `kubernetes.io` claim names the namespace and the ServiceAccount uid.
func readAnchor(ctx context.Context, config *rest.Config, rawKubeConfig []byte, namespace string) (*clusterv1.MemberAnchor, error) {
	anchor := &clusterv1.MemberAnchor{ServerURL: config.Host}

	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("build client for the submitted kubeconfig: %v", err)
	}

	ns, err := client.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("read namespace %v with the submitted credential: %v", namespace, err)
	}
	anchor.NamespaceUID = string(ns.UID)

	anchor.ServiceAccountUID = kubeconfig.ServiceAccountUIDFromKubeConfig(rawKubeConfig, namespace)

	return anchor, nil
}

// The default client-go scheme does not register CRDs. Keep the preflight
// independent of any scheme registrations made by other components.
func newClusterPreflightClient(config *rest.Config) (client.Client, error) {
	scheme := runtime.NewScheme()
	if err := apiextensionsv1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	return client.New(config, client.Options{Scheme: scheme})
}

// clusterGrainPreflight verifies that the submitted credential can do what
// cluster-grain onboarding requires: write at cluster scope. Only the first
// probe that matters is run — CRD creation — because it is the step the
// controller performs before anything else, and the one whose refusal
// historically looped forever (a namespace-only credential passes handshake
// and fails exactly there, see preflight.go's history for the sit-98 report).
func clusterGrainPreflight(ctx context.Context, config *rest.Config) error {
	// controller-runtime's client carries CRDs where client-go's clientset
	// does not, and it is the same client the controller uses for the real
	// deployment — the preflight walks the identical write path.
	cli, err := newClusterPreflightClient(config)
	if err != nil {
		return fmt.Errorf("build client for the submitted kubeconfig: %v", err)
	}

	probe := &apiextensionsv1.CustomResourceDefinition{
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "probes.kubecube.io",
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Kind:     "KubecubePreflight",
				Plural:   "kubecubepreflights",
				Singular: "kubecubepreflight",
				ListKind: "KubecubePreflightList",
			},
			Scope: apiextensionsv1.ClusterScoped,
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{
				Name:    "v1",
				Served:  true,
				Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{
					OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
						Type:                   "object",
						XPreserveUnknownFields: boolPtr(true),
					},
				},
			}},
		},
	}

	probe.Name = probe.Spec.Names.Plural + "." + probe.Spec.Group
	dryRun := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
	err = cli.Create(ctx, probe, &client.CreateOptions{DryRun: dryRun.DryRun})
	if err != nil {
		if apierrors.IsForbidden(err) {
			return fmt.Errorf(
				"the submitted kubeconfig cannot onboard a cluster-grain member: creating cluster-scoped objects (CustomResourceDefinition) is forbidden for it. " +
					"Onboard with a credential that holds cluster-admin rights, or use the namespace-grain path (accessScope=namespace) if the credential only owns one namespace")
		}
		return fmt.Errorf("cluster-grain preflight failed: %v", err)
	}
	return nil
}

// namespaceGrainPreflight runs the full admission preflight for a
// namespace-grain member: the anchor read plus a dry-run create of every kind
// onboarding will need. The returned anchor is complete when the error is nil.
//
// The preflight exists because Kubernetes RBAC has no way to delegate a
// cluster-scoped create to a namespace Role, and because the failure that
// motivated it was silent: an object landed, the controller looped on
// Forbidden, and the only trace lived in cube's logs. Refusing here names the
// missing verbs in the answer the console can show.
func namespaceGrainPreflight(ctx context.Context, rawKubeConfig []byte, namespace string) (*clusterv1.MemberAnchor, error) {
	if namespace == "" {
		return nil, fmt.Errorf("managedNamespace is required for a namespace-grain member")
	}

	config, err := kubeconfig.LoadKubeConfigFromBytes(rawKubeConfig)
	if err != nil {
		return nil, fmt.Errorf("kubeConfig invalid: %v", err)
	}

	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("build client for the submitted kubeconfig: %v", err)
	}

	var missing []string
	for _, probe := range preflightProbes(namespace) {
		if err := dryRunCreate(ctx, client, probe.obj, namespace); err != nil {
			missing = append(missing, fmt.Sprintf("%s: %v", probe.name, err))
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf(
			"the submitted kubeconfig cannot onboard a namespace-grain member; dry-run create in namespace %q failed for: %s. "+
				"Grant the credential those verbs in the namespace, or onboard with a credential that holds them",
			namespace, strings.Join(missing, "; "))
	}

	anchor, err := readAnchor(ctx, config, rawKubeConfig, namespace)
	if err != nil {
		return nil, err
	}
	return anchor, nil
}

// dryRunCreate creates one probe object with DryRun=all: the apiserver runs
// admission and authorization, then discards the object. The probe names are
// fixed and preflight-specific. A dry-run Role is never persisted, so a
// RoleBinding may also report a missing Role during its bind check.
func dryRunCreate(ctx context.Context, client kubernetes.Interface, obj interface{}, namespace string) error {
	dryRun := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}

	switch o := obj.(type) {
	case *rbacv1.Role:
		_, err := client.RbacV1().Roles(namespace).Create(ctx, o, dryRun)
		return classifyPreflightErr("Role", err)
	case *rbacv1.RoleBinding:
		_, err := client.RbacV1().RoleBindings(namespace).Create(ctx, o, dryRun)
		return classifyPreflightErr("RoleBinding", err)
	case *corev1.ServiceAccount:
		_, err := client.CoreV1().ServiceAccounts(namespace).Create(ctx, o, dryRun)
		return classifyPreflightErr("ServiceAccount", err)
	case *corev1.Secret:
		_, err := client.CoreV1().Secrets(namespace).Create(ctx, o, dryRun)
		return classifyPreflightErr("Secret", err)
	case *appsv1.Deployment:
		_, err := client.AppsV1().Deployments(namespace).Create(ctx, o, dryRun)
		return classifyPreflightErr("Deployment", err)
	default:
		return fmt.Errorf("preflight has no dry-run creator for %T", obj)
	}
}

// classifyPreflightErr turns one probe result into an operator-facing sentence.
func classifyPreflightErr(kind string, err error) error {
	if err == nil {
		return nil
	}
	if apierrors.IsNotFound(err) {
		var status apierrors.APIStatus
		if errors.As(err, &status) {
			if details := status.Status().Details; details != nil {
				switch strings.ToLower(details.Kind) {
				case "namespaces", "namespace":
					return fmt.Errorf("namespace not found")
				case "roles", "role":
					if kind == "RoleBinding" {
						return fmt.Errorf("cannot validate RoleBinding against the dry-run Role: check bind permission for the referenced Role in the target namespace")
					}
				}
			}
		}
		return fmt.Errorf("create %s failed: referenced resource not found", kind)
	}
	if apierrors.IsForbidden(err) {
		return fmt.Errorf("create %s is forbidden for this credential", kind)
	}
	return fmt.Errorf("create %s failed: %v", kind, err)
}

// namespaceExists answers whether the named namespace is readable with the
// given credential — the L1 observation the controller re-verifies.
func namespaceExists(ctx context.Context, client kubernetes.Interface, namespace string) (bool, error) {
	_, err := client.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// namespaceUID reads the managed namespace's uid with the given credential, for
// the controller's drift check: a uid that differs from the anchor's means the
// namespace was deleted and recreated under the same name.
func namespaceUID(ctx context.Context, client kubernetes.Interface, namespace string) (string, error) {
	ns, err := client.CoreV1().Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	return string(ns.UID), nil
}

// boolPtr is a small literal helper the CRD probe needs.
func boolPtr(b bool) *bool {
	return &b
}
