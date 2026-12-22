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

package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/clientcmd/api"

	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

// CredentialMinter answers a kubeconfig a member's warden uses to create its
// Cluster object on the pivot.
//
// It is an interface because what it answers is a credential: a test asserts on
// the calls it is asked to make, and a deployment gets the one below. Keeping it
// narrow is deliberate — the request is "a credential for this cluster", not "any
// credential", and a wider interface invites the platform's own administrator
// credential into a place it should never be.
type CredentialMinter interface {
	// Mint answers a credential for this cluster that dials this pivot address.
	//
	// The address is an argument rather than something this code re-derives,
	// because the two callers know different things: the command was minted with
	// the operator's console in hand, and the credential is fetched later by a
	// shell on another cluster with no origin. Resolving it twice produced two
	// answers, and the member dialled one that answered nothing.
	Mint(clusterName, pivotAPI string) (string, error)
}

const (
	// onboardingServiceAccountPrefix names the identity one cluster's warden is
	// given on the pivot. One identity per cluster rather than one shared
	// account: the warden needs the warden role's reads and registration, and it
	// needs to write the scoped kubeconfig back onto its own Cluster object.
	// A shared account would let every member's warden patch every other member's
	// Cluster object, while a per-cluster account's ClusterRole names exactly one
	// Cluster in its resourceNames.
	onboardingServiceAccountPrefix = "kubecube-onboard-"

	// wardenRoleName is the chart-owned ClusterRole a warden is bound to on its
	// pivot. The per-cluster account is bound to the same role the manual member
	// installer mints a warden-agent token for, so register mode does not grow a
	// second rule set. The chart owns the role; this code only binds to it.
	wardenRoleName = "warden-role"

	// wardenCredentialTTL is how long the issued kubeconfig is good for. The
	// warden reads it once at startup and does not renew it, and the manual
	// installer's Secret token had no expiry, so this is set long enough to match
	// that lifetime rather than the short life of a registration-only token.
	wardenCredentialTTL = 10 * 365 * 24 * time.Hour
)

// ServiceAccountMinter mints the registration credential from a ServiceAccount.
type ServiceAccountMinter struct {
	// Namespace is where the ServiceAccount lives: the platform's own namespace,
	// which is where a member's warden lands.
	Namespace string
}

func NewServiceAccountMinter() *ServiceAccountMinter {
	return &ServiceAccountMinter{Namespace: env.CubeNamespace()}
}

func (m *ServiceAccountMinter) Mint(clusterName, pivotAPI string) (string, error) {
	ns := m.Namespace
	if ns == "" {
		ns = env.CubeNamespace()
	}

	internal, err := multicluster.Interface().Get(constants.LocalCluster)
	if err != nil || internal == nil || internal.Config == nil {
		return "", fmt.Errorf("the platform has no client configuration to mint a token from: %v", err)
	}

	cs, err := kubernetes.NewForConfig(internal.Config)
	if err != nil {
		return "", fmt.Errorf("cannot build the clientset: %v", err)
	}

	ctx := context.Background()
	saName, err := ensureOnboardingIdentity(ctx, cs, ns, clusterName)
	if err != nil {
		return "", err
	}

	granted, err := cs.CoreV1().ServiceAccounts(ns).CreateToken(
		ctx,
		saName,
		&authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{
				// No audience is named: the token is for the pivot's own API
				// server and nothing else, which is what an unset audience
				// means here.
				ExpirationSeconds: ptr(int64(wardenCredentialTTL.Seconds())),
			},
		},
		metav1.CreateOptions{},
	)
	if err != nil {
		return "", fmt.Errorf("cannot mint a token for %v/%v: %v", ns, saName, err)
	}

	return kubeConfigFor(internal.Config, granted.Status.Token, clusterName, pivotAPI)
}

// onboardingIdentityName answers the deterministic name shared by the
// ServiceAccount, its ClusterRole and its own binding for one cluster.
//
// A cluster name can be 253 characters and an object name can hold only part of
// that shape; hashing the name keeps the object name short, stable for the same
// cluster, and distinct for two clusters whose names begin the same way.
func onboardingIdentityName(clusterName string) string {
	sum := sha256.Sum256([]byte(clusterName))
	return onboardingServiceAccountPrefix + hex.EncodeToString(sum[:6])
}

// onboardingObjects builds every object one cluster's onboarding identity needs.
//
// The ClusterRole names the one Cluster it may read and patch. Binding the
// account to the chart-owned warden role supplies the reads and registration a
// running warden needs; that role is shared and deliberately carries no write
// to Cluster objects, which is why the narrow per-cluster rule is separate.
func onboardingObjects(clusterName, namespace string) (*corev1.ServiceAccount, *rbacv1.ClusterRole, *rbacv1.ClusterRoleBinding, *rbacv1.ClusterRoleBinding) {
	name := onboardingIdentityName(clusterName)
	labels := map[string]string{"kubecube.io/component": "onboarding"}
	annotations := map[string]string{"kubecube.io/onboarding-cluster": clusterName}

	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels, Annotations: annotations},
	}

	role := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels, Annotations: annotations},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups:     []string{"cluster.kubecube.io"},
				Resources:     []string{"clusters"},
				ResourceNames: []string{clusterName},
				Verbs:         []string{"get", "patch"},
			},
		},
	}

	ownBinding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels, Annotations: annotations},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     name,
		},
		Subjects: []rbacv1.Subject{
			{Kind: "ServiceAccount", Name: name, Namespace: namespace},
		},
	}

	wardenBinding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name + "-warden", Labels: labels, Annotations: annotations},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     wardenRoleName,
		},
		Subjects: []rbacv1.Subject{
			{Kind: "ServiceAccount", Name: name, Namespace: namespace},
		},
	}

	return sa, role, ownBinding, wardenBinding
}

// ensureOnboardingIdentity creates the per-cluster identity and returns its
// ServiceAccount name. An object that already exists is left alone: the objects
// are a pure function of the cluster name, so a second command for the same
// cluster reuses them.
func ensureOnboardingIdentity(ctx context.Context, cs kubernetes.Interface, namespace, clusterName string) (string, error) {
	// The chart owns warden-role. A pivot whose chart predates it would produce a
	// credential that can register a cluster and then cannot run a warden, so
	// report the missing role here rather than after an install.
	if _, err := cs.RbacV1().ClusterRoles().Get(ctx, wardenRoleName, metav1.GetOptions{}); err != nil {
		if apierrors.IsNotFound(err) {
			return "", fmt.Errorf("this pivot has no %v ClusterRole: its chart is older than this binary; upgrade the chart", wardenRoleName)
		}
		return "", fmt.Errorf("cannot read the %v ClusterRole: %v", wardenRoleName, err)
	}

	sa, role, ownBinding, wardenBinding := onboardingObjects(clusterName, namespace)

	if _, err := cs.CoreV1().ServiceAccounts(namespace).Create(ctx, sa, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return "", fmt.Errorf("cannot create the onboarding ServiceAccount %v/%v: %v", namespace, sa.Name, err)
	}
	if _, err := cs.RbacV1().ClusterRoles().Create(ctx, role, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return "", fmt.Errorf("cannot create the onboarding ClusterRole %v: %v", role.Name, err)
	}
	if _, err := cs.RbacV1().ClusterRoleBindings().Create(ctx, ownBinding, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return "", fmt.Errorf("cannot create the onboarding ClusterRoleBinding %v: %v", ownBinding.Name, err)
	}
	if _, err := cs.RbacV1().ClusterRoleBindings().Create(ctx, wardenBinding, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return "", fmt.Errorf("cannot bind the onboarding identity to %v: %v", wardenRoleName, err)
	}

	return sa.Name, nil
}

// kubeConfigFor renders a kubeconfig for the minted token.
//
// The CA is carried rather than skipped. A bootstrap that registered with
// InsecureSkipTLSVerify would accept whatever certificate the network handed it,
// which turns the one credential a command carries into a credential for
// anything listening on that address.
func kubeConfigFor(restConfig *rest.Config, token, clusterName, pivotAPI string) (string, error) {
	cfg := api.NewConfig()

	clusterEntryName := "pivot"
	userName := clusterName + "-onboard"

	// The address the command already carries. It was decided while the console
	// was in hand and written down with the token; resolving it here again would
	// answer with a different value, because this request has no origin.
	if pivotAPI == "" {
		return "", fmt.Errorf("the onboarding command recorded no pivot address, so there is nothing for the member to dial; generate a new command")
	}
	server := pivotAPI
	if !strings.HasPrefix(server, "http://") && !strings.HasPrefix(server, "https://") {
		server = "https://" + server
	}

	// The CA has to be the one that signed the certificate at THIS address.
	//
	// The server above is the pivot's Kubernetes API server (`<nodeIP>:6443`), so
	// the CA is the cluster's own. Carrying the platform's serving certificate
	// instead — the one `cube-tls-secret` holds for cube's HTTPS listener on 30443
	// — made every redeemable credential fail with "certificate signed by unknown
	// authority" against 6443. That was observed on a real pivot: substituting the
	// cluster CA for the platform one turned the TLS failure into a 403, which is
	// the authentication working and the token being read.
	//
	// A registration credential is a Kubernetes credential: the warden presents it
	// to the API server to create its Cluster object, so it has to trust that
	// server. Nothing on this path talks to cube's HTTPS port.
	ca, err := apiServerCA(restConfig)
	if err != nil {
		return "", err
	}

	cfg.Clusters[clusterEntryName] = &api.Cluster{
		Server:                   server,
		CertificateAuthorityData: ca,
	}
	cfg.AuthInfos[userName] = &api.AuthInfo{Token: token}
	cfg.Contexts[clusterEntryName] = &api.Context{
		Cluster:  clusterEntryName,
		AuthInfo: userName,
	}
	cfg.CurrentContext = clusterEntryName

	raw, err := clientcmd.Write(*cfg)
	if err != nil {
		return "", fmt.Errorf("cannot render the registration kubeconfig: %v", err)
	}
	return string(raw), nil
}

func ptr[T any](v T) *T {
	return &v
}

// apiServerCA answers the CA that signed the certificate at the pivot's
// Kubernetes API server, which is the server the credential is for.
//
// The REST config is the platform's own client configuration for that server: in
// a pod it points at the mounted CA file rather than carrying the bytes, and a
// kubeconfig needs the bytes because the member has no such file. Reading the
// file is therefore the ordinary path here, not a fallback.
//
// This deliberately does NOT read `cube-tls-secret`. That secret is the
// certificate for cube's own HTTPS listener on 30443 — a different server, with
// a different CA — and carrying it here produced a credential that failed to
// verify against 6443 on a real pivot.
func apiServerCA(restConfig *rest.Config) ([]byte, error) {
	if len(restConfig.CAData) > 0 {
		return restConfig.CAData, nil
	}
	if restConfig.CAFile != "" {
		body, err := os.ReadFile(restConfig.CAFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read the pivot's apiserver CA at %v: %v", restConfig.CAFile, err)
		}
		if len(body) == 0 {
			return nil, fmt.Errorf("the pivot's apiserver CA at %v is empty", restConfig.CAFile)
		}
		return body, nil
	}
	if restConfig.Insecure {
		// A pivot configured to skip verification has told us it has no CA to
		// hand out. Carrying an empty one would produce a kubeconfig that trusts
		// nothing, so this is an error rather than a silent downgrade: the fix
		// is at the pivot, not in a credential it hands to a member.
		return nil, fmt.Errorf("the pivot's client configuration skips TLS verification, so it has no CA to pin; configure its apiserver CA instead")
	}
	return nil, fmt.Errorf("the pivot's client configuration carries no apiserver CA, so a member cannot verify the API server it registers against")
}
