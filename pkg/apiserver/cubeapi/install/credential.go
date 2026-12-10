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

package install

import (
	"context"
	"fmt"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"os"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clients"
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
	Mint(clusterName string) (string, error)
}

const (
	// onboardingServiceAccount is the identity a member's first registration
	// uses. It is a dedicated account rather than the warden's own: the chart
	// already creates a warden identity with the platform's narrow rule set,
	// and a separate onboarding identity means a command that leaks yields
	// exactly "create one Cluster object" and nothing else. Its tokens can be
	// revoked without disturbing a warden that is already healthy.
	onboardingServiceAccount = "kubecube-onboard"

	// tokenTTL is how long the minted credential is good for. It only has to
	// survive the minutes between the bootstrap downloading it and the installer
	// replacing it with the in-cluster ServiceAccount token, so it is
	// deliberately short: a credential the platform stops needing should stop
	// working.
	tokenTTL = time.Hour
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

func (m *ServiceAccountMinter) Mint(clusterName string) (string, error) {
	ns := m.Namespace
	if ns == "" {
		ns = env.CubeNamespace()
	}

	// The identity is the chart's, not this code's.
	//
	// It used to be created here when absent, which was wrong in a way that took
	// a real upgrade to show: a deployment whose objects are managed by Helm
	// cannot adopt an object that something else created, so a pivot that had
	// served one command could no longer be upgraded. The rule that keeps it
	// simple is the ordinary one — the chart owns what it declares, and code
	// that needs a declared object reports its absence rather than importing it.
	if err := m.requireServiceAccount(ns); err != nil {
		return "", err
	}

	internal, err := multicluster.Interface().Get(constants.LocalCluster)
	if err != nil || internal == nil || internal.Config == nil {
		return "", fmt.Errorf("the platform has no client configuration to mint a token from: %v", err)
	}

	cs, err := kubernetes.NewForConfig(internal.Config)
	if err != nil {
		return "", fmt.Errorf("cannot build the clientset: %v", err)
	}

	granted, err := cs.CoreV1().ServiceAccounts(ns).CreateToken(
		context.Background(),
		onboardingServiceAccount,
		&authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{
				// No audience is named: the token is for the pivot's own API
				// server and nothing else, which is what an unset audience
				// means here.
				ExpirationSeconds: ptr(int64(tokenTTL.Seconds())),
			},
		},
		metav1.CreateOptions{},
	)
	if err != nil {
		return "", fmt.Errorf("cannot mint a token for %v/%v: %v", ns, onboardingServiceAccount, err)
	}

	return kubeConfigFor(internal.Config, granted.Status.Token, clusterName)
}

// requireServiceAccount reports whether the onboarding identity exists, and says
// what to do when it does not.
//
// It does not create it. An object a controller creates cannot be adopted by a
// Helm release that later declares it, and the failure is not "this command did
// not work" but "this pivot can no longer be upgraded" — which is a much worse
// thing to hand someone. A missing account means the chart that owns it is older
// than this binary, and the fix is to upgrade the chart.
func (m *ServiceAccountMinter) requireServiceAccount(ns string) error {
	cli := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	ctx := context.Background()

	existing := &corev1.ServiceAccount{}
	err := cli.Get(ctx, client.ObjectKey{Name: onboardingServiceAccount, Namespace: ns}, existing)
	if err == nil {
		return nil
	}
	if apierrors.IsNotFound(err) {
		return fmt.Errorf(
			"the onboarding identity %v/%v does not exist: this pivot's chart is older than this binary, upgrade the chart so it creates the account, its ClusterRole and its binding",
			ns, onboardingServiceAccount)
	}
	return err
}

// kubeConfigFor renders a kubeconfig for the minted token.
//
// The CA is carried rather than skipped. A bootstrap that registered with
// InsecureSkipTLSVerify would accept whatever certificate the network handed it,
// which turns the one credential a command carries into a credential for
// anything listening on that address.
func kubeConfigFor(restConfig *rest.Config, token, clusterName string) (string, error) {
	cfg := api.NewConfig()

	clusterEntryName := "pivot"
	userName := clusterName + "-onboard"

	// The pivot dials its own API server through a ClusterIP, which a member
	// cannot reach: the member is outside the cluster. The address that works from
	// outside is the NodePort the chart publishes, and it is the one the operator's
	// command already carries.
	server := externalPivotAddress(restConfig, clusterName)
	if server == "" {
		return "", fmt.Errorf("this pivot does not know its own external address: set global.nodeIP and the NodePort, or give the console a Host it can use")
	}

	ca := restConfig.CAData
	if len(ca) == 0 && restConfig.CAFile != "" {
		// Running in a pod, the REST config points at the mounted CA rather than
		// carrying its bytes. A kubeconfig needs the bytes: a member has no such
		// file, and without the CA the member would have to skip verification,
		// which turns the one credential a command carries into a credential for
		// whatever answers on that address.
		body, err := os.ReadFile(restConfig.CAFile)
		if err != nil {
			return "", fmt.Errorf("cannot read the platform's CA at %v: %v", restConfig.CAFile, err)
		}
		ca = body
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

// externalPivotAddress answers the address a member outside the cluster dials.
//
// The platform's own REST config points at a ClusterIP, which only exists inside
// the platform's network. `PIVOT_CUBE_HOST` is what the chart gives every
// component for exactly this purpose — it is `<nodeIP>:30443`, the NodePort a
// member's warden dials — so the credential uses it too. Falling back to the
// REST config's host would hand a member an address it cannot resolve, which
// reads as "the command worked and the cluster never appeared".
func externalPivotAddress(restConfig *rest.Config, clusterName string) string {
	if host := env.PivotCubeHost(); host != "" {
		return "https://" + host
	}
	// No PivotCubeHost: a local run outside a chart. The REST config's host is
	// then the only address there is, and it is reachable because the binary and
	// the API server are on the same side.
	if restConfig != nil && restConfig.Host != "" {
		return restConfig.Host
	}
	return ""
}

func ptr[T any](v T) *T {
	return &v
}
