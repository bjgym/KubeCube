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
	"strings"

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

func (m *ServiceAccountMinter) Mint(clusterName, pivotAPI string) (string, error) {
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

	return kubeConfigFor(internal.Config, granted.Status.Token, clusterName, pivotAPI)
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
func kubeConfigFor(restConfig *rest.Config, token, clusterName, pivotAPI string) (string, error) {
	cfg := api.NewConfig()

	clusterEntryName := "pivot"
	userName := clusterName + "-onboard"

	// The pivot dials its own API server through a ClusterIP, which a member
	// cannot reach: the member is outside the cluster. The address that works from
	// outside is the NodePort the chart publishes, and it is the one the operator's
	// command already carries.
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
