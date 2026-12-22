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

package kubeconfig

import (
	"os"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/clientcmd/api"
)

// LoadKubeConfigFromBytes load kubeConfig form raw config
func LoadKubeConfigFromBytes(kubeConfig []byte) (*rest.Config, error) {
	clientConfig, err := clientcmd.NewClientConfigFromBytes(kubeConfig)
	if err != nil {
		return nil, err
	}

	config, err := clientConfig.ClientConfig()
	if err != nil {
		return nil, err
	}

	return config, nil
}

// BuildKubeConfigFromRestConfig build kubeConfig from config use cert way
func BuildKubeConfigFromRestConfig(config *rest.Config) ([]byte, error) {
	apiConfig := api.NewConfig()

	apiCluster := &api.Cluster{
		Server:                   config.Host,
		CertificateAuthorityData: config.CAData,
	}

	apiConfig.Clusters["kubernetes"] = apiCluster

	apiConfig.AuthInfos["kubernetes-admin"] = &api.AuthInfo{
		ClientCertificateData: config.CertData,
		ClientKeyData:         config.KeyData,
		Token:                 config.BearerToken,
		TokenFile:             config.BearerTokenFile,
		Username:              config.Username,
		Password:              config.Password,
	}

	apiConfig.Contexts["kubernetes-admin@kubernetes"] = &api.Context{
		Cluster:  "kubernetes",
		AuthInfo: "kubernetes-admin",
	}

	apiConfig.CurrentContext = "kubernetes-admin@kubernetes"

	return clientcmd.Write(*apiConfig)
}

// ConfigMeta is meta of kubeConfig
type ConfigMeta struct {
	Config  *rest.Config
	Cluster string
	User    string
	Token   string
	// Namespace pins the context to one namespace. Empty means
	// cluster-wide — every context before namespace-grain membership. A
	// namespace-grain member's shell, kubectl or any consumer of this
	// kubeconfig must never see past the grain's grant, so its context
	// always names the managed namespace.
	Namespace string
}

// BuildKubeConfigForUser build kubeConfig for specified user, aggregate
// if there are clusters more than one. Only token way support.
func BuildKubeConfigForUser(cms []*ConfigMeta) ([]byte, error) {
	apiConfig := api.NewConfig()

	for _, cm := range cms {

		cluster := cm.Cluster
		authInfo := cluster + "-" + cm.User
		context := authInfo + "@" + cluster

		apiConfig.Clusters[cluster] = &api.Cluster{
			Server: cm.Config.Host,
			// todo: set cube ca to access auth proxy server
			//CertificateAuthorityData: cm.Config.CAData,
			InsecureSkipTLSVerify: true,
		}

		apiConfig.AuthInfos[authInfo] = &api.AuthInfo{
			Token: cm.Token,
		}

		apiConfig.Contexts[context] = &api.Context{
			Cluster:   cluster,
			AuthInfo:  authInfo,
			Namespace: cm.Namespace,
		}

		apiConfig.CurrentContext = context

	}

	return clientcmd.Write(*apiConfig)
}

func LoadKubeConfigFromFlags(kubeconfigPath string) ([]byte, error) {
	return os.ReadFile(kubeconfigPath)
}
