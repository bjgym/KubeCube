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

package e2e

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/cli-runtime/pkg/resource"
	"k8s.io/client-go/restmapper"
	"sigs.k8s.io/yaml"

	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/yamldeploy"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

func RunE2ETests(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "E2e Suite")
}

var metadataAccessor = meta.NewAccessor()

func Init() {
	clog.Info("init basic data")
	// Read config.yaml
	readEnvConfig()
	// Create strong k8s client
	clients.InitCubeClientSetWithOpts(nil)
	cluster, err := multicluster.Interface().Get(constants.LocalCluster)
	if err != nil {
		clog.Info("failed to get cluster info: %v", err)
		return
	}
	groupResources, err := restmapper.GetAPIGroupResources(cluster.Client.ClientSet().Discovery())
	if err != nil {
		clog.Warn("restmapper get api group resources fail, %v", err)
		return
	}

	// read init yaml
	yamlFile, err := os.ReadFile("./mock/e2ebefore.yaml")
	if err != nil {
		clog.Error("failed to read yaml file : %v\n", err)
		return
	}

	yamls := strings.Split(string(yamlFile), "---")
	for i := 0; i < 20; i++ {
		ret := true
		for _, y := range yamls {
			if len(y) <= 0 {
				continue
			}
			bodyJson, err := yaml.YAMLToJSON([]byte(y))
			if err != nil {
				clog.Info("failed to parse yaml file : %v\n", err)
				return
			}
			obj, gvk, err := unstructured.UnstructuredJSONScheme.Decode(bodyJson, nil, nil)
			if err != nil {
				clog.Info("%v", err)
				continue
			}
			// new RestClient
			restClient, err := yamldeploy.NewRestClient(cluster.Config, gvk)
			if err != nil {
				clog.Info("%v", err)
				continue
			}

			restMapping, err := restmapper.NewDiscoveryRESTMapper(groupResources).RESTMapping(gvk.GroupKind(), gvk.Version)
			if err != nil {
				clog.Warn("create rest mapping fail, %v", err)
				continue
			}

			// get namespace
			namespace, err := metadataAccessor.Namespace(obj)
			if err != nil {
				clog.Info("%v", err)
				continue
			}
			// create
			restHelper := resource.NewHelper(restClient, restMapping)
			_, err = restHelper.Create(namespace, true, obj)
			if err != nil && !errors.IsAlreadyExists(err) {
				ret = false
			}
		}
		if ret {
			break
		}
		time.Sleep(time.Duration(5) * time.Second)
	}
}

func Clean() {
	clog.Info("clean basic data")
	cluster, err := multicluster.Interface().Get(constants.LocalCluster)
	if err != nil {
		clog.Info("failed to get cluster info: %v", err)
		return
	}
	groupResources, err := restmapper.GetAPIGroupResources(cluster.Client.ClientSet().Discovery())
	if err != nil {
		clog.Warn("restmapper get api group resources fail, %v", err)
		return
	}

	yamlFile, err := os.ReadFile("./mock/e2eafter.yaml")
	if err != nil {
		clog.Info("failed to read yaml file : %v\n", err)
		return
	}
	yamls := strings.Split(string(yamlFile), "---")

	for i := 0; i < 20; i++ {
		ret := true
		for _, y := range yamls {
			if len(y) <= 0 {
				continue
			}
			bodyJson, err := yaml.YAMLToJSON([]byte(y))
			if err != nil {
				clog.Info("failed to parse yaml file : %v\n", err)
				return
			}
			obj, gvk, err := unstructured.UnstructuredJSONScheme.Decode(bodyJson, nil, nil)
			if err != nil {
				clog.Info("%v", err)
				continue
			}
			// new RestClient
			restClient, err := yamldeploy.NewRestClient(cluster.Config, gvk)
			if err != nil {
				clog.Info("%v", err)
				continue
			}

			// init mapping
			restMapping, err := restmapper.NewDiscoveryRESTMapper(groupResources).RESTMapping(gvk.GroupKind(), gvk.Version)
			if err != nil {
				clog.Warn("create rest mapping fail, %v", err)
				continue
			}

			// get namespace
			namespace, err := metadataAccessor.Namespace(obj)
			if err != nil {
				clog.Info("%v", err)
				continue
			}
			name, err := metadataAccessor.Name(obj)
			if err != nil {
				clog.Info("%v", err)
				continue
			}

			restHelper := resource.NewHelper(restClient, restMapping)
			_, err = restHelper.Delete(namespace, name)
			if err != nil && !errors.IsNotFound(err) {
				ret = false
			}
		}
		if ret {
			break
		}
		time.Sleep(time.Duration(5) * time.Second)
	}
}

// Read env config
func readEnvConfig() {
	// todo commond line
	cfgFile := ""
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		current, err := os.Getwd()
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		viper.AddConfigPath(current)
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
	}
	viper.SetEnvPrefix("kubecube")
	viper.AutomaticEnv()
	if err := viper.ReadInConfig(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
