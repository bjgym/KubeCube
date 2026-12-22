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

package github

import (
	"context"

	v1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/authentication"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/hotplug"
)

const configMapName = "kubecube-auth-config"

func getConfig() authentication.GitHubConfig {
	var gitHubConfig authentication.GitHubConfig

	kClient := clients.Interface().Kubernetes(constants.LocalCluster).Cache()
	if kClient == nil {
		clog.Error("get pivot cluster client is nil")
		return gitHubConfig
	}
	cm := &v1.ConfigMap{}
	err := kClient.Get(context.Background(), client.ObjectKey{Name: configMapName, Namespace: env.CubeNamespace()}, cm)
	if err != nil {
		clog.Error("get configmap from K8s err: %v", err)
		return gitHubConfig
	}

	config := cm.Data["github"]
	if config == "" {
		clog.Error("github config is nil")
		return gitHubConfig
	}
	configJson, err := hotplug.YamlStringToJson(config)
	if err != nil {
		clog.Error("%v", err.Error())
		return gitHubConfig
	}
	if configJson["enabled"] != nil && configJson["enabled"].(bool) == true {
		gitHubConfig.GitHubIsEnable = true
	} else {
		return gitHubConfig
	}

	if configJson["clientId"] != nil {
		gitHubConfig.ClientID = configJson["clientId"].(string)
	}
	if configJson["clientSecret"] != nil {
		gitHubConfig.ClientSecret = configJson["clientSecret"].(string)
	}
	return gitHubConfig
}
