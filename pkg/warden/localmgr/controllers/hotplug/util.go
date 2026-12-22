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

package hotplug

import (
	"bytes"
	"context"
	"encoding/json"
	"text/template"

	hotplugv1 "github.com/kubecube-io/kubecube/pkg/apis/hotplug/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
	"github.com/kubecube-io/kubecube/pkg/warden/utils"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	k8syaml "sigs.k8s.io/yaml"
)

const (
	featureConfigMap = "kubecube-feature-config"
)

// translate string to json
func YamlStringToJson(yamlStr string) (map[string]interface{}, error) {
	b, err := k8syaml.YAMLToJSON([]byte(yamlStr))
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	err = json.Unmarshal(b, &m)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// merge json
func MergeJson(a, b map[string]interface{}) map[string]interface{} {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	for key, bVal := range b {
		if aVal, ok := a[key]; ok {
			aMap, ok1 := aVal.(map[string]interface{})
			bMap, ok2 := bVal.(map[string]interface{})
			if ok1 && ok2 {
				bVal = MergeJson(aMap, bMap)
			}
		}
		if bVal != nil {
			a[key] = bVal
		}
	}
	return a
}

// merge yaml string
func MergeYamlString(ayaml, byaml string) (string, error) {
	ajson, err := YamlStringToJson(ayaml)
	if err != nil {
		return ayaml, err
	}
	bjson, err := YamlStringToJson(byaml)
	if err != nil {
		return ayaml, err
	}
	ret := MergeJson(ajson, bjson)
	retb, err := k8syaml.Marshal(ret)
	if err != nil {
		return ayaml, err
	}
	return string(retb), nil
}

// MergeHotplug use clusterConfig to cover commonConfig.
func MergeHotplug(commonConfig, clusterConfig hotplugv1.Hotplug) hotplugv1.Hotplug {
	clusterComponentMap := make(map[string]hotplugv1.ComponentConfig)
	for _, item := range clusterConfig.Spec.Component {
		clusterComponentMap[item.Name] = item
	}
	var componentArr []hotplugv1.ComponentConfig
	for _, i := range commonConfig.Spec.Component {
		j, ok := clusterComponentMap[i.Name]
		if !ok {
			i.Env = convertYaml(i.Env)
			componentArr = append(componentArr, i)
			continue
		}
		if j.Namespace != "" {
			i.Namespace = j.Namespace
		}
		if j.Status != "" {
			i.Status = j.Status
		}
		if j.PkgName != "" {
			i.PkgName = j.PkgName
		}
		if j.Env != "" {
			env, err := MergeYamlString(i.Env, j.Env)
			if err != nil {
				clog.Info("can not merge cluster config env to common config env, %s", i.Name)
				continue
			}
			i.Env = env
		}
		i.Env = convertYaml(i.Env)
		componentArr = append(componentArr, i)
	}
	commonConfig.Spec.Component = componentArr
	return commonConfig
}

// judge json equal
func JudgeJsonEqual(a interface{}, b interface{}) bool {
	am, aok := a.(map[string]interface{})
	bm, bok := b.(map[string]interface{})
	if !aok || !bok {
		aj, err := json.Marshal(a)
		if err != nil {
			return false
		}
		bj, err := json.Marshal(b)
		if err != nil {
			return false
		}
		return string(aj) == string(bj)
	}
	for k, av := range am {
		if bv, ok := bm[k]; ok {
			ret := JudgeJsonEqual(av, bv)
			if !ret {
				return false
			}
		} else {
			return false
		}
	}
	for k, bv := range bm {
		if av, ok := am[k]; ok {
			ret := JudgeJsonEqual(bv, av)
			if !ret {
				return false
			}
		} else {
			return false
		}
	}
	return true
}

// replace {{.cluster}} to real clusterName
func convertYaml(yamlStr string) string {
	if yamlStr == "" {
		return ""
	}
	templateParams := make(map[string]string)
	templateParams["cluster"] = utils.Cluster
	tmpl, err := template.New("env").Parse(yamlStr)
	if err != nil {
		clog.Info("can not parse env %v, %v", yamlStr, err)
		return yamlStr
	}
	var b1 bytes.Buffer
	err = tmpl.Execute(&b1, templateParams)
	if err != nil {
		clog.Info("can not parse env and set clusterName, %v, %v", yamlStr, err)
		return yamlStr
	}
	return b1.String()
}

// update feature configmap
func updateConfigMap(ctx context.Context, cli client.Client, results []*hotplugv1.DeployResult) error {
	cm := corev1.ConfigMap{}
	err := cli.Get(ctx, types.NamespacedName{Namespace: env.CubeNamespace(), Name: featureConfigMap}, &cm)
	if err != nil {
		return err
	}
	if cm.Data == nil {
		cm.Data = make(map[string]string)
	}
	for _, r := range results {
		cm.Data[r.Name] = r.Status
	}

	err = cli.Update(ctx, &cm)
	if err != nil {
		return err
	}

	return nil
}
