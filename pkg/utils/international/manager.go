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

package international

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/gogf/gf/v2/i18n/gi18n"
	v1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

type Gi18nManagers struct {
	Managers map[string]*gi18n.Manager
	lock     sync.RWMutex
}

type Config struct {
	Languages map[string]string
}

func InitGi18nManagers() (*Gi18nManagers, error) {
	// read kubecube-language-config
	kClient := clients.Interface().Kubernetes(constants.LocalCluster).Direct()
	if kClient == nil {
		return nil, errors.New("get pivot cluster client is nil")
	}
	cm := &v1.ConfigMap{}
	err := kClient.Get(context.Background(), client.ObjectKey{Name: "kubecube-language-config", Namespace: env.CubeNamespace()}, cm)
	if err != nil {
		clog.Error("get configmap kubecube-language-config from K8s err: %v", err)
		return nil, err
	}

	var languages []string
	languages = strings.Split(cm.Data["languages"], ",")
	m := &Gi18nManagers{
		Managers: make(map[string]*gi18n.Manager),
	}
	for _, l := range languages {
		inst := gi18n.Instance(l)
		inst.SetLanguage(l)
		m.Managers[l] = inst
	}
	return m, nil
}

func (g *Gi18nManagers) GetInstants(language string) *gi18n.Manager {
	g.lock.RLock()
	defer g.lock.RUnlock()
	return g.Managers[language]
}

func (g *Gi18nManagers) Translate(ctx context.Context, language string, content string) string {
	g.lock.RLock()
	m := g.Managers[language]
	g.lock.RUnlock()
	return m.Translate(ctx, content)
}
