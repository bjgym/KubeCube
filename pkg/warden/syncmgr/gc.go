/*
Copyright 2023 KubeCube Authors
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

package syncmgr

import (
	"context"
	"strings"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type Gc struct {
	client.Client
	cfg *rest.Config
}

func NewGc(cfg *rest.Config, client client.Client) *Gc {
	return &Gc{
		cfg:    cfg,
		Client: client,
	}
}

// GcWork gc work
// If a resource exists on the current cluster but not on the control cluster, the resource is a residual resource and needs to be deleted
func (g *Gc) GcWork() {
	pivotClient, err := client.New(g.cfg, client.Options{Scheme: scheme})
	if err != nil {
		clog.Fatal("error new pivot client: %s", err.Error())
	}
	for _, r := range syncListResources {
		err := g.List(context.Background(), r)
		if err != nil {
			clog.Warn("error list resource: %s", err.Error())
			continue
		}
		list := &unstructured.UnstructuredList{}
		err = scheme.Convert(r, list, nil)
		if err != nil {
			clog.Warn("error convert resource: %s", err.Error())
			continue
		}
		for _, item := range list.Items {
			if !isSyncResource(&item) {
				continue
			}
			u := unstructured.Unstructured{}
			u.SetNamespace(item.GetNamespace())
			u.SetName(item.GetName())
			kinds, _, err := scheme.ObjectKinds(r)
			if err != nil {
				clog.Warn("error get object kinds: %s", err.Error())
				continue
			}
			u.SetAPIVersion(kinds[0].GroupVersion().String())
			kind := strings.TrimSuffix(kinds[0].Kind, "List")
			u.SetKind(kind)

			err = pivotClient.Get(context.Background(), client.ObjectKeyFromObject(&u), &u)
			if err != nil {
				if errors.IsNotFound(err) {
					clog.Info("the resource %s/%s/%s/%s is not found on the pivot cluster, delete it", u.GetAPIVersion(), u.GetKind(), u.GetNamespace(), u.GetName())
					err = g.Delete(context.Background(), &u)
					if err != nil {
						clog.Warn("error delete resource: %s", err.Error())
					}
				} else {
					clog.Warn("error get resource: %s", err.Error())
				}
			}
		}
	}
}
