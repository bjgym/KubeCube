/*
Copyright 2022 KubeCube Authors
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

package belongs

import (
	"context"
	"fmt"

	"github.com/kubecube-io/kubecube/pkg/multicluster/client"
	v12 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/kubecube-io/kubecube/pkg/apis/user/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/path"
)

func RelationshipDetermine(ctx context.Context, cli client.Client, k8sPath string, userName string) (bool, error) {
	ri, err := path.Parse(k8sPath)
	if err != nil {
		return true, fmt.Errorf("parse request url %v failed %v", k8sPath, err)
	}

	if len(ri.Name) == 0 {
		return true, fmt.Errorf("list request %v will be pass through", k8sPath)
	}

	determiner := GetDeterminer(ri.Gvr)
	if determiner != nil {
		user := &v1.User{}
		err := cli.Cache().Get(ctx, types.NamespacedName{Name: userName}, user)
		if err != nil {
			return true, err
		}
		if ri.Gvr.Resource == constants.ResourceNamespaces {
			obj := &v12.Namespace{}
			err = cli.Cache().Get(ctx, types.NamespacedName{Name: ri.Name}, obj)
			if err != nil {
				return true, err
			}
			return determiner(user, obj)
		} else if ri.Gvr.Resource == constants.ResourceNode {
			obj := &v12.Node{}
			err = cli.Cache().Get(ctx, types.NamespacedName{Name: ri.Name}, obj)
			if err != nil {
				return true, err
			}
			return determiner(user, obj)
		}
	}
	return true, nil
}
