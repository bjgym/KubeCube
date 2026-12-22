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

package framework

import (
	"context"
	"fmt"
	"math/rand"
	"strconv"

	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/apimachinery/pkg/util/wait"
)

// Create namespace
func CreateNamespace(ctx context.Context, baseName string) (*v1.Namespace, error) {
	cli := clients.Interface().Kubernetes(constants.LocalCluster)
	labels := map[string]string{
		"e2e-run":       string(uuid.NewUUID()),
		"e2e-framework": baseName,
	}
	name := fmt.Sprintf("kubecube-e2etest-%v-%v", baseName, strconv.Itoa(rand.Intn(10000)))
	namespaceObj := &v1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
	}
	if err := wait.PollUntilContextTimeout(ctx, WaitInterval, WaitTimeout, true, func(ctx context.Context) (bool, error) {
		err := cli.Direct().Create(ctx, namespaceObj)
		if err != nil {
			if apierrors.IsAlreadyExists(err) {
				// regenerate on conflict
				clog.Info("Namespace name %q was already taken, generate a new name and retry", namespaceObj.Name)
				namespaceObj.Name = fmt.Sprintf("kubecube-e2etest-%v-%v", name, strconv.Itoa(rand.Intn(10000)))
			} else {
				clog.Info("Unexpected error while creating namespace: %v", err)
			}
			return false, nil
		}
		return true, nil
	}); err != nil {
		return nil, err
	}

	return namespaceObj, nil
}

// Delete Namespace
func DeleteNamespace(ns *v1.Namespace) error {
	ctx := context.Background()
	cli := clients.Interface().Kubernetes(constants.LocalCluster)
	err := cli.Direct().Delete(ctx, ns)
	if err != nil && !apierrors.IsNotFound(err) {
		clog.Error("error deleting namespace %s: %v", ns.Name, err)
		return err
	}
	if err = wait.PollUntilContextTimeout(ctx, WaitInterval, WaitTimeout, false,
		func(ctx context.Context) (bool, error) {
			var nsTemp v1.Namespace
			err := cli.Direct().Get(ctx, types.NamespacedName{Name: ns.Name}, &nsTemp)
			if err != nil {
				if apierrors.IsNotFound(err) {
					return true, nil
				}
				return false, nil
			}
			return false, nil
		}); err != nil {
		return err
	}
	return nil
}
