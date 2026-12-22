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

package k8s

import (
	"context"
	"fmt"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	quotav1 "github.com/kubecube-io/kubecube/pkg/apis/quota/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/quota"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/strslice"
)

type QuotaOperator struct {
	PivotClient  client.Client
	LocalClient  client.Client
	CurrentQuota *v1.ResourceQuota
	OldQuota     *v1.ResourceQuota

	context.Context
}

func NewQuotaOperator(pivot, local client.Client, current, old *v1.ResourceQuota, ctx context.Context) quota.Interface {
	return &QuotaOperator{
		PivotClient:  pivot,
		LocalClient:  local,
		CurrentQuota: current,
		OldQuota:     old,
		Context:      ctx,
	}
}

func (o *QuotaOperator) Parent() (*quotav1.CubeResourceQuota, error) {
	var (
		parentName string
		ok         bool
		quotaName  string
		quotaNs    string
	)

	if o.CurrentQuota == nil {
		parentName, ok = o.OldQuota.Labels[constants.CubeQuotaLabel]
		quotaName, quotaNs = o.OldQuota.Name, o.OldQuota.Namespace
	} else {
		parentName, ok = o.CurrentQuota.Labels[constants.CubeQuotaLabel]
		quotaName, quotaNs = o.CurrentQuota.Name, o.CurrentQuota.Namespace
	}

	if !ok {
		clog.Warn("resourceQuota (%v/%v) without cube quota label: kubecube.io/quota", quotaNs, quotaName)
		return nil, nil
	}

	if parentName == "" {
		return nil, nil
	}

	key := types.NamespacedName{Name: parentName}
	parentQuota := &quotav1.CubeResourceQuota{}

	err := o.PivotClient.Get(o.Context, key, parentQuota)
	// A tenant is allowed to have no quota. A ResourceQuota labelled with one
	// that does not exist is therefore an orphan, not an invalid request: its
	// own hard limits still apply, but there is no parent to compare them with.
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return parentQuota, nil
}

func (o *QuotaOperator) Overload() (bool, string, error) {
	parentQuota, err := o.Parent()
	if err == nil && parentQuota == nil {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}

	isOverload, reason := o.isExceedParent(parentQuota)

	return isOverload, reason, nil
}

func (o *QuotaOperator) UpdateParentStatus(flush bool) error {
	parentQuota, err := o.Parent()
	if err != nil {
		return err
	}

	if parentQuota == nil {
		return nil
	}

	currentQuota := o.CurrentQuota.DeepCopy()
	oldQuota := o.OldQuota.DeepCopy()

	// update subResourceQuotas status of parent
	var subResourceQuota string
	if currentQuota != nil {
		subResourceQuota = fmt.Sprintf("%v.%v.%v", currentQuota.Name, currentQuota.Namespace, quota.SubFix)
	}
	if oldQuota != nil {
		subResourceQuota = fmt.Sprintf("%v.%v.%v", oldQuota.Name, oldQuota.Namespace, quota.SubFix)
	}

	// populate new sub resource quotas
	switch flush {
	case true:
		subResourceQuotas := parentQuota.Status.SubResourceQuotas
		if subResourceQuotas != nil {
			parentQuota.Status.SubResourceQuotas = strslice.RemoveString(subResourceQuotas, subResourceQuota)
		}
	case false:
		if parentQuota.Status.SubResourceQuotas == nil {
			parentQuota.Status.SubResourceQuotas = []string{subResourceQuota}
		} else {
			parentQuota.Status.SubResourceQuotas = strslice.InsertString(parentQuota.Status.SubResourceQuotas, subResourceQuota)
		}
	}

	// refresh new used of parent quota
	refreshed, err := refreshUsedResource(currentQuota, oldQuota, parentQuota, o.LocalClient)
	if err != nil {
		return err
	}

	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		newQuota := &quotav1.CubeResourceQuota{}
		err := o.PivotClient.Get(context.Background(), types.NamespacedName{Name: refreshed.Name}, newQuota)
		if err != nil {
			return err
		}
		newQuota.Status = refreshed.Status
		err = o.PivotClient.Status().Update(o.Context, newQuota)
		if err != nil {
			return err
		}
		return nil
	})
}

func IsRelyOnObj(quotas ...*v1.ResourceQuota) bool {
	for _, q := range quotas {
		if q != nil {
			if len(q.UID) > 0 {
				return true
			}
		}
	}
	return false
}
