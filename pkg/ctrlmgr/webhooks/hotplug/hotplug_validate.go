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
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	hotplugv1 "github.com/kubecube-io/kubecube/pkg/apis/hotplug/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
)

var (
	hotplugLog    clog.CubeLogger
	hotplugClient client.Client
)

type HotplugValidator struct {
	hotplugv1.Hotplug
}

func NewHotplugValidator(mgrClient client.Client) *HotplugValidator {
	hotplugLog = clog.WithName("Webhook").WithName("HotplugValidator")
	hotplugClient = mgrClient
	return &HotplugValidator{}
}

func (t *HotplugValidator) GetObjectKind() schema.ObjectKind {

	return t
}

func (t *HotplugValidator) DeepCopyObject() runtime.Object {
	return &HotplugValidator{}
}

func (t *HotplugValidator) ValidateCreate() (warnings admission.Warnings, err error) {
	log := hotplugLog.WithValues("Validate", t.Name)

	// the cluster exist
	if t.Name != "common" {
		ctx := context.Background()
		var cluster clusterv1.Cluster
		err := hotplugClient.Get(ctx, types.NamespacedName{Name: t.Name}, &cluster)
		if err != nil {
			if errors.IsNotFound(err) {
				return nil, fmt.Errorf("the %s not exist", t.Name)
			}
			log.Info("can not get cluster info from pivot cluster, %v", err)
			return nil, fmt.Errorf("the warden server error, %v", err)
		}
	}
	// the component no dump
	m := make(map[string]struct{})
	isRepeat := false
	for _, c := range t.Spec.Component {
		if _, ok := m[c.Name]; ok {
			isRepeat = true
			break
		}
		m[c.Name] = struct{}{}
	}
	if isRepeat {
		return nil, fmt.Errorf("the component name is repeat")
	}
	return nil, nil
}

func (t *HotplugValidator) ValidateUpdate(old runtime.Object) (warnings admission.Warnings, err error) {

	return t.ValidateCreate()
}

func (t *HotplugValidator) ValidateDelete() (warnings admission.Warnings, err error) {

	return nil, nil
}
