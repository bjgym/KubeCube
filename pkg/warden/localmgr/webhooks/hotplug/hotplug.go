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
	"fmt"

	hotplugv1 "github.com/kubecube-io/kubecube/pkg/apis/hotplug/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

type HotplugValidator struct {
	hotplugv1.Hotplug
	isMemberCluster bool
}

func NewHotplugValidator(isMemberCluster bool) *HotplugValidator {
	return &HotplugValidator{isMemberCluster: isMemberCluster}
}

func (t *HotplugValidator) GetObjectKind() schema.ObjectKind {

	return t
}

func (t *HotplugValidator) DeepCopyObject() runtime.Object {
	return &HotplugValidator{}
}

func (t *HotplugValidator) ValidateCreate() (warnings admission.Warnings, err error) {

	if t.Annotations != nil {
		if v, ok := t.Annotations["kubecube.io/sync"]; ok {
			if v == "true" {
				return nil, nil
			}
		}
	}
	// member cluster do not allow change the config
	if t.isMemberCluster {
		return nil, fmt.Errorf("there is not allow change hotplug config in the member cluster, please do it in the pivot cluster")
	}
	return nil, nil
}

func (t *HotplugValidator) ValidateUpdate(old runtime.Object) (warnings admission.Warnings, err error) {

	return t.ValidateCreate()
}

func (t *HotplugValidator) ValidateDelete() (warnings admission.Warnings, err error) {
	// member cluster do not allow change the config
	if t.isMemberCluster {
		return nil, fmt.Errorf("there is not allow change hotplug config in the member cluster, please do it in the pivot cluster")
	}
	return nil, nil
}
