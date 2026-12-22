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
	"testing"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	clusterv1 "github.com/kubecube-io/kubecube/pkg/apis/cluster/v1"
	hotplugv1 "github.com/kubecube-io/kubecube/pkg/apis/hotplug/v1"
	"github.com/stretchr/testify/assert"
)

func clusterTemplate(name string) clusterv1.Cluster {
	return clusterv1.Cluster{
		TypeMeta:   metav1.TypeMeta{Kind: "Cluster", APIVersion: "cluster.kubecube.io/v1"},
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}
}

func TestValidateDelete(t *testing.T) {
	assert := assert.New(t)
	// load scheme
	scheme := runtime.NewScheme()
	_ = clusterv1.AddToScheme(scheme)
	_ = v1.AddToScheme(scheme)

	// crete
	cluster1 := clusterTemplate("test-cluster1")
	cluster2 := clusterTemplate("common")
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(&cluster1, &cluster2).Build()

	// test delete if project still exist
	hotplugValidate := NewHotplugValidator(fakeClient)
	hotplugValidate.Name = "test-cluster1"
	_, err := hotplugValidate.ValidateCreate()
	assert.Nil(err)

	hotplugValidate.Name = "common"
	_, err = hotplugValidate.ValidateCreate()
	assert.Nil(err)

	hotplugValidate.Name = "test-cluster2"
	_, err = hotplugValidate.ValidateCreate()
	assert.NotNil(err)
	assert.Equal("the test-cluster2 not exist", err.Error())

	hotplugValidate.Name = "test-cluster1"
	hotplugValidate.Spec.Component = []hotplugv1.ComponentConfig{{Name: "abc"}, {Name: "def"}}
	_, err = hotplugValidate.ValidateCreate()
	assert.Nil(err)

	hotplugValidate.Name = "test-cluster1"
	hotplugValidate.Spec.Component = []hotplugv1.ComponentConfig{{Name: "abc"}, {Name: "abc"}}
	_, err = hotplugValidate.ValidateCreate()
	assert.NotNil(err)
	assert.Equal("the component name is repeat", err.Error())
}
