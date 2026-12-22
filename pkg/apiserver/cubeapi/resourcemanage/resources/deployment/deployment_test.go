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

package deployment

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apis"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/filter"
)

var _ = Describe("Deployment", func() {
	var (
		ns        = "namespace-test"
		dp        appsv1.Deployment
		dpList    appsv1.DeploymentList
		rs        appsv1.ReplicaSet
		rsList    appsv1.ReplicaSetList
		pod       corev1.Pod
		podList   corev1.PodList
		event     corev1.Event
		eventList corev1.EventList
	)
	BeforeEach(func() {
		dp = appsv1.Deployment{
			TypeMeta:   metav1.TypeMeta{Kind: "Deployment", APIVersion: "apps/v1"},
			ObjectMeta: metav1.ObjectMeta{Name: "dp", Namespace: ns, UID: "dpid"},
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": "testapp"},
				},
			},
		}
		dpList = appsv1.DeploymentList{
			Items: []appsv1.Deployment{dp},
		}
		rs = appsv1.ReplicaSet{
			TypeMeta: metav1.TypeMeta{Kind: "ReplicasSet", APIVersion: "apps/v1"},
			ObjectMeta: metav1.ObjectMeta{
				Name:            "rs",
				Namespace:       ns,
				Labels:          map[string]string{"app": "testapp"},
				UID:             "rsid",
				OwnerReferences: []metav1.OwnerReference{{UID: "dpid"}},
			},
		}
		rsList = appsv1.ReplicaSetList{
			Items: []appsv1.ReplicaSet{rs},
		}
		pod = corev1.Pod{
			TypeMeta: metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{
				Name:            "pod",
				Namespace:       ns,
				Labels:          map[string]string{"app": "testapp"},
				UID:             "podid",
				OwnerReferences: []metav1.OwnerReference{{UID: "rsid"}},
			},
			Status: corev1.PodStatus{
				Phase: "Running",
			},
		}
		podList = corev1.PodList{
			Items: []corev1.Pod{pod},
		}
		event = corev1.Event{
			TypeMeta:       metav1.TypeMeta{Kind: "Event", APIVersion: "v1"},
			ObjectMeta:     metav1.ObjectMeta{Name: "event", Namespace: ns},
			InvolvedObject: corev1.ObjectReference{UID: "podid"},
			Type:           "Warning",
		}
		eventList = corev1.EventList{Items: []corev1.Event{event}}
	})
	JustBeforeEach(func() {
		scheme := runtime.NewScheme()
		apis.AddToScheme(scheme)
		corev1.AddToScheme(scheme)
		appsv1.AddToScheme(scheme)
		coordinationv1.AddToScheme(scheme)
		opts := &fake.Options{
			Scheme:               scheme,
			Objs:                 []client.Object{},
			ClientSetRuntimeObjs: []runtime.Object{},
			Lists:                []client.ObjectList{&dpList, &rsList, &podList, &eventList},
		}
		multicluster.InitFakeMultiClusterMgrWithOpts(opts)
		clients.InitCubeClientSetWithOpts(nil)
	})

	It("test get deployment extend info", func() {
		client := clients.Interface().Kubernetes(constants.LocalCluster)
		Expect(client).NotTo(BeNil())
		deploy := NewDeployment(client, ns, &filter.Condition{Limit: 10, Offset: 0})
		ret, err := deploy.getExtendDeployments()
		Expect(err).To(BeNil())
		Expect(ret.Object["total"]).To(Equal(1))
		items := ret.Object["items"]
		dpInfo := items.([]ExtentDeployment)[0]
		dpInfoname := dpInfo.Name
		Expect(dpInfoname).To(Equal("dp"))
		podStatus := dpInfo.PodStatus
		Expect(podStatus.Running).To(Equal(int32(1)))
	})
})
