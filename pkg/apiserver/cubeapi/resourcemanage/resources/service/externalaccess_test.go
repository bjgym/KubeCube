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

package service

import (
	"context"
	"errors"
	"fmt"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/apis"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/multicluster"
	mgrclient "github.com/kubecube-io/kubecube/pkg/multicluster/client"
	"github.com/kubecube-io/kubecube/pkg/multicluster/client/fake"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/filter"
)

type failedDryRun struct {
	client.Client
	problem error
}

func (f failedDryRun) Create(_ context.Context, obj client.Object, options ...client.CreateOption) error {
	svc := obj.(*corev1.Service)
	if svc.Spec.ClusterIP != "" || svc.Spec.Ports[0].Protocol != corev1.ProtocolUDP || len(options) == 0 {
		return fmt.Errorf("invalid validation service")
	}
	return f.problem
}

var _ = Describe("Externalaccess", func() {
	var (
		externalAccess ExternalAccess
		cli            mgrclient.Client
		ns             = "namespace-test"
		serviceName    = "service-test"
		serviceName2   = "service-test2"
		pod1           corev1.Pod
		pod2           corev1.Pod
		podList        corev1.PodList
		hostIp1        = "192.168.0.1"
		hostIp2        = "192.168.0.2"
		service1       corev1.Service
		service2       corev1.Service
		tcpcm          corev1.ConfigMap
		udpcm          corev1.ConfigMap
		tcpCmName      = "tcp-services"
		udpCmName      = "udp-services"
		nginxNs        = "ingress-nginx"
	)
	BeforeEach(func() {
		nginxLable := map[string]string{
			"app.kubernetes.io/component": "controller",
			"app.kubernetes.io/name":      "ingress-nginx",
		}
		pod1 = corev1.Pod{
			TypeMeta:   metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: "pod1", Namespace: nginxNs, Labels: nginxLable},
			Status:     corev1.PodStatus{HostIP: hostIp1},
		}
		pod2 = corev1.Pod{
			TypeMeta:   metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: "pod2", Namespace: nginxNs, Labels: nginxLable},
			Status:     corev1.PodStatus{HostIP: hostIp2},
		}
		podList = corev1.PodList{
			Items: []corev1.Pod{pod1, pod2},
		}
		service1 = corev1.Service{
			TypeMeta:   metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: serviceName, Namespace: ns},
			Spec: corev1.ServiceSpec{
				Ports: []corev1.ServicePort{{Protocol: TCP, Port: 7777}, {Protocol: UDP, Port: 8888}, {Protocol: TCP, Port: 9999}},
			},
		}
		service2 = corev1.Service{
			TypeMeta:   metav1.TypeMeta{Kind: "Service", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: serviceName2, Namespace: ns},
		}
		tcpcm = corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: tcpCmName, Namespace: nginxNs},
			Data:       map[string]string{"5000": "namespace-test/service-test2:5555", "5500": "namespace-test/service-test2:5555", "5550": "ns/serv:5551"},
		}
		udpcm = corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"},
			ObjectMeta: metav1.ObjectMeta{Name: udpCmName, Namespace: nginxNs},
			Data:       map[string]string{"6000": "namespace-test/service-test2:6666", "6600": "namespace-test/service-test2:6666", "6660": "ns/serv:6661"},
		}
	})
	JustBeforeEach(func() {
		scheme := runtime.NewScheme()
		apis.AddToScheme(scheme)
		corev1.AddToScheme(scheme)
		appsv1.AddToScheme(scheme)
		opts := &fake.Options{
			Scheme:               scheme,
			Objs:                 []client.Object{&service1, &service2, &tcpcm, &udpcm},
			ClientSetRuntimeObjs: []runtime.Object{},
			Lists:                []client.ObjectList{&podList},
		}
		multicluster.InitFakeMultiClusterMgrWithOpts(opts)
		clients.InitCubeClientSetWithOpts(nil)
		cli = clients.Interface().Kubernetes(constants.LocalCluster)
		Expect(cli).NotTo(BeNil())
		externalAccess = NewExternalAccess(cli.Direct(), ns, serviceName, &filter.Condition{Limit: 10, Offset: 1}, nginxNs, tcpCmName, udpCmName)
	})

	It("identifies the missing ingress mapping by its real namespace and flags", func() {
		for _, protocol := range []string{"tcp", "udp"} {
			mapping := externalAccess
			if protocol == "tcp" {
				mapping.NginxTcpServiceConfigMap = "unavailable"
			} else {
				mapping.NginxUdpServiceConfigMap = "unavailable"
			}
			_, _, readErr := mapping.GetExternalAccessConfigMap()
			writeErr := mapping.SetExternalAccess(nil)
			for _, err := range []error{readErr, writeErr} {
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring(nginxNs + "/unavailable"))
				Expect(err.Error()).To(ContainSubstring("--ingress-nginx-namespace"))
				Expect(err.Error()).To(ContainSubstring("--ingress-nginx-" + protocol + "-configmap"))
			}
		}
	})

	It("test get external address", func() {
		ret, err := externalAccess.getExternalIP()
		Expect(err).To(BeNil())
		Expect(len(ret)).To(Equal(2))
		Expect(ret[0]).To(Equal(hostIp1))
		Expect(ret[1]).To(Equal(hostIp2))
	})

	It("test set external access and get external and delete external", func() {
		externalServices := make([]ExternalAccessInfo, 2)
		i1 := new(int)
		*i1 = 7000
		externalServices[0] = ExternalAccessInfo{
			ServicePort:  7777,
			Protocol:     TCP,
			ExternalPort: i1,
		}
		i2 := new(int)
		*i2 = 8000
		externalServices[1] = ExternalAccessInfo{
			ServicePort:  8888,
			Protocol:     UDP,
			ExternalPort: i2,
		}
		err := externalAccess.SetExternalAccess(externalServices)
		Expect(err).To(BeNil())
		ret, errInfo := externalAccess.getExternalAccess()
		Expect(errInfo).To(BeNil())
		for _, item := range ret {
			switch item.ServicePort {
			case 7777:
				Expect(item.Protocol).To(Equal(TCP))
				Expect(item.ExternalPort).To(Equal(i1))
			case 8888:
				Expect(item.Protocol).To(Equal(UDP))
				Expect(item.ExternalPort).To(Equal(i2))
			case 9999:
				// not exist in tcpcm or udpcm, but exist in service ports
				Expect(item.Protocol).To(Equal(TCP))
				Expect(item.ServicePort).To(Equal(9999))
			default:
				Panic()
			}
		}
		err = externalAccess.DeleteExternalAccess()
		Expect(err).To(BeNil())
		ret, errInfo = externalAccess.getExternalAccess()
		Expect(errInfo).To(BeNil())
		for _, item := range ret {
			switch item.ServicePort {
			case 7777:
				Expect(item.Protocol).To(Equal(TCP))
				Expect(item.ExternalPort).To(BeNil())
			case 8888:
				Expect(item.Protocol).To(Equal(UDP))
				Expect(item.ExternalPort).To(BeNil())
			case 9999:
				Expect(item.Protocol).To(Equal(TCP))
				Expect(item.ExternalPort).To(BeNil())
			default:
				panic("no match result")
			}
		}
	})

	It("test get external access", func() {
		i1 := new(int)
		*i1 = 5500
		i2 := new(int)
		*i2 = 6600
		ea := NewExternalAccess(cli.Direct(), ns, serviceName2, &filter.Condition{Limit: 10, Offset: 1}, nginxNs, tcpCmName, udpCmName)
		ret, err := ea.getExternalAccess()
		Expect(err).To(BeNil())
		for _, item := range ret {
			switch item.ServicePort {
			case 5555:
				Expect(item.Protocol).To(Equal(TCP))
				Expect(item.ExternalPort).To(Equal(i1))
			case 6666:
				Expect(item.Protocol).To(Equal(UDP))
				Expect(item.ExternalPort).To(Equal(i2))
			default:
				panic("no match result")
			}
		}
	})

	It("rejects reserved or duplicate ports before dry-run", func() {
		for _, port := range []int{80, 443, 0, 65536} {
			err := externalAccess.SetExternalAccess([]ExternalAccessInfo{{ServicePort: 7777, Protocol: TCP, ExternalPort: &port}})
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring(fmt.Sprint(port)))
		}
		ep := 31000
		err := externalAccess.SetExternalAccess([]ExternalAccessInfo{{ServicePort: 7777, Protocol: TCP, ExternalPort: &ep}, {ServicePort: 8888, Protocol: UDP, ExternalPort: &ep}})
		Expect(err.Error()).To(ContainSubstring("duplicate external port"))
	})

	It("preserves the actual dry run failure instead of reporting every error as a conflict", func() {
		ep := 31000
		for _, msg := range []string{"forbidden", "port is not in the valid range", "dependency unavailable", "provided port is already allocated"} {
			expected := errors.New(msg)
			copy := externalAccess
			copy.client = failedDryRun{externalAccess.client, expected}
			err := copy.SetExternalAccess([]ExternalAccessInfo{{ServicePort: 8888, Protocol: UDP, ExternalPort: &ep}})
			Expect(errors.Is(err, expected)).To(BeTrue(), fmt.Sprint(err))
		}
	})

	It("test set external access, service port no exist", func() {
		i := new(int)
		*i = 5500
		externalServices := make([]ExternalAccessInfo, 2)
		externalServices[1] = ExternalAccessInfo{ // not exist in this service
			ServicePort:  5555,
			Protocol:     UDP,
			ExternalPort: i,
		}
		err := externalAccess.SetExternalAccess(externalServices)
		Expect(err.Error()).To(Equal("the service port is not exist"))
	})
})
