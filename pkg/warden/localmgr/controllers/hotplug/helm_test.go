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

package hotplug_test

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	kubefake "helm.sh/helm/v3/pkg/kube/fake"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage"
	"helm.sh/helm/v3/pkg/storage/driver"
	"helm.sh/helm/v3/pkg/time"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/warden/localmgr/controllers/hotplug"
)

var _ = Describe("Helm", func() {
	It("init helm", func() {
		// create temporary directory for test case
		var err error
		var dir string
		dir, err = os.MkdirTemp("", "helm-test")
		os.WriteFile(filepath.Join(dir, ".kubeconfig"), []byte(genKubeconfig("test")), 0644)
		Expect(err).NotTo(HaveOccurred())
		// override $HOME/.kube/config
		clientcmd.RecommendedHomeFile = filepath.Join(dir, ".kubeconfig")
		helm := hotplug.NewHelm()
		Expect(helm.K8sConfig).NotTo(BeNil())
		_, err = helm.GetActionConfig("test-ns")
		Expect(err).NotTo(HaveOccurred())
	})

	It("helm list", func() {
		actionConfig := &action.Configuration{
			Releases:       storage.Init(driver.NewMemory()),
			KubeClient:     &kubefake.FailingKubeClient{PrintingKubeClient: kubefake.PrintingKubeClient{Out: io.Discard}},
			Capabilities:   chartutil.DefaultCapabilities,
			RegistryClient: nil,
			Log:            clog.Info,
		}
		helm := hotplug.NewHelm()
		helm.ActionConfig = map[string]*action.Configuration{"test-ns": actionConfig}
		r, err := helm.List("test-ns")
		Expect(err).NotTo(HaveOccurred())
		Expect(len(r)).To(Equal(0))

		release := namedReleaseStub("test-name", release.StatusDeployed)
		actionConfig.Releases.Create(release)
		y, err := helm.List("test-ns")
		Expect(err).NotTo(HaveOccurred())
		Expect(len(y)).To(Equal(1))
		Expect(y[0].Name).To(Equal("test-name"))
	})

	It("helm get values", func() {
		actionConfig := &action.Configuration{
			Releases:       storage.Init(driver.NewMemory()),
			KubeClient:     &kubefake.FailingKubeClient{PrintingKubeClient: kubefake.PrintingKubeClient{Out: io.Discard}},
			Capabilities:   chartutil.DefaultCapabilities,
			RegistryClient: nil,
			Log:            clog.Info,
		}
		helm := hotplug.NewHelm()
		helm.ActionConfig = map[string]*action.Configuration{"test-ns": actionConfig}
		release := namedReleaseStub("test-name", release.StatusDeployed)
		actionConfig.Releases.Create(release)

		y, err := helm.GetValues("test-ns", "test-name")
		Expect(err).NotTo(HaveOccurred())
		r, err := json.Marshal(y)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(r)).To(Equal("{\"testKey\":\"testValue\"}"))
	})

	It("helm uninstall", func() {
		actionConfig := &action.Configuration{
			Releases:       storage.Init(driver.NewMemory()),
			KubeClient:     &kubefake.FailingKubeClient{PrintingKubeClient: kubefake.PrintingKubeClient{Out: io.Discard}},
			Capabilities:   chartutil.DefaultCapabilities,
			RegistryClient: nil,
			Log:            clog.Info,
		}
		helm := hotplug.NewHelm()
		helm.ActionConfig = map[string]*action.Configuration{"test-ns": actionConfig}

		release := namedReleaseStub("test-name", release.StatusDeployed)
		actionConfig.Releases.Create(release)

		err := helm.Uninstall("test-ns", "test-name")
		Expect(err).NotTo(HaveOccurred())
	})

	It("helm install & upgrade", func() {
		actionConfig := &action.Configuration{
			Releases:       storage.Init(driver.NewMemory()),
			KubeClient:     &kubefake.FailingKubeClient{PrintingKubeClient: kubefake.PrintingKubeClient{Out: io.Discard}},
			Capabilities:   chartutil.DefaultCapabilities,
			RegistryClient: nil,
			Log:            clog.Info,
		}
		helm := hotplug.NewHelm()
		helm.ActionConfig = map[string]*action.Configuration{"test-ns": actionConfig}

		r, err := helm.Install("test-ns", "test-name", "", map[string]interface{}{"testKey1": "testValue1"})
		Expect(err).To(HaveOccurred())
		Expect(r).To(BeNil())

		r, err = helm.Upgrade("test-ns", "test-name", "", map[string]interface{}{"testKey2": "testValue2"})
		Expect(err).To(HaveOccurred())
		Expect(r).To(BeNil())
	})

})

func genKubeconfig(contexts ...string) string {
	var sb strings.Builder
	sb.WriteString(`---
apiVersion: v1
kind: Config
clusters:
`)
	for _, ctx := range contexts {
		sb.WriteString(`- cluster:
    server: ` + ctx + `
  name: ` + ctx + `
`)
	}
	sb.WriteString("contexts:\n")
	for _, ctx := range contexts {
		sb.WriteString(`- context:
    cluster: ` + ctx + `
    user: ` + ctx + `
  name: ` + ctx + `
`)
	}

	sb.WriteString("users:\n")
	for _, ctx := range contexts {
		sb.WriteString(`- name: ` + ctx + `
`)
	}
	sb.WriteString("preferences: {}\n")
	if len(contexts) > 0 {
		sb.WriteString("current-context: " + contexts[0] + "\n")
	}

	return sb.String()
}

func namedReleaseStub(name string, status release.Status) *release.Release {
	now := time.Now()
	return &release.Release{
		Name: name,
		Info: &release.Info{
			FirstDeployed: now,
			LastDeployed:  now,
			Status:        status,
			Description:   "Named Release Stub",
		},
		Chart:   buildChart(),
		Config:  map[string]interface{}{"testKey": "testValue"},
		Version: 1,
		Hooks: []*release.Hook{
			{
				Name:     "test-cm",
				Kind:     "ConfigMap",
				Path:     "test-cm",
				Manifest: manifestWithHook,
				Events: []release.HookEvent{
					release.HookPostInstall,
					release.HookPreDelete,
				},
			},
			{
				Name:     "finding-nemo",
				Kind:     "Pod",
				Path:     "finding-nemo",
				Manifest: manifestWithTestHook,
				Events: []release.HookEvent{
					release.HookTest,
				},
			},
		},
	}
}

var manifestWithHook = `kind: ConfigMap
metadata:
  name: test-cm
  annotations:
    "helm.sh/hook": post-install,pre-delete,post-upgrade
data:
  name: value`

var manifestWithTestHook = `kind: Pod
  metadata:
	name: finding-nemo,
	annotations:
	  "helm.sh/hook": test
  spec:
	containers:
	- name: nemo-test
	  image: fake-image
	  cmd: fake-command
  `

func buildChart() *chart.Chart {
	c := &chart.Chart{
		Metadata: &chart.Metadata{
			APIVersion: "v1",
			Name:       "hello",
			Version:    "0.1.0",
		},
		Templates: []*chart.File{
			{Name: "templates/hello", Data: []byte("hello: world")},
			{Name: "templates/goodbye", Data: []byte("goodbye: world")},
			{Name: "templates/empty", Data: []byte("")},
			{Name: "templates/with-partials", Data: []byte(`hello: {{ template "_planet" . }}`)},
			{Name: "templates/partials/_planet", Data: []byte(`{{define "_planet"}}Earth{{end}}`)},
		},
	}
	return c
}
