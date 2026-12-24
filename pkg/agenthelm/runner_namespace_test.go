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

package agenthelm

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	discoveryfake "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

type namespaceTestDiscovery struct {
	*discoveryfake.FakeDiscovery
}

func (d *namespaceTestDiscovery) Fresh() bool { return true }

func (d *namespaceTestDiscovery) Invalidate() {}

func namespaceTestAccess() MemberAccess {
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{{Group: "apps", Version: "v1"}})
	mapper.Add(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, meta.RESTScopeNamespace)
	return MemberAccess{
		Config: &rest.Config{
			Host:        "https://member.example",
			Impersonate: rest.ImpersonationConfig{UserName: "reviewer-b"},
		},
		Discovery: &namespaceTestDiscovery{
			FakeDiscovery: &discoveryfake.FakeDiscovery{Fake: &k8stesting.Fake{}},
		},
		Mapper: mapper,
	}
}

func TestHelmClientGetterCarriesTheReleaseNamespace(t *testing.T) {
	getter, err := restClientGetterOf(namespaceTestAccess(), "team-alpha")
	if err != nil {
		t.Fatalf("building Helm's client getter: %v", err)
	}

	namespace, overridden, err := getter.ToRawKubeConfigLoader().Namespace()
	if err != nil {
		t.Fatalf("reading the namespace Helm's loader resolves: %v", err)
	}
	if namespace != "team-alpha" {
		t.Fatalf("ToRawKubeConfigLoader().Namespace() = %q, want %q", namespace, "team-alpha")
	}
	if !overridden {
		t.Fatal("the release namespace was not reported as an explicit override")
	}

	raw, err := getter.ToRawKubeConfigLoader().RawConfig()
	if err != nil {
		t.Fatalf("reading the raw in-memory kubeconfig: %v", err)
	}
	context, ok := raw.Contexts[raw.CurrentContext]
	contextNamespace := ""
	if ok && context != nil {
		contextNamespace = context.Namespace
	}
	if contextNamespace != "team-alpha" {
		t.Fatalf("the raw clientcmd context namespace = %q, want %q", contextNamespace, "team-alpha")
	}
}

func TestHelmActionConfigurationResolvesUnnamespacedResourcesInTheReleaseNamespace(t *testing.T) {
	h := HelmRunner{}
	cfg, err := h.actionConfig(namespaceTestAccess(), "team-alpha")
	if err != nil {
		t.Fatalf("initializing Helm's action configuration: %v", err)
	}

	getter, ok := cfg.RESTClientGetter.(genericclioptions.RESTClientGetter)
	if !ok {
		t.Fatal("the action configuration does not retain the generic client getter")
	}
	namespace, _, err := getter.ToRawKubeConfigLoader().Namespace()
	if err != nil {
		t.Fatalf("reading the namespace through the action configuration: %v", err)
	}
	if namespace != "team-alpha" {
		t.Fatalf("the action configuration resolves namespace = %q, want %q", namespace, "team-alpha")
	}

	resources, err := cfg.KubeClient.Build(strings.NewReader("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: frontend\n"), false)
	if err != nil {
		t.Fatalf("building a release manifest that omits metadata.namespace: %v", err)
	}
	if len(resources) != 1 {
		t.Fatalf("built %d resources, want 1", len(resources))
	}
	if resources[0].Namespace != "team-alpha" {
		t.Fatalf("Helm assigned the omitted namespace to %q, want %q", resources[0].Namespace, "team-alpha")
	}
}

func TestHelmRunnerRefusesAnEmptyReleaseNamespace(t *testing.T) {
	if _, err := restClientGetterOf(namespaceTestAccess(), ""); err == nil {
		t.Fatal("the client getter accepted a write with no release namespace")
	}

	h := HelmRunner{}
	if _, err := h.actionConfig(namespaceTestAccess(), ""); err == nil {
		t.Fatal("the action configuration accepted a write with no release namespace")
	}
}
