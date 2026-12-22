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

package sandbox

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// A member exported into a manifest must not carry the platform's own labels:
// the membership label would be refused by the cluster when the session applies
// the manifest, because a person declares membership and an agent does not.
func TestSanitizeDropsThePlatformsLabels(t *testing.T) {
	member := obj("apps/v1", "Deployment", sandboxNS, "web")
	member.SetLabels(map[string]string{
		resourcegroup.Label:             "8f2c-4d91",
		constants.MaterializedFromLabel: "kubecube-project-demo-space1",
		"app":                           "web",
	})

	clean, notes := Sanitize(member)

	if _, ok := clean.GetLabels()[resourcegroup.Label]; ok {
		t.Error("the membership label survived, and the platform would refuse the manifest it is in")
	}
	if _, ok := clean.GetLabels()[constants.MaterializedFromLabel]; ok {
		t.Error("the materialized-from label survived, and it names a namespace the sandbox does not have")
	}
	if clean.GetLabels()["app"] != "web" {
		t.Errorf("labels = %v, want the object's own labels kept", clean.GetLabels())
	}

	if len(notes) == 0 {
		t.Fatal("no notes, want the drops that matter reported")
	}
	if !strings.Contains(strings.Join(notes, "\n"), resourcegroup.Label) {
		t.Errorf("notes = %v, want the dropped label named", notes)
	}

	if _, ok := member.GetLabels()[resourcegroup.Label]; !ok {
		t.Error("the input was mutated")
	}
}

// An object with nothing to drop keeps no empty metadata behind: an empty
// labels map is a field the server would keep for no reason.
func TestSanitizeRemovesAnEmptyLabelSet(t *testing.T) {
	onlyPlatformLabels := obj("v1", "ConfigMap", sandboxNS, "settings")
	onlyPlatformLabels.SetLabels(map[string]string{resourcegroup.Label: "8f2c-4d91"})

	clean, _ := Sanitize(onlyPlatformLabels)

	if _, ok, _ := unstructured.NestedMap(clean.Object, "metadata", "labels"); ok {
		t.Errorf("labels = %v, want the empty map removed", clean.GetLabels())
	}
}
