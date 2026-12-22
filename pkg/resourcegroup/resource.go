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

package resourcegroup

import (
	"fmt"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// RefOfResource maps what an API route knows — a group, a version and a
// resource — to the identity a member has.
//
// Both vocabularies are needed and neither can be dropped: a route, a Role and
// a URL name a resource in the plural, while a manifest, a member label and an
// admission request name a kind. The conversion is discovery-driven rather than
// a table of our own, so a kind the cluster serves is reachable without a
// release of the platform, and a kind it does not serve is refused rather than
// guessed at.
//
// The version may be left empty when the route does not carry one; the mapper
// then answers with the preferred version.
func RefOfResource(mapper meta.RESTMapper, group, version, resource, namespace, name string) (Ref, error) {
	if mapper == nil {
		return Ref{}, fmt.Errorf("no REST mapper was given, so %s/%s cannot be resolved to a kind", group, resource)
	}

	asked := schema.GroupVersionResource{Group: group, Version: version, Resource: resource}

	gvk, err := mapper.KindFor(asked)
	if err != nil {
		return Ref{}, fmt.Errorf("resolving %s to a kind: %w", asked.String(), err)
	}

	return Ref{
		APIVersion: gvk.GroupVersion().String(),
		Kind:       gvk.Kind,
		Namespace:  namespace,
		Name:       name,
	}, nil
}
