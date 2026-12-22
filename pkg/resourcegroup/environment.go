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
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// DeriveEnvironment reads where a group sits from the labels of its namespace,
// then its project, then its cluster, in that order, and answers prod when none
// of them records one.
//
// The order is the point: the narrowest place that says something wins, so a
// single namespace can be marked without moving anything else. The default is
// the other point: an unlabelled location is treated as production, which makes
// every threshold — approvals, quota caps, the default session mode — apply
// until someone says otherwise. The reverse default would turn forgetting a
// label into a quiet widening.
//
// The label is a threshold and never a boundary: it can loosen an approval, and
// it cannot widen who may write, because what may be written is decided by the
// sandbox and not by this value.
func DeriveEnvironment(labels ...map[string]string) appv1.Environment {
	for _, set := range labels {
		switch value := appv1.Environment(set[constants.EnvironmentLabel]); value {
		case appv1.EnvironmentProd, appv1.EnvironmentStaging, appv1.EnvironmentDev:
			return value
		}
	}

	return appv1.EnvironmentProd
}
