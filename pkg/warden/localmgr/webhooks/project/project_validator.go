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

package project

import (
	"context"
	"fmt"
	"net/http"

	v1 "k8s.io/api/admission/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

type Validator struct {
	Client   client.Client
	IsMember bool
	decoder  *admission.Decoder
}

func NewValidator(client client.Client, isMember bool, decoder *admission.Decoder) *Validator {
	return &Validator{
		Client:   client,
		IsMember: isMember,
		decoder:  decoder,
	}
}

func (r *Validator) Handle(ctx context.Context, req admission.Request) admission.Response {
	project := tenantv1.Project{}
	switch req.Operation {
	case v1.Create:
		return admission.Allowed("")
	case v1.Update:
		return admission.Allowed("")
	case v1.Delete:
		err := r.decoder.DecodeRaw(req.OldObject, &project)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		if r.IsMember && project.Annotations[constants.ForceDeleteAnnotation] != "true" {
			// Same wording as the tenant validator: the refusal should tell an
			// operator what to set and be honest that the flag only admits the
			// request, it does not skip the cascade.
			return admission.Errored(http.StatusBadRequest, fmt.Errorf("member cluster does not allow deletion of project %s: set %s to \"true\" to admit the request; the annotation permits the delete, it does not skip the cascade - the project remains until its namespaces are gone",
				project.Name, constants.ForceDeleteAnnotation))
		}
		return admission.Allowed("")
	}
	return admission.Allowed("")
}
