/*
Copyright 2022 KubeCube Authors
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
	"net/http"

	v1 "k8s.io/api/admission/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	tenantv1 "github.com/kubecube-io/kubecube/pkg/apis/tenant/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
)

type Validator struct {
	Client  client.Client
	decoder *admission.Decoder
}

func NewValidator(client client.Client, decoder *admission.Decoder) *Validator {
	return &Validator{
		Client:  client,
		decoder: decoder,
	}
}

func (r *Validator) Handle(ctx context.Context, req admission.Request) admission.Response {
	oldProject := tenantv1.Project{}
	currentProject := tenantv1.Project{}
	switch req.Operation {
	case v1.Create:
		err := r.decoder.Decode(req, &currentProject)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		err = r.ValidateCreate(&currentProject)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		return admission.Allowed("")
	case v1.Update:
		err := r.decoder.Decode(req, &currentProject)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}

		err = r.decoder.DecodeRaw(req.OldObject, &oldProject)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		err = r.ValidateUpdate(&oldProject, &currentProject)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		return admission.Allowed("")
	case v1.Delete:
		err := r.decoder.DecodeRaw(req.OldObject, &oldProject)
		if err != nil {
			clog.Error(err.Error())
			return admission.Errored(http.StatusBadRequest, err)
		}
		warnings, err := r.DeleteWarnings(&oldProject)
		if err != nil {
			clog.Error(err.Error())
			return admission.Errored(http.StatusBadRequest, err)
		}
		return admission.Allowed("").WithWarnings(warnings...)
	}
	return admission.Allowed("")
}
