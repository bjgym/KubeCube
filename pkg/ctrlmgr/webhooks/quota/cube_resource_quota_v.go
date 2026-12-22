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

package quota

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"

	v1 "k8s.io/api/admission/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	quotav1 "github.com/kubecube-io/kubecube/pkg/apis/quota/v1"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/quota/cube"
)

// CubeResourceQuotaValidator guarantee cube resource quota not exceed
// the limit of parent cube resource quota
type CubeResourceQuotaValidator struct {
	Client  client.Client
	decoder *admission.Decoder
}

func NewCubeResourceQuotaValidator(client client.Client, decoder *admission.Decoder) *CubeResourceQuotaValidator {
	return &CubeResourceQuotaValidator{
		Client:  client,
		decoder: decoder,
	}
}

func (r *CubeResourceQuotaValidator) Handle(ctx context.Context, req admission.Request) admission.Response {
	oldQuota := &quotav1.CubeResourceQuota{}
	currentQuota := &quotav1.CubeResourceQuota{}

	defer func() {
		clog.Debug("operation: %v, current quota: %+v, old quota: %+v", req.Operation, currentQuota, oldQuota)
	}()

	switch req.Operation {
	case v1.Create:
		err := r.decoder.Decode(req, currentQuota)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		oldQuota = nil
	case v1.Update:
		err := r.decoder.Decode(req, currentQuota)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}

		err = r.decoder.DecodeRaw(req.OldObject, oldQuota)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}

		// Removing a finalizer is an UPDATE, never a DELETE: the API server
		// only drops a finalizer when a client rewrites metadata.finalizers.
		// Comparing that rewrite to the parent quota can deny it — the parent
		// may already be gone, so Parent() returns NotFound — which leaves the
		// CubeResourceQuota unable to finish terminating; nothing else can
		// remove the finalizer, so no client could repair it. Allow the repair
		// itself before any comparison: an update of an object already marked
		// for deletion, and an edit that only rewrites finalizers while leaving
		// the spec untouched. Creates and real spec changes keep both checks.
		if currentQuota.DeletionTimestamp != nil {
			return admission.Allowed("")
		}
		if onlyFinalizersChanged(currentQuota, oldQuota) {
			return admission.Allowed("")
		}

		if !cube.AllowedUpdate(currentQuota, oldQuota) {
			reason := fmt.Sprintf("hard of cube resource quota %v should not less than used", currentQuota.Name)
			clog.Warn(reason)
			return admission.Denied(reason)
		}
	case v1.Delete:
		err := r.decoder.DecodeRaw(req.OldObject, oldQuota)
		if err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}

		if !cube.AllowedDel(oldQuota) {
			reason := fmt.Sprintf("must delete sub resource of cube resource quota %v first", oldQuota.Name)
			clog.Warn(reason)
			return admission.Errored(http.StatusNotAcceptable, errors.New(reason))
		}

		currentQuota = nil
	}

	q := cube.NewQuotaOperator(r.Client, currentQuota, oldQuota, context.Background())

	if req.Operation != v1.Delete {
		isOverLoad, reason, err := q.Overload()
		if err != nil {
			return admission.Errored(http.StatusInternalServerError, err)
		}

		if isOverLoad {
			clog.Warn(reason)
			return admission.Errored(http.StatusNotAcceptable, errors.New(reason))
		}
	}

	//go callback(q, req.Operation == v1.Delete)

	return admission.Allowed("")
}

// onlyFinalizersChanged reports whether an update leaves the quota spec alone
// and only rewrites metadata.finalizers — the shape the controller uses to
// drop the finalizer of a CubeResourceQuota that is already being deleted.
func onlyFinalizersChanged(current, old *quotav1.CubeResourceQuota) bool {
	if !reflect.DeepEqual(current.Spec, old.Spec) {
		return false
	}

	return !reflect.DeepEqual(current.Finalizers, old.Finalizers)
}
