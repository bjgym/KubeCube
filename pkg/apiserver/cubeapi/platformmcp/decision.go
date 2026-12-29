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

package platformmcp

import (
	"context"
	"net/http"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/apiserver/cubeapi/agent"
)

// checkDecision resolves the actual request object a prepare_permission_decision
// call names and answers whether the caller may decide it. It only reads: the
// object's UID is returned for pinning the human confirmation, and any missing
// object or missing decision authority is refused before the console page opens.
//
// The three ledgers live beside the sessions on the platform's own cluster, so
// their address is read from that client rather than trusted from the tool
// arguments. Authority is delegated to the same eligibility predicates the
// console's own approval endpoints use.
func (h *Handler) checkDecision(ctx context.Context, id Identity, kind, namespace, name string) (string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	namespace = strings.TrimSpace(namespace)
	name = strings.TrimSpace(name)
	switch kind {
	case "permission", "change", "modification":
	default:
		return "", &Refusal{Status: http.StatusBadRequest, Message: "kind must be permission, change or modification"}
	}
	if namespace == "" || name == "" {
		return "", &Refusal{Status: http.StatusBadRequest, Message: "namespace and name are required"}
	}
	if strings.TrimSpace(id.User) == "" {
		return "", &Refusal{Status: http.StatusForbidden, Message: "the caller has no platform identity"}
	}

	kube, err := realPivot{}.kube("")
	if err != nil {
		return "", err
	}
	key := types.NamespacedName{Namespace: namespace, Name: name}

	switch kind {
	case "permission":
		request := &appv1.PermissionRequest{}
		if err := kube.Get(ctx, key, request); err != nil {
			return "", decisionReadRefusal("permission request", err)
		}
		if !agent.PermissionRequestDecidable(ctx, id.User, request) {
			return "", &Refusal{Status: http.StatusForbidden, Message: "you may not decide this permission request"}
		}
		return string(request.UID), nil

	case "change":
		change := &appv1.ChangeRequest{}
		if err := kube.Get(ctx, key, change); err != nil {
			return "", decisionReadRefusal("change request", err)
		}
		if !agent.ChangeRequestDecidable(ctx, id.User, change) {
			return "", &Refusal{Status: http.StatusForbidden, Message: "you may not decide this change request"}
		}
		return string(change.UID), nil

	case "modification":
		request := &appv1.ModificationRequest{}
		if err := kube.Get(ctx, key, request); err != nil {
			return "", decisionReadRefusal("modification request", err)
		}
		if !agent.ModificationRequestDecidable(ctx, id.User, request) {
			return "", &Refusal{Status: http.StatusForbidden, Message: "you may not decide this modification request"}
		}
		return string(request.UID), nil
	}

	return "", &Refusal{Status: http.StatusBadRequest, Message: "kind must be permission, change or modification"}
}

// decisionReadRefusal turns one object read into the refusal the platform tool
// returns. A missing object is a not-found; every other failure is reported as
// the read that failed without disclosing anything beyond it.
func decisionReadRefusal(what string, err error) error {
	if apierrors.IsNotFound(err) {
		return &Refusal{Status: http.StatusNotFound, Message: what + " was not found"}
	}
	return &Refusal{Status: http.StatusInternalServerError, Message: "reading the " + what + ": " + err.Error()}
}
