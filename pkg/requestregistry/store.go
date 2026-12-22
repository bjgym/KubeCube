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

package requestregistry

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// Scope is whose requests a lookup may see.
//
// A request id is an object name, and a name is unique only inside one
// namespace, so a lookup that ignored the asking session would conflate two
// sessions' records. The session UID is carried because a name can be deleted and
// created again and the records of the old session must not follow the new one.
type Scope struct {
	// Namespace is where the session and its records live.
	Namespace string

	// SessionUID is the UID of the session asking.
	SessionUID string

	// SessionName is the session asking, which is where a smoke test's record
	// lives: it is an entry in that session's status rather than an object.
	SessionName string
}

// Store reads one request's current state.
//
// It is an interface so a wait can be tested without a cluster, and so the
// caller decides where the truth lives: the implementation here reads the
// platform's own objects, and a future informer-backed one would read the same
// way from its cache.
type Store interface {
	// Lookup answers the receipt one id names, and whether this session may see
	// it. A record that exists but belongs to another session is reported as not
	// found rather than as a refusal: telling a caller that somebody else's
	// request exists is already telling it something.
	Lookup(ctx context.Context, scope Scope, id string) (agentapi.Receipt, bool, error)
}

// ClientStore reads requests through a controller-runtime client on the
// platform's own cluster.
type ClientStore struct {
	// Client reads the objects. It is the platform's client rather than a
	// member's: requests are recorded on the pivot, beside the sessions.
	Client client.Reader
}

// NewClientStore wraps one reader as a Store.
func NewClientStore(reader client.Reader) *ClientStore {
	return &ClientStore{Client: reader}
}

// Lookup reads one request by the kind its id names.
func (s *ClientStore) Lookup(ctx context.Context, scope Scope, id string) (agentapi.Receipt, bool, error) {
	kind, known := agentapi.KindOfID(id)
	if !known {
		return agentapi.Receipt{}, false, nil
	}
	if s.Client == nil {
		return agentapi.Receipt{}, false, fmt.Errorf("the request registry has no client to read with")
	}

	switch kind {
	case agentapi.RequestKindPermission:
		request := &appv1.PermissionRequest{}
		if err := s.Client.Get(ctx, types.NamespacedName{Namespace: scope.Namespace, Name: id}, request); err != nil {
			if apierrors.IsNotFound(err) {
				return agentapi.Receipt{}, false, nil
			}
			return agentapi.Receipt{}, false, err
		}
		if !belongsToSession(request.Spec.SessionRef, scope) {
			return agentapi.Receipt{}, false, nil
		}
		return ReceiptOfPermissionRequest(request), true, nil

	case agentapi.RequestKindChange:
		request := &appv1.ChangeRequest{}
		if err := s.Client.Get(ctx, types.NamespacedName{Namespace: scope.Namespace, Name: id}, request); err != nil {
			if apierrors.IsNotFound(err) {
				return agentapi.Receipt{}, false, nil
			}
			return agentapi.Receipt{}, false, err
		}
		if !belongsToSession(request.Spec.SessionRef, scope) {
			return agentapi.Receipt{}, false, nil
		}
		return ReceiptOfChangeRequest(request), true, nil

	case agentapi.RequestKindModification:
		request := &appv1.ModificationRequest{}
		if err := s.Client.Get(ctx, types.NamespacedName{Namespace: scope.Namespace, Name: id}, request); err != nil {
			if apierrors.IsNotFound(err) {
				return agentapi.Receipt{}, false, nil
			}
			return agentapi.Receipt{}, false, err
		}
		if !belongsToSession(request.Spec.SessionRef, scope) {
			return agentapi.Receipt{}, false, nil
		}
		return ReceiptOfModificationRequest(request), true, nil

	case agentapi.RequestKindSmoke:
		session := &appv1.AgentSession{}
		key := types.NamespacedName{Namespace: scope.Namespace, Name: scope.SessionName}
		if scope.SessionName == "" {
			return agentapi.Receipt{}, false, nil
		}
		if err := s.Client.Get(ctx, key, session); err != nil {
			if apierrors.IsNotFound(err) {
				return agentapi.Receipt{}, false, nil
			}
			return agentapi.Receipt{}, false, err
		}
		if scope.SessionUID != "" && string(session.UID) != scope.SessionUID {
			// The name now names another session, so this session's receipts are
			// gone with the session they belonged to.
			return agentapi.Receipt{}, false, nil
		}
		for i := range session.Status.SmokeTests {
			record := session.Status.SmokeTests[i]
			if record.Name != id {
				continue
			}
			return ReceiptOfSmokeTest(record), true, nil
		}
		return agentapi.Receipt{}, false, nil
	}

	return agentapi.Receipt{}, false, nil
}

// belongsToSession reports whether a request recorded this session as the one
// asking.
//
// The UID decides: it is the identity a name cannot reuse. A request written
// before the UID was recorded falls back to the name spelled beside it, because
// refusing a record the caller itself made would hide its own request, and the
// namespace has already narrowed the search to one tenant's space.
func belongsToSession(ref appv1.ObjectRef, scope Scope) bool {
	if ref.UID != "" {
		return ref.UID == scope.SessionUID
	}
	return ref.Name != "" && ref.Name == scope.SessionName && scope.SessionName != ""
}
