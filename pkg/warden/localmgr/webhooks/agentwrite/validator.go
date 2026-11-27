/*
Copyright 2021 KubeCube Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package agentwrite is the member cluster's last line for an agent session's
// writes.
//
// The platform refuses writes outside a session's sandbox before they leave it,
// and the sandbox's policy refuses what a sandbox may not hold. What is left for
// the cluster itself to answer is the part only the object in hand can show:
// whether this write is in the session's own sandbox at all, and whether it
// would change an object's group membership. That is the promise the design
// rests on, and this webhook is where it holds even if every layer above it was
// bypassed.
//
// It takes no part in ordinary traffic. A request that does not carry the
// agent's marker group is allowed straight through, so a cluster whose warden is
// old, missing, or unreachable behaves exactly as before (the chart sets
// failurePolicy: Ignore).
package agentwrite

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// Validator decides one admission request.
type Validator struct {
	// Client reads namespaces in the cluster the webhook runs in, which is the
	// member itself: the sandbox facts are on the namespace object.
	Client client.Client
}

// NewValidator builds the validator the warden registers.
func NewValidator(client client.Client) *Validator {
	return &Validator{Client: client}
}

// Handle answers one admission request.
func (v *Validator) Handle(ctx context.Context, req admission.Request) admission.Response {
	sessionUID, isAgent := agentSessionOf(req.UserInfo.Groups)
	if !isAgent {
		return admission.Allowed("")
	}

	// A cluster-scoped resource has no namespace, so it has no sandbox: there is
	// nothing an agent session may write there.
	if req.Namespace == "" {
		return admission.Denied(fmt.Sprintf("an agent session writes namespaced objects only, and %s %s is cluster-scoped",
			req.Kind.Kind, req.Name))
	}

	oldObject, newObject, err := v.objectsOf(req)
	if err != nil {
		return admission.Errored(400, err)
	}

	name := req.Name
	if name == "" {
		switch {
		case newObject != nil:
			name = newObject.GetName()
		case oldObject != nil:
			name = oldObject.GetName()
		}
	}

	namespace := &corev1.Namespace{}
	if err := v.Client.Get(ctx, types.NamespacedName{Name: req.Namespace}, namespace); err != nil {
		if apierrors.IsNotFound(err) {
			return admission.Denied(fmt.Sprintf("the namespace %q is not a sandbox: it does not exist", req.Namespace))
		}
		return admission.Errored(500, err)
	}

	sandbox, err := resourcegroup.SandboxOf(namespace)
	if err != nil {
		// The two refusals are kept apart on purpose: "this is not a sandbox" is
		// a caller aiming at the wrong place, and "this is somebody else's
		// sandbox" is a caller aiming at another session's work.
		return admission.Denied(fmt.Sprintf("the namespace %q is not a sandbox of this session: %s", req.Namespace, err.Error()))
	}
	if sandbox.SessionUID != sessionUID {
		return admission.Denied(fmt.Sprintf("the namespace %q is the sandbox of session %s, and this request is session %s",
			req.Namespace, sandbox.SessionUID, sessionUID))
	}

	request := resourcegroup.Request{
		Verb: verbOf(req.Operation),
		Ref: resourcegroup.Ref{
			APIVersion: apiVersionOf(req.Kind.Group, req.Kind.Version),
			Kind:       req.Kind.Kind,
			Namespace:  req.Namespace,
			Name:       name,
		},
	}

	if err := (resourcegroup.Backstop{Sandbox: sandbox}).Decide(request, oldObject, newObject); err != nil {
		return admission.Denied(err.Error())
	}
	return admission.Allowed("")
}

// objectsOf decodes the objects an admission request carries. A create has only
// the new one, a delete only the old one, and an update both.
func (v *Validator) objectsOf(req admission.Request) (*unstructured.Unstructured, *unstructured.Unstructured, error) {
	oldObject, err := decodeObject(req.OldObject.Raw)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding the object the cluster holds: %w", err)
	}
	newObject, err := decodeObject(req.Object.Raw)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding the object in the request: %w", err)
	}
	return oldObject, newObject, nil
}

func decodeObject(raw []byte) (*unstructured.Unstructured, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	object := &unstructured.Unstructured{}
	if err := json.Unmarshal(raw, &object.Object); err != nil {
		return nil, err
	}
	return object, nil
}

// agentSessionOf reads the session an agent request carries in its groups. The
// group is a marker rather than a permission, and the caller's own RBAC is what
// let the request this far.
func agentSessionOf(groups []string) (string, bool) {
	for _, group := range groups {
		if !strings.HasPrefix(group, constants.AgentGroupPrefix) {
			continue
		}
		if session := strings.TrimPrefix(group, constants.AgentGroupPrefix); session != "" {
			return session, true
		}
	}
	return "", false
}

// verbOf maps an admission operation to the verb the rule reasons about.
func verbOf(operation admissionv1.Operation) resourcegroup.Verb {
	switch operation {
	case admissionv1.Create:
		return resourcegroup.VerbCreate
	case admissionv1.Update:
		return resourcegroup.VerbUpdate
	case admissionv1.Delete:
		return resourcegroup.VerbDelete
	default:
		return resourcegroup.Verb(operation)
	}
}

// apiVersionOf spells an apiVersion the way a manifest does: "apps/v1" carries a
// group, and the core group carries none.
func apiVersionOf(group, version string) string {
	if group == "" {
		return version
	}
	return group + "/" + version
}
