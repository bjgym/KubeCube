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

package permission

import (
	"context"

	"k8s.io/apimachinery/pkg/runtime/schema"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// Target is the object a decision is about.
//
// The labels and annotations travel with it because an authorization can be
// narrowed by them, and because the caller has the object in hand already:
// reading it twice to authorize it and then to answer would let the two reads
// disagree.
type Target struct {
	// Namespace the object lives in.
	Namespace string

	// UID is the object's identity when the caller has read it. A selector that
	// names a UID does not match a recreated object with the same name.
	UID string

	// GVK is the fully qualified type. A kind on its own is ambiguous between
	// API groups, and an authorization written for one type must not reach
	// another that happens to share its name.
	GVK schema.GroupVersionKind

	// Name of the object.
	Name string

	// ResourceVersion of the object as it was read, when the caller has it. It
	// is recorded on the audit target so the record names the exact revision a
	// decision was taken against rather than whichever one exists later.
	ResourceVersion string

	// Labels of the object, as read.
	Labels map[string]string

	// Annotations of the object, as read.
	Annotations map[string]string

	// Secret marks a Secret's content. No authorization reaches it: a group may
	// be reproduced in a sandbox without the agent reading the credentials that
	// were used to configure it.
	Secret bool
}

// Decision is the answer to one authorization question.
//
// It carries the reason and the name of the authorization that produced the
// answer because both are read by a person: the reason into the audit record,
// and the name into the refusal a caller shows the model, which is what lets it
// ask for the right thing instead of guessing.
type Decision struct {
	// Allowed is whether the call may proceed.
	Allowed bool

	// Reason says why, in the words a person reads in a refusal or an audit
	// record.
	Reason string

	// Grant names the authorization that allowed or refused the call, when one
	// did.
	Grant string

	// GrantUID is the UID of the AgentPermission object Grant names. A name can
	// be reused after a delete, so the audit record pins the object the decision
	// actually came from.
	GrantUID string

	// Hint marks a refusal the caller can act on by asking for more scope.
	Hint bool

	// Constraints carries the limits of the authorization that allowed the
	// call. A handler enforces them before touching the member cluster.
	Constraints *appv1.PermissionConstraints
}

// Resolver answers the authorization questions of one request.
//
// It is an interface so that the surface can be tested without a cluster, and
// so that the implementation can change from one request-scoped load to an
// informer-backed cache without touching a caller.
type Resolver interface {
	Decide(ctx context.Context, tool appv1.ToolName, target Target) Decision
	DecideOperation(ctx context.Context, operation appv1.PermissionOperation, target Target) Decision
}

// resolverKey is the context key a request-scoped resolver travels under.
type resolverKey struct{}

// WithResolver returns a context carrying the resolver of one request.
func WithResolver(ctx context.Context, resolver Resolver) context.Context {
	return context.WithValue(ctx, resolverKey{}, resolver)
}

// ResolverFrom reads the resolver a request was authorized with.
//
// A missing resolver returns a refusing one rather than nil: a nil resolver
// would be a panic in a handler, and a panic is not a decision.
func ResolverFrom(ctx context.Context) Resolver {
	if resolver, ok := ctx.Value(resolverKey{}).(Resolver); ok && resolver != nil {
		return resolver
	}
	return noResolver{}
}

type noResolver struct{}

func (noResolver) Decide(context.Context, appv1.ToolName, Target) Decision {
	return Decision{Reason: "this request has no authorization context, so nothing may be read"}
}

func (noResolver) DecideOperation(context.Context, appv1.PermissionOperation, Target) Decision {
	return Decision{Reason: "this request has no authorization context, so nothing may be done"}
}
