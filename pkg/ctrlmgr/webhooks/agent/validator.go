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

// Package agent validates the objects the agent surface writes.
//
// The rules here are the half a CRD schema cannot state: that exactly one of a
// group and a session is named, that an authorization may only list tools that
// can be authorized, that a change request's evidence is about the change set it
// names. They run before the object exists, because an object that is wrong in
// these ways is one every later reader has to defend against.
package agent

import (
	"context"
	"fmt"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	replica "github.com/kubecube-io/kubecube/pkg/sandbox"
	"net/http"
	"reflect"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/ownership"
	"github.com/kubecube-io/kubecube/pkg/permission"
)

// Kind is which object a validator guards.
type Kind string

const (
	KindResourceGroup              Kind = "resourcegroup"
	KindAgentSession               Kind = "agentsession"
	KindAgentPermission            Kind = "agentpermission"
	KindPermissionRequest          Kind = "permissionrequest"
	KindChangeRequest              Kind = "changerequest"
	KindModificationRequest        Kind = "modificationrequest"
	KindModificationApprovalPolicy Kind = "modificationapprovalpolicy"
	KindChangeApprovalPolicy       Kind = "changeapprovalpolicy"
)

// Paths are the endpoints the validators are registered on. They are written
// once here and once in the chart's webhook configuration, and the boundary test
// compares the two, so a path renamed in one place fails a test rather than a
// deployment.
func Paths() map[Kind]string {
	return map[Kind]string{
		KindResourceGroup:              "/validate-app-kubecube-io-v1-resourcegroup",
		KindAgentSession:               "/validate-app-kubecube-io-v1-agentsession",
		KindAgentPermission:            "/validate-app-kubecube-io-v1-agentpermission",
		KindPermissionRequest:          "/validate-app-kubecube-io-v1-permissionrequest",
		KindChangeRequest:              "/validate-app-kubecube-io-v1-changerequest",
		KindModificationRequest:        "/validate-app-kubecube-io-v1-modificationrequest",
		KindModificationApprovalPolicy: "/validate-app-kubecube-io-v1-modificationapprovalpolicy",
		KindChangeApprovalPolicy:       "/validate-app-kubecube-io-v1-changeapprovalpolicy",
	}
}

// Validator serves one kind's admission requests.
type Validator struct {
	Client  client.Client
	Kind    Kind
	decoder *admission.Decoder
}

// New builds the validator for one kind.
func New(kind Kind, client client.Client, decoder *admission.Decoder) *Validator {
	return &Validator{Client: client, Kind: kind, decoder: decoder}
}

// Handler is what the webhook server registers.
func (v *Validator) Handler() *webhook.Admission {
	return &webhook.Admission{Handler: v}
}

func (v *Validator) Handle(ctx context.Context, req admission.Request) admission.Response {
	switch v.Kind {
	case KindResourceGroup:
		return decodeAndValidate(req, v.decoder, func() *appv1.ResourceGroup { return &appv1.ResourceGroup{} }, func(object *appv1.ResourceGroup) error {
			return ValidateResourceGroup(ctx, v.Client, object, req.Namespace)
		}, func(old, current *appv1.ResourceGroup) error {
			return ValidateResourceGroupUpdate(old, current)
		})

	case KindAgentSession:
		return decodeAndValidate(req, v.decoder, func() *appv1.AgentSession { return &appv1.AgentSession{} }, func(object *appv1.AgentSession) error {
			if req.Operation == admissionv1.Create {
				if object.WantsSandbox() && object.Annotations[replica.ReplicaSelection] == "" {
					return fmt.Errorf("sandbox creation needs a replica selection")
				}
				if err := validateSandboxGrant(object); err != nil {
					return err
				}
			}
			return ValidateAgentSession(ctx, v.Client, object)
		}, func(old, current *appv1.AgentSession) error {
			return ValidateAgentSessionUpdate(ctx, v.Client, old, current)
		})

	case KindAgentPermission:
		return decodeAndValidate(req, v.decoder, func() *appv1.AgentPermission { return &appv1.AgentPermission{} }, func(object *appv1.AgentPermission) error {
			return ValidateAgentPermission(object)
		}, func(old, current *appv1.AgentPermission) error {
			return ValidateAgentPermissionUpdate(old, current)
		})

	case KindPermissionRequest:
		return decodeAndValidate(req, v.decoder, func() *appv1.PermissionRequest { return &appv1.PermissionRequest{} }, func(object *appv1.PermissionRequest) error {
			return ValidatePermissionRequest(object)
		}, func(old, current *appv1.PermissionRequest) error {
			return ValidatePermissionRequestUpdate(old, current)
		})

	case KindChangeRequest:
		return decodeAndValidate(req, v.decoder, func() *appv1.ChangeRequest { return &appv1.ChangeRequest{} }, func(object *appv1.ChangeRequest) error {
			// Updates, including status subresource updates, keep the
			// request's shape rules but use the state machine below for the
			// phase transition.
			if req.Operation == admissionv1.Update {
				return validateChangeRequest(object)
			}
			if object.Spec.Source == appv1.ChangeSourceSandbox || object.Spec.Source == "" {
				if !replica.IsSealed(object) {
					return fmt.Errorf("a new sandbox change requires sealed content")
				}
				if _, err := replica.ReadSnapshot(ctx, v.Client, object); err != nil {
					return err
				}
			}
			return ValidateChangeRequest(object)
		}, func(old, current *appv1.ChangeRequest) error {
			return ValidateChangeRequestUpdate(old, current)
		})

	case KindModificationRequest:
		return decodeAndValidate(req, v.decoder, func() *appv1.ModificationRequest { return &appv1.ModificationRequest{} }, func(object *appv1.ModificationRequest) error {
			return ValidateModificationRequest(object)
		}, func(old, current *appv1.ModificationRequest) error {
			return ValidateModificationRequestUpdate(old, current)
		})

	case KindModificationApprovalPolicy:
		return decodeAndValidate(req, v.decoder, func() *appv1.ModificationApprovalPolicy { return &appv1.ModificationApprovalPolicy{} }, func(object *appv1.ModificationApprovalPolicy) error {
			return ValidateModificationApprovalPolicy(object)
		}, func(old, current *appv1.ModificationApprovalPolicy) error {
			return ValidateModificationApprovalPolicyUpdate(old, current)
		})

	case KindChangeApprovalPolicy:
		return decodeAndValidate(req, v.decoder, func() *appv1.ChangeApprovalPolicy { return &appv1.ChangeApprovalPolicy{} }, func(object *appv1.ChangeApprovalPolicy) error {
			if err := ValidateChangeApprovalPolicy(object); err != nil {
				return err
			}
			return ValidateChangeApprovalPolicySingleton(ctx, v.Client, object)
		}, func(old, current *appv1.ChangeApprovalPolicy) error {
			if err := ValidateChangeApprovalPolicyUpdate(old, current); err != nil {
				return err
			}
			return ValidateChangeApprovalPolicySingleton(ctx, v.Client, current)
		})

	default:
		return admission.Errored(http.StatusInternalServerError, fmt.Errorf("this webhook guards the unknown kind %q", v.Kind))
	}
}

// decodeAndValidate is the shape every kind shares: a create validates the object
// alone, an update validates the pair, and a delete is allowed because the rules
// below are about what may be written rather than about what may go.
func decodeAndValidate[T runtime.Object](req admission.Request, decoder *admission.Decoder,
	factory func() T, validate func(T) error, validateUpdate func(T, T) error) admission.Response {
	current := factory()
	switch req.Operation {
	case admissionv1.Create:
		if err := decoder.Decode(req, current); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		if err := validate(current); err != nil {
			return admission.Denied(err.Error())
		}
		return admission.Allowed("")

	case admissionv1.Update:
		if err := decoder.Decode(req, current); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		previous := factory()
		if err := decoder.DecodeRaw(req.OldObject, previous); err != nil {
			return admission.Errored(http.StatusBadRequest, err)
		}
		if err := validate(current); err != nil {
			return admission.Denied(err.Error())
		}
		if err := validateUpdate(previous, current); err != nil {
			return admission.Denied(err.Error())
		}
		return admission.Allowed("")

	case admissionv1.Delete:
		return admission.Allowed("")

	default:
		return admission.Allowed("")
	}
}

// ValidateResourceGroup checks the group itself and where it would live.
//
// The place is the part that has no other check: a group enumerates its members
// from the namespace it names, a session's sandbox inherits that namespace's
// quota chain, and a member declaration labels objects there — so a namespace
// the platform owns as a tree node (the tenant's or the project's own) cannot
// carry a group, which is the same rule the member cluster's
// structural-workload webhook states for workloads. The group is refused there
// instead of being created to sit at Pending forever with no member it could
// ever have. The level decides, never the name, and a namespace that cannot be
// read does not refuse the group: denying on a cache miss would refuse valid
// work.
func ValidateResourceGroup(ctx context.Context, client client.Client, group *appv1.ResourceGroup, namespace string) error {
	if group.Spec.Cluster == "" {
		return fmt.Errorf("a resource group has to say which cluster its members live in")
	}
	if err := validateTemplatePolicy(group.Spec.TemplatePolicy); err != nil {
		return err
	}
	if err := validateResourceGroupPolicies(group); err != nil {
		return err
	}
	if group.Spec.Agent.DefaultMode != "" &&
		group.Spec.Agent.DefaultMode != appv1.SessionModeReadOnly &&
		group.Spec.Agent.DefaultMode != appv1.SessionModeSandbox {
		return fmt.Errorf("the default mode %q is neither readonly nor sandbox", group.Spec.Agent.DefaultMode)
	}
	if group.Spec.Agent.MaxSessionTTL != nil && group.Spec.Agent.MaxSessionTTL.Duration <= 0 {
		return fmt.Errorf("a maximum session TTL of %s would make every session expire at birth", group.Spec.Agent.MaxSessionTTL.Duration)
	}
	if namespace == "" {
		namespace = group.Namespace
	}
	return checkGroupNamespace(ctx, client, namespace)
}

// validateTemplatePolicy refuses a policy that cannot decide a template
// unambiguously. The template definitions belong to agentenv and are checked
// against the live set when an environment anchor is declared; KubeCube can
// only check the names written here, which is why the lists must be clean.
func validateTemplatePolicy(policy appv1.TemplatePolicy) error {
	for label, lists := range map[string][2][]string{
		"environment": {policy.AllowedEnvironmentTemplates, policy.DeniedEnvironmentTemplates},
		"middleware":  {policy.AllowedMiddlewareTemplates, policy.DeniedMiddlewareTemplates},
	} {
		allowed := lists[0]
		denied := lists[1]
		if err := validateTemplateNames(label, allowed, denied); err != nil {
			return err
		}
	}
	return nil
}

func validateTemplateNames(label string, allowed, denied []string) error {
	seenAllowed := make(map[string]bool, len(allowed))
	for _, name := range allowed {
		if name == "" {
			return fmt.Errorf("the %s template policy has an empty name in its allowed list", label)
		}
		if seenAllowed[name] {
			return fmt.Errorf("the %s template policy lists %q more than once as allowed", label, name)
		}
		seenAllowed[name] = true
	}
	seenDenied := make(map[string]bool, len(denied))
	for _, name := range denied {
		if name == "" {
			return fmt.Errorf("the %s template policy has an empty name in its denied list", label)
		}
		if seenDenied[name] {
			return fmt.Errorf("the %s template policy lists %q more than once as denied", label, name)
		}
		if seenAllowed[name] {
			return fmt.Errorf("the %s template policy both allows and denies %q", label, name)
		}
		seenDenied[name] = true
	}
	return nil
}

// checkGroupNamespace refuses a group in the tree's middle nodes. It reads the
// namespace's level rather than its name, for the reason the structural
// webhook's own note states: a name is a convention, a label is an authority.
func checkGroupNamespace(ctx context.Context, client client.Client, namespace string) error {
	if client == nil || namespace == "" {
		return nil
	}
	ns := &corev1.Namespace{}
	key := types.NamespacedName{Name: namespace}
	if err := client.Get(ctx, key, ns); err != nil {
		// A namespace that cannot be read is not one that is owned: the request
		// itself, or the controller below, will surface a namespace that truly
		// does not exist.
		return nil
	}
	switch role, ok := treeNodeRoleOf(ns); {
	case ok && role == "tenant":
		return fmt.Errorf("%s is the tenant's own namespace, not a space: a group enumerates its members from the namespace it names, and a tree node carries no workloads for it to hold", namespace)
	case ok && role == "project":
		return fmt.Errorf("%s is the project's own namespace, not a space: put the group in a space under it, so its members and its sessions' sandboxes hang off the project's quota chain", namespace)
	}
	return nil
}

// treeNodeRoleOf reports which part of the tree a namespace is, and false for a
// space, a sandbox, or a namespace nobody owns. It is the same judgement the
// member cluster's structural-workload webhook makes; the two have to agree,
// because one refusing a workload while the other admits a group that exists to
// hold workloads would leave a rule with a door beside it.
func treeNodeRoleOf(ns *corev1.Namespace) (string, bool) {
	if ns == nil {
		return "", false
	}
	level, ok := ownership.LevelOf(ns)
	if !ok {
		return "", false
	}
	switch level {
	case ownership.LevelTenant:
		return "tenant", true
	case ownership.LevelProject:
		return "project", true
	default:
		return "", false
	}
}

// ValidateResourceGroupUpdate checks what may change on a group.
//
// The cluster is fixed once members exist: moving a group to another cluster
// would leave its membership pointing at objects in the old one, and nothing
// would say so.
func ValidateResourceGroupUpdate(old, current *appv1.ResourceGroup) error {
	if old.Spec.Cluster != current.Spec.Cluster {
		return fmt.Errorf("a group's cluster cannot change: its members live there, and moving the group would leave them behind")
	}
	if err := validateTemplatePolicy(current.Spec.TemplatePolicy); err != nil {
		return err
	}
	if err := validateResourceGroupPolicies(current); err != nil {
		return err
	}
	return nil
}

// ValidateAgentSession checks a session without reading the group.
func ValidateAgentSession(ctx context.Context, client client.Client, session *appv1.AgentSession) error {
	if session.Spec.Owner.User == "" {
		return fmt.Errorf("a session needs an owner: every action it takes is attributed to one")
	}
	if err := validateSessionScope(session); err != nil {
		return err
	}
	if appv1.HasVerificationTool(session.Spec.Tools) && !session.IsVerificationSession() {
		return fmt.Errorf("verification requires a dedicated readonly session for a single environment")
	}
	if appv1.HasDeliveryTool(session.Spec.Tools) && !session.IsDeliveryObserver() {
		return fmt.Errorf("delivery tools require a dedicated readonly project session with the pipeline capability")
	}
	if err := checkTools(session.Spec.Tools); err != nil {
		return err
	}
	if err := validateSessionSelection(session.Spec.Selection); err != nil {
		return err
	}
	if err := validateSessionCapabilities(session.Spec.Capabilities); err != nil {
		return err
	}
	scope, _ := session.EffectiveScope()
	if scope.Kind != appv1.SessionScopeKindResourceGroup {
		if session.WantsSandbox() {
			return fmt.Errorf("only a resource-group session can have a sandbox")
		}
		for _, capability := range session.Spec.Capabilities {
			if capability == appv1.SessionCapabilitySandbox {
				return fmt.Errorf("the sandbox capability requires a resource-group session")
			}
		}
	}
	if err := mcp.ValidateGatewaySpec(&session.Spec); err != nil {
		return err
	}
	if err := validateEnvironmentCapabilities(session.Spec.EnvironmentCapabilities, "session environment capabilities"); err != nil {
		return err
	}
	if err := validateSessionApproval(session.Spec.Approval); err != nil {
		return err
	}
	if err := ValidateSessionPermissions(session, session.Spec.Permissions); err != nil {
		return err
	}
	if err := checkSessionTTL(ctx, client, session); err != nil {
		return err
	}
	return checkSessionGrainReadOnly(session)
}

// ValidateAgentSessionUpdate keeps the two facts that must not move.
func ValidateAgentSessionUpdate(ctx context.Context, client client.Client, old, current *appv1.AgentSession) error {
	if !reflect.DeepEqual(old.Spec, current.Spec) {
		if err := validateSandboxGrant(current); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(old.Spec.AgentEnvGateway, current.Spec.AgentEnvGateway) {
		return fmt.Errorf("rebuild the session to change AgentEnv gateway access")
	}
	if err := mcp.ValidateGatewaySpec(&current.Spec); err != nil {
		return err
	}
	if old.Annotations[replica.ReplicaSelection] != current.Annotations[replica.ReplicaSelection] {
		return fmt.Errorf("the replica selection is fixed at creation")
	}
	if old.WantsSandbox() != current.WantsSandbox() {
		return fmt.Errorf("sandbox isolation cannot change during a session")
	}
	if old.Spec.Owner.User != current.Spec.Owner.User {
		return fmt.Errorf("a session's owner cannot change: it is the identity every action is attributed to")
	}
	if err := mcp.ValidateFixedEnvironmentUpdate(old, current); err != nil {
		return err
	}
	if err := validateSessionScopeUpdate(old, current); err != nil {
		return err
	}
	if appv1.HasVerificationTool(old.Spec.Tools) != appv1.HasVerificationTool(current.Spec.Tools) ||
		(appv1.HasVerificationTool(current.Spec.Tools) && (!current.IsVerificationSession() || !old.IsVerificationSession() || old.Spec.Selection.Resources[0] != current.Spec.Selection.Resources[0])) {
		return fmt.Errorf("source verification requires an independent session")
	}
	if appv1.HasDeliveryTool(old.Spec.Tools) != appv1.HasDeliveryTool(current.Spec.Tools) || (appv1.HasDeliveryTool(current.Spec.Tools) && !current.IsDeliveryObserver()) {
		return fmt.Errorf("a delivery observer requires an independent session")
	}
	return nil
}

func validateSandboxGrant(s *appv1.AgentSession) error {
	if !s.WantsSandbox() {
		return nil
	}
	spec := s.Spec.DeepCopy()
	if err := mcp.ConfigureSandbox(spec); err != nil {
		return err
	}
	if !reflect.DeepEqual(spec, &s.Spec) {
		return fmt.Errorf("sandbox grants must match the selected external read scope")
	}
	return nil
}

func checkTools(tools []appv1.ToolName) error {
	known := make(map[appv1.ToolName]bool)
	for _, name := range appv1.ToolNames() {
		known[name] = true
	}
	for _, tool := range tools {
		if !known[tool] && !mcp.IsBusinessTool(tool) {
			return fmt.Errorf("%q is not a tool this platform offers", tool)
		}
	}
	return nil
}

// ValidateAgentPermission checks an authorization.
func ValidateAgentPermission(permissionObject *appv1.AgentPermission) error {
	spec := permissionObject.Spec

	if spec.Cluster == "" {
		return fmt.Errorf("an authorization has to say which cluster its objects live in")
	}
	if (spec.GroupRef == nil) == (spec.SessionRef == nil) {
		return fmt.Errorf("an authorization names exactly one of a group and a session")
	}
	if spec.GroupRef != nil && spec.GroupRef.UID == "" {
		return fmt.Errorf("a group authorization has to name the group by UID")
	}
	if spec.SessionRef != nil && spec.SessionRef.UID == "" {
		return fmt.Errorf("a session authorization has to name the session by UID")
	}
	if spec.Effect != appv1.PermissionEffectAllow && spec.Effect != appv1.PermissionEffectDeny {
		return fmt.Errorf("the effect %q is neither Allow nor Deny", spec.Effect)
	}

	switch spec.Source {
	case appv1.PermissionSourceBaseline:
		return validateBaseline(spec)
	case appv1.PermissionSourceManual, appv1.PermissionSourceRequest:
		return validateScoped(spec)
	default:
		return fmt.Errorf("the source %q is not one this platform records", spec.Source)
	}
}

func validateBaseline(spec appv1.AgentPermissionSpec) error {
	if spec.GroupRef == nil {
		return fmt.Errorf("a baseline authorization is scoped to a group")
	}
	if spec.Effect != appv1.PermissionEffectAllow {
		return fmt.Errorf("a baseline authorization allows; a denial is written by a person")
	}
	if len(spec.Namespaces) != 0 || len(spec.Target.Kinds) != 0 || len(spec.Target.Objects) != 0 ||
		len(spec.Target.ExcludeKinds) != 0 || len(spec.Target.ExcludeObjects) != 0 ||
		len(spec.Tools) != 0 || len(spec.Operations) != 0 || spec.Execution != "" ||
		spec.Constraints.Exec != nil {
		return fmt.Errorf("a baseline is evaluated against the group's live members, so it stores no scope of its own")
	}
	return nil
}

func validateScoped(spec appv1.AgentPermissionSpec) error {
	if appv1.HasDeliveryTool(spec.Tools) && !permission.ValidDeliveryPermission(spec) {
		return fmt.Errorf("delivery permissions require a manual session grant and explicit resource group identities")
	}
	if len(spec.Namespaces) == 0 {
		return fmt.Errorf("an authorization that names no namespace would reach every namespace, which is not a decision somebody made")
	}
	if len(spec.Tools) == 0 && len(spec.Operations) == 0 {
		return fmt.Errorf("an authorization names at least one tool or operation, or it grants nothing")
	}
	for _, tool := range spec.Tools {
		if !permission.IsAuthorizable(tool) {
			return fmt.Errorf("%q cannot be authorized: it is decided by the session or the sandbox, not by an authorization", tool)
		}
	}
	hasExec := false
	hasMutating := false
	for _, operation := range spec.Operations {
		if !permission.IsOperation(operation) {
			return fmt.Errorf("the operation %q is not one this platform records", operation)
		}
		hasExec = hasExec || operation == appv1.OperationExec
		hasMutating = hasMutating || permission.IsMutatingOperation(operation)
	}
	if spec.Execution != "" {
		switch spec.Execution {
		case appv1.ExecutionDirect, appv1.ExecutionSandbox, appv1.ExecutionChangeRequest:
		default:
			return fmt.Errorf("the execution mode %q is not direct, sandbox or change-request", spec.Execution)
		}
	}
	if hasMutating && spec.Execution == "" {
		return fmt.Errorf("an apply, delete or exec authorization has to name its execution mode")
	}
	if spec.Constraints.Exec != nil {
		if !hasExec {
			return fmt.Errorf("exec constraints were written for an authorization without the exec operation")
		}
		if spec.Constraints.Exec.Timeout != nil && spec.Constraints.Exec.Timeout.Duration <= 0 {
			return fmt.Errorf("the exec timeout has to be positive")
		}
	}
	if _, err := permission.ParseKinds(spec.Target.Kinds); err != nil {
		return err
	}
	if _, err := permission.ParseKinds(spec.Target.ExcludeKinds); err != nil {
		return err
	}
	if spec.TTL != nil && spec.TTL.Duration <= 0 {
		return fmt.Errorf("an authorization with a TTL of %s expires before it is read", spec.TTL.Duration)
	}
	return nil
}

// ValidateAgentPermissionUpdate keeps the scope of an authorization fixed. A
// widened authorization is a new decision, and it has to be made as one.
func ValidateAgentPermissionUpdate(old, current *appv1.AgentPermission) error {
	if old.Spec.Effect != current.Spec.Effect || old.Spec.Source != current.Spec.Source {
		return fmt.Errorf("an authorization's effect and source cannot change; create another authorization instead")
	}
	if old.Spec.SessionRef != nil && (current.Spec.SessionRef == nil || current.Spec.SessionRef.UID != old.Spec.SessionRef.UID) {
		return fmt.Errorf("an authorization's session cannot change")
	}
	return nil
}

// ValidatePermissionRequest checks a request for scope.
func ValidatePermissionRequest(request *appv1.PermissionRequest) error {
	if appv1.HasDeliveryTool(request.Spec.Tools) {
		return fmt.Errorf("delivery permissions are granted explicitly")
	}
	if err := validateApprovalSnapshot(request.Status.ApprovalSnapshot, appv1.ApprovalSnapshotKindPermissionRequest); err != nil {
		return err
	}
	if request.Spec.SessionRef.UID == "" {
		return fmt.Errorf("a permission request has to name the session asking")
	}
	if request.Spec.Reason == "" {
		return fmt.Errorf("a permission request has to say why the scope is needed")
	}
	if len(request.Spec.Namespaces) == 0 {
		return fmt.Errorf("a permission request that names no namespace asks for everything")
	}
	for _, tool := range request.Spec.Tools {
		if !permission.IsAuthorizable(tool) {
			return fmt.Errorf("%q cannot be requested: an approval widens what a session reads, never what it may change", tool)
		}
	}
	if _, err := permission.ParseKinds(request.Spec.Target.Kinds); err != nil {
		return err
	}
	if request.Spec.IdempotencyKey == "" || request.Spec.ArgsDigest == "" {
		return fmt.Errorf("a permission request records its idempotency key and argument digest, so a retry is answered rather than repeated")
	}
	return nil
}

// ValidatePermissionRequestUpdate allows only the controller's own progress.
func ValidatePermissionRequestUpdate(old, current *appv1.PermissionRequest) error {
	if old.Spec.SessionRef.UID != current.Spec.SessionRef.UID {
		return fmt.Errorf("a permission request's session cannot change")
	}
	if !reflect.DeepEqual(old.Spec, current.Spec) {
		return fmt.Errorf("a permission request cannot change its scope or terms after submission")
	}
	return nil
}

// ValidateChangeRequest checks a change request at creation. The shape rules
// are shared with updates; only creation may not start in a non-Pending phase.
func ValidateChangeRequest(request *appv1.ChangeRequest) error {
	if request.Spec.Source == appv1.ChangeSourceSession || request.Spec.Source == appv1.ChangeSourceManual {
		return fmt.Errorf("a validated sandbox is required")
	}
	if err := validateChangeRequest(request); err != nil {
		return err
	}
	return checkTransition("", string(request.Status.Phase))
}

// validateChangeRequest checks the invariants a change request keeps on
// creation and update alike.
func validateChangeRequest(request *appv1.ChangeRequest) error {
	source := request.Spec.Source
	if source == "" {
		source = appv1.ChangeSourceSandbox
	}
	switch source {
	case appv1.ChangeSourceSandbox, appv1.ChangeSourceHelm, appv1.ChangeSourceSession, appv1.ChangeSourceManual:
	default:
		return fmt.Errorf("the change source %q is not Sandbox, Helm, Session or Manual", request.Spec.Source)
	}
	if request.Spec.SessionRef.UID == "" {
		return fmt.Errorf("a change request has to name the session that proposed it by UID")
	}
	if request.Spec.Environment != "" {
		switch request.Spec.Environment {
		case appv1.EnvironmentProd, appv1.EnvironmentStaging, appv1.EnvironmentDev:
		default:
			return fmt.Errorf("the change request environment %q is not prod, staging or dev", request.Spec.Environment)
		}
	}
	if source != appv1.ChangeSourceSandbox && request.Spec.GroupRef.UID == "" && request.Spec.Environment == "" {
		return fmt.Errorf("a non-sandbox change request with no group has to record its environment")
	}
	if source == appv1.ChangeSourceSandbox {
		if request.Spec.GroupRef.UID == "" {
			return fmt.Errorf("a change request has to name its group and the session that proposed it, both by UID")
		}
		if request.Spec.ChangeSet.Namespace == "" || request.Spec.ChangeSet.ConfigMapRef == "" || request.Spec.ChangeSet.Digest == "" {
			return fmt.Errorf("a change request has to name the change set it is about, in full")
		}
	} else if len(request.Spec.Targets) == 0 {
		return fmt.Errorf("a %s change request has to name the objects it touches", source)
	}
	if request.Spec.Summary == "" {
		return fmt.Errorf("a change request needs a summary: the reviewer reads it first")
	}
	if request.Spec.Evidence.Source != "" {
		evidenceSource := request.Spec.Evidence.Source
		if evidenceSource == "" {
			evidenceSource = appv1.ChangeSourceSandbox
		}
		if evidenceSource != source {
			return fmt.Errorf("the evidence came from %s and the change is from %s", evidenceSource, source)
		}
	}
	if err := checkEvidence(request.Spec); err != nil {
		return err
	}
	for i := range request.Spec.Evidence.Checks {
		if request.Spec.Evidence.Checks[i].Name == "" {
			return fmt.Errorf("evidence check %d has no name", i)
		}
		switch request.Spec.Evidence.Checks[i].Result {
		case appv1.EvidencePassed, appv1.EvidenceFailed, appv1.EvidenceNotRun:
		default:
			return fmt.Errorf("evidence check %q has the unknown result %q", request.Spec.Evidence.Checks[i].Name, request.Spec.Evidence.Checks[i].Result)
		}
	}
	if err := validateApprovalSnapshot(request.Status.ApprovalSnapshot, appv1.ApprovalSnapshotKindChangeRequest); err != nil {
		return err
	}
	if err := checkApprovals(request.Status); err != nil {
		return err
	}
	return nil
}

// checkEvidence keeps the checks and the content they were run against together.
func checkEvidence(spec appv1.ChangeRequestSpec) error {
	source := spec.Source
	if source == "" {
		source = appv1.ChangeSourceSandbox
	}
	if source != appv1.ChangeSourceSandbox {
		if spec.Evidence.Helm != nil && spec.Evidence.Helm.Release != nil {
			release := spec.Evidence.Helm.Release
			if release.Cluster == "" || release.Namespace == "" || release.Name == "" {
				return fmt.Errorf("the Helm evidence has to name its cluster, namespace and release")
			}
		}
		if spec.Evidence.Digest != "" && spec.Evidence.Helm != nil && spec.Evidence.Helm.Digest != "" &&
			spec.Evidence.Digest != spec.Evidence.Helm.Digest {
			return fmt.Errorf("the evidence digest %q does not match the Helm render digest %q",
				spec.Evidence.Digest, spec.Evidence.Helm.Digest)
		}
		return nil
	}
	if spec.Evidence.Digest == "" && spec.Evidence.SandboxUID == "" {
		return nil
	}
	if spec.Evidence.Digest != spec.ChangeSet.Digest {
		return fmt.Errorf("the evidence is about the change set %q, and this request names %q",
			spec.Evidence.Digest, spec.ChangeSet.Digest)
	}
	if spec.Evidence.SandboxUID != "" && spec.ChangeSet.SandboxUID != "" && spec.Evidence.SandboxUID != spec.ChangeSet.SandboxUID {
		return fmt.Errorf("the evidence comes from another sandbox than the change set")
	}
	return nil
}

func checkApprovals(status appv1.ChangeRequestStatus) error {
	seen := make(map[string]bool, len(status.Approvals))
	for _, approval := range status.Approvals {
		if approval.User == "" {
			return fmt.Errorf("an approval has to name who gave it")
		}
		if seen[approval.User] {
			return fmt.Errorf("%s approved twice, and a second approval by the same person is not a second approval", approval.User)
		}
		seen[approval.User] = true
	}
	return nil
}

// ValidateChangeRequestUpdate allows only the transitions the state machine
// knows, and only an accepted change that carries enough approvals.
func ValidateChangeRequestUpdate(old, current *appv1.ChangeRequest) error {
	if old == nil || current == nil {
		return fmt.Errorf("a change request update needs both objects")
	}
	if replica.IsSealed(old) || replica.IsSealed(current) {
		if !reflect.DeepEqual(old.Spec, current.Spec) {
			return fmt.Errorf("sealed changes are immutable")
		}
		if len(old.Status.Approvals) > 0 && !reflect.DeepEqual(old.Status.Approvals, current.Status.Approvals) {
			return fmt.Errorf("the final decision is immutable")
		}
		if len(current.Status.Approvals) > 1 {
			return fmt.Errorf("only the first final decision is valid")
		}
	}
	if old.Spec.ChangeSet.Digest != current.Spec.ChangeSet.Digest ||
		old.Spec.SessionRef.UID != current.Spec.SessionRef.UID ||
		old.Spec.Source != current.Spec.Source {
		return fmt.Errorf("what a change request is about cannot change; propose another one")
	}
	if old.Spec.GroupRef != current.Spec.GroupRef {
		return fmt.Errorf("the group a change request belongs to cannot change; propose another one")
	}
	if old.Spec.Evidence.Digest != current.Spec.Evidence.Digest {
		return fmt.Errorf("the evidence digest a change request was approved against cannot change; propose another one")
	}
	if old.Spec.Evidence.Helm != nil || current.Spec.Evidence.Helm != nil {
		if !reflect.DeepEqual(old.Spec.Evidence.Helm, current.Spec.Evidence.Helm) {
			return fmt.Errorf("the Helm evidence a change request was approved against cannot change; propose another one")
		}
	}
	if !sameChangeTargets(old.Spec.Targets, current.Spec.Targets) {
		return fmt.Errorf("the targets a change request touches cannot change; propose another one")
	}
	if old.Status.Requester != "" && old.Status.Requester != current.Status.Requester {
		return fmt.Errorf("a change request's requester cannot change")
	}
	if err := validateApprovalSnapshot(current.Status.ApprovalSnapshot, appv1.ApprovalSnapshotKindChangeRequest); err != nil {
		return err
	}
	if old.Status.ApprovalSnapshot != nil {
		if current.Status.ApprovalSnapshot == nil ||
			!reflect.DeepEqual(old.Status.ApprovalSnapshot, current.Status.ApprovalSnapshot) {
			return fmt.Errorf("a change request's approval snapshot is fixed when it is taken")
		}
	}
	if current.Status.RequiredApprovers < old.Status.RequiredApprovers {
		return fmt.Errorf("a change request's required approvers cannot be lowered after it is filed")
	}
	if current.Status.ApprovalSnapshot != nil &&
		current.Status.RequiredApprovers != current.Status.ApprovalSnapshot.RequiredApprovers {
		return fmt.Errorf("a change request's required approvers must match its approval snapshot")
	}
	if err := checkApprovals(current.Status); err != nil {
		return err
	}

	if old.Status.Phase == current.Status.Phase {
		return nil
	}

	switch {
	case old.Status.Phase == "" && current.Status.Phase == appv1.ChangeRequestPhasePending:
		// The status subresource starts empty until the controller's first reconcile.
		return nil

	case old.Status.Phase == appv1.ChangeRequestPhasePending && current.Status.Phase == appv1.ChangeRequestPhaseAccepted:
		if current.Spec.Source == appv1.ChangeSourceSandbox {
			if verdict := resourcegroup.ReviewChangeRequest(current); !verdict.MayLand {
				return fmt.Errorf("%s", verdict.Reason)
			}
			return nil
		}
		distinct := make(map[string]bool)
		for _, approval := range current.Status.Approvals {
			if approval.User != current.Status.Requester {
				distinct[approval.User] = true
			}
		}
		required := current.Status.RequiredApprovers
		if current.Status.ApprovalSnapshot != nil {
			required = current.Status.ApprovalSnapshot.RequiredApprovers
		}
		if len(distinct) < required {
			return fmt.Errorf("the change has %d approval(s) that count and needs %d", len(distinct), required)
		}
		return nil

	case old.Status.Phase == appv1.ChangeRequestPhasePending && current.Status.Phase == appv1.ChangeRequestPhaseRejected:
		return nil

	case old.Status.Phase == appv1.ChangeRequestPhasePending && current.Status.Phase == appv1.ChangeRequestPhaseCancelled:
		return nil

	case old.Status.Phase == appv1.ChangeRequestPhaseAccepted && current.Status.Phase == appv1.ChangeRequestPhaseApplied:
		if current.Status.LandedBy == "" {
			return fmt.Errorf("a landed change records who landed it")
		}
		return nil
	}

	return fmt.Errorf("the change request cannot move from %s to %s", old.Status.Phase, current.Status.Phase)
}

// sameChangeTargets compares the complete target set without treating a nil
// and an empty list as different changes.
func sameChangeTargets(a, b []appv1.ChangeTarget) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// checkTransition refuses a phase a fresh request may not be in.
func checkTransition(from, to string) error {
	if from != "" {
		return nil
	}
	if to == "" || to == string(appv1.ChangeRequestPhasePending) {
		return nil
	}
	return fmt.Errorf("a change request starts Pending, and this one starts %s", to)
}

// Compile-time assertions that the validator is what the webhook server expects.
var _ admission.Handler = &Validator{}

// Register is what a setup function calls to install every path.
func Register(server webhook.Server, client client.Client, decoder *admission.Decoder) error {
	for kind, path := range Paths() {
		server.Register(path, New(kind, client, decoder).Handler())
	}
	return nil
}
