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

package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentapi"
	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	"github.com/kubecube-io/kubecube/pkg/agenthelm"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	agentmw "github.com/kubecube-io/kubecube/pkg/apiserver/middlewares/agent"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/permission"
	"github.com/kubecube-io/kubecube/pkg/permission/scope"
	"github.com/kubecube-io/kubecube/pkg/resourcegroup"
	"github.com/kubecube-io/kubecube/pkg/sandbox"
	"github.com/kubecube-io/kubecube/pkg/utils/errcode"
	"github.com/kubecube-io/kubecube/pkg/utils/response"
)

// maxLogLines bounds how much of a container's log one call may ask for.
const maxLogLines int64 = 2000

// maxGroupObjects bounds how many objects one group listing reads, so a group
// declared in a namespace with a very large number of objects still answers.
const maxGroupObjects = 2000

// AddAgentApisTo registers the read surface an agent session calls.
//
// The group is expected to have run the session's authentication already: every
// handler here requires the session it establishes, and answers 401 when there
// is none. Paths come from pkg/agentapi where they are constants, and are
// written out for the routes that carry parameters, because that package builds
// paths from arguments rather than describing a router.
func AddAgentApisTo(group *gin.RouterGroup) {
	group.GET(relative(agentapi.Group()), listGroupResources)
	group.GET(relative(agentapi.GroupDescription()), describeGroup)
	group.GET(relative(agentapi.Permissions()), listPermissions)
	group.GET(relative(agentapi.SessionInfo()), describeSession)
	group.GET(relative(agentapi.AgentEnvironment()), agentEnvironment)
	group.GET(relative(agentapi.Delivery()), deliveryCatalogue)
	group.POST(relative(agentapi.Delivery())+"/:tool", deliveryRead)

	group.GET("/resources/:namespace/:kind/:name", getResource)
	group.GET("/resources/:namespace/:kind/:name/events", getEvents)
	group.GET("/resources/:namespace/:kind/:name/logs", getLogs)
	group.GET("/resources", listResources)
	group.POST("/resources/:namespace/:kind/:name", applyResource)
	group.DELETE("/resources/:namespace/:kind/:name", deleteResource)
	group.POST("/resources/:namespace/:kind/:name/exec", execResource)

	group.POST(relative(agentapi.RenderMember()), renderMember)
	group.GET("/charts/:chart/versions", listChartVersions)

	// The sandbox write path: what a sandbox session applies, returns to and
	// checks, and what hands a validated change to a person.
	AddSandboxApisTo(group)
	AddChangeRequestApisTo(group)

	// The request pipeline: a session asks for scope it does not hold, polls what
	// it left behind, waits on one record and withdraws an undecided one. These
	// are served rather than stubbed: the receipts they answer with are what
	// every asynchronous tool returns.
	group.POST(relative(agentapi.PermissionRequests()), createPermissionRequest)
	group.GET(relative(agentapi.Requests()), listAgentRequests)
	group.GET("/requests/:id", getAgentRequest)
	group.POST("/requests/:id/await", awaitAgentRequest)
	group.POST("/requests/:id/cancel", cancelAgentRequest)

	// The request-only modification tools: each typed tool records one atomic
	// change for a human, and never writes to the member cluster itself.
	AddModificationRequestApisTo(group)

	// The environment and Helm tools are separate capability surfaces over the
	// same authenticated session. Their registration functions own their own
	// paths under this group, which is the same prefix the MCP surface calls.
	AddEnvironmentApisTo(group)
	AddHelmApisTo(group)
}

// relative turns a path from the contract package into one a group can register,
// so a route and the path the surface calls are the same string.
func relative(path string) string {
	return strings.TrimPrefix(path, agentapi.Prefix)
}

// agentSessionOf reads the session the surface's authentication established.
func agentSessionOf(c *gin.Context) (appv1.AgentSession, bool) {
	value, exists := c.Get(agentmw.ContextAgentSession)
	if !exists {
		return appv1.AgentSession{}, false
	}
	session, ok := value.(appv1.AgentSession)
	if !ok || session.Name == "" {
		return appv1.AgentSession{}, false
	}
	return session, true
}

// requireAgentSession refuses a request that reached a handler without a
// session. It is the surface's own 401: the middleware is supposed to have
// answered first, and a handler that assumed it did would answer an
// unauthenticated caller with whatever it reads next.
func requireAgentSession(c *gin.Context) (appv1.AgentSession, bool) {
	session, ok := agentSessionOf(c)
	if !ok {
		response.FailReturn(c, errcode.AuthenticateError)
		return appv1.AgentSession{}, false
	}
	return session, true
}

// agentAccess builds the member-cluster access one session's reads run on.
//
// A cluster-grain member reads as the session's owner, with the session marker
// group attached, and the owner's member RBAC decides. A namespace-grain member
// reads with the stored member credential and no impersonation: that credential
// cannot impersonate users and the member carries no agent webhook, while the
// pivot-side platform-administrator boundary already decided the caller may use
// the workspace. memberAccessForRead selects between the two.
func agentAccess(c *gin.Context, session appv1.AgentSession) (*memberAccess, bool) {
	cluster := sessionScopeCluster(&session)
	if cluster == "" {
		fail(c, http.StatusConflict, "the session names no cluster, so there is nothing to read")
		return nil, false
	}

	access, err := memberAccessForRead(cluster, session.Spec.Owner.User, string(session.UID))
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return nil, false
	}
	return access, true
}

// requireDiscoverySession projects the effective scope onto the copy used by
// group and permission discovery. A tenant or project has no group baseline.
func requireDiscoverySession(c *gin.Context, groupRequired bool) (appv1.AgentSession, bool) {
	session, ok := requireAgentSession(c)
	if !ok {
		return appv1.AgentSession{}, false
	}
	scope, _ := session.EffectiveScope()
	if scope.Kind == appv1.SessionScopeKindResourceGroup {
		session.Spec.GroupRef = appv1.GroupRef(scope.Ref)
	} else {
		session.Spec.GroupRef = appv1.GroupRef{}
		if groupRequired {
			fail(c, http.StatusConflict, "this session has %s scope. Group queries require a ResourceGroup session", scope.Kind)
			return appv1.AgentSession{}, false
		}
	}
	if groupRequired && (session.Spec.GroupRef.Name == "" || session.Spec.GroupRef.UID == "") {
		fail(c, http.StatusConflict, "the session is missing its resource group name or UID")
		return appv1.AgentSession{}, false
	}
	return session, true
}

// listGroupResources answers the objects this session's group holds.
//
// The list is the group's membership as the platform computes it: the declared
// members a person labelled (environment anchors or ordinary Kubernetes/custom
// resources), and the objects reached through their owner chains. It is not an
// authorization: what the session may read is decided per object, and this
// answer only says what exists.
func listGroupResources(c *gin.Context) {
	session, ok := requireDiscoverySession(c, true)
	if !ok {
		return
	}

	objects, err := groupObjectsOf(c.Request.Context(), session)
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the group's members: %s", err.Error())
		return
	}

	group, err := GroupOfSession(c.Request.Context(), &session)
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the session's group: %s", err.Error())
		return
	}
	policy := permission.KindPolicyOf(group.Spec.Scope)
	inventory := resourcegroup.TakeInventory(objects, session.Spec.GroupRef.UID)
	inventory.Declared = filterRefsByKind(inventory.Declared, policy)
	inventory.Derived = filterRefsByKind(inventory.Derived, policy)
	// The session's own selection is applied after the group's kind policy and
	// before anything is returned: a group default never widens it.
	inventory.Declared = filterRefsBySessionSelection(inventory.Declared, objects, session.Spec.Selection)
	inventory.Derived = filterRefsBySessionSelection(inventory.Derived, objects, session.Spec.Selection)
	if session.WantsSandbox() {
		if session.Spec.Selection == nil {
			fail(c, 403, "no external resources selected")
			return
		}
		inventory.Conflicts = nil
		exact := func(refs []resourcegroup.Ref) []resourcegroup.Ref {
			var out []resourcegroup.Ref
			for _, ref := range refs {
				for _, obj := range objects {
					if obj == nil || resourcegroup.RefOf(obj) != ref {
						continue
					}
					impact := ModificationImpact{APIVersion: ref.APIVersion, Kind: ref.Kind, Namespace: obj.GetNamespace(), Name: ref.Name, UID: string(obj.GetUID())}
					if groupScopeRefusal(group, impact) != "" {
						continue
					}
					for _, target := range session.Spec.Selection.Resources {
						if target.UID == impact.UID && target.Name == ref.Name && target.Kind == ref.Kind && targetObjectMatches(target, impact) && permission.CanDelegateSessionObject(c.Request.Context(), session.Spec.Owner.User, group.Spec.Cluster, impact.Namespace, obj.GroupVersionKind(), impact.Name, "get") {
							out = append(out, ref)
							break
						}
					}
				}
			}
			return out
		}
		inventory.Declared = exact(inventory.Declared)
		inventory.Derived = exact(inventory.Derived)
	}

	succeed(c, gin.H{
		"group":     session.Spec.GroupRef.Name,
		"groupUID":  session.Spec.GroupRef.UID,
		"declared":  memberViewsWithObjects(inventory.Declared, "declared", objects),
		"derived":   memberViews(inventory.Derived, "derived"),
		"conflicts": inventory.Conflicts,
	})
}

// filterRefsByKind enforces the group's kind policy on the agent's list answer,
// the same policy the per-object decision enforces. The environment anchor is
// structural and is not filtered, matching the decision path.
func filterRefsByKind(refs []resourcegroup.Ref, policy permission.KindPolicy) []resourcegroup.Ref {
	out := make([]resourcegroup.Ref, 0, len(refs))
	for _, ref := range refs {
		gv, err := schema.ParseGroupVersion(ref.APIVersion)
		if err != nil {
			continue
		}
		gvk := gv.WithKind(ref.Kind)
		if resourcegroup.IsAnchor(gvk.GroupKind()) || !policy.Refuses(gvk) {
			out = append(out, ref)
		}
	}
	return out
}

// describeSession answers the authenticated session's scope for an optional
// component that holds only a session token and has no read access to the
// pivot's AgentSession objects. The agent auth middleware already verified the
// token, the current token id, the phase and the expiry; what this adds is the
// vocabulary that verification was done in. No token or credential is echoed.
func describeSession(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	tools := session.Spec.Tools
	if sc, _ := session.EffectiveScope(); !session.WantsSandbox() && sc.Kind == appv1.SessionScopeKindResourceGroup && !session.IsVerificationSession() && session.Spec.AgentEnvGateway == nil && slices.Contains(session.Spec.Capabilities, appv1.SessionCapabilityEnvironment) {
		group, err := environmentGroupOf(c.Request.Context(), &session)
		if err != nil {
			fail(c, http.StatusForbidden, "environment group unavailable")
			return
		}
		tools = nil
		for _, name := range session.Spec.Tools {
			if name != appv1.ToolAgentEnvironment && !scope.IsEnvironmentTool(string(name)) {
				tools = append(tools, name)
			}
		}
		for _, tool := range mcp.EnvironmentToolsForSession(&session, group) {
			tools = append(tools, appv1.ToolName(tool.Name))
		}
	}
	succeed(c, gin.H{
		"session": gin.H{
			"uid":                     string(session.UID),
			"namespace":               session.Namespace,
			"name":                    session.Name,
			"groupUID":                session.ScopeUID(),
			"groupCluster":            session.Spec.GroupRef.Cluster,
			"groupNamespace":          session.Spec.GroupRef.Namespace,
			"groupName":               session.Spec.GroupRef.Name,
			"owner":                   session.Spec.Owner.User,
			"sandboxEnabled":          session.WantsSandbox(),
			"tools":                   tools,
			"scope":                   session.Spec.Scope,
			"selection":               session.Spec.Selection,
			"capabilities":            session.Spec.Capabilities,
			"permissions":             session.Spec.Permissions,
			"environmentCapabilities": session.Spec.EnvironmentCapabilities,
			"approval":                session.Spec.Approval,
			"ttl":                     session.Spec.TTL,
			"phase":                   session.Status.Phase,
			"expiresAt":               session.Status.ExpiresAt,
		},
	})
}

// agentEnvironment tells an agent how to reach its session's environments.
// There is one resource MCP entry for every capability: the same /mcp endpoint
// and the same session bearer token carry Kubernetes, Helm and environment
// tools. No separate environment credential or group-scoped endpoint is
// needed; the environment is never a group member and its tools run only
// inside the isolated runtime.
func agentEnvironment(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if !sessionHasTool(session, appv1.ToolAgentEnvironment) {
		fail(c, http.StatusForbidden, "the session is not granted the tool %s", appv1.ToolAgentEnvironment)
		return
	}
	succeed(c, gin.H{
		"tool":           string(appv1.ToolAgentEnvironment),
		"groupUID":       session.ScopeUID(),
		"mcpEndpoint":    "/mcp",
		"authentication": "the resource session's existing bearer token; no separate environment credential is required",
		"scope":          "only the environments selected in this session; environment tools use the same /mcp endpoint",
	})
}

// memberView is one object as a listing reports it. It carries the kind rather
// than a plural resource because a member is named by kind throughout the
// feature, and a list that answered in another vocabulary would have to be
// translated before it could be compared with a declaration.
type memberView struct {
	Class      string `json:"class"`
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	// EnvironmentName is the display name an environment anchor records for
	// its environment, when the view describes an anchor. The anchor's own
	// name is the environment id; the display name is what a person recognizes.
	EnvironmentName string `json:"environmentName,omitempty"`
	// TemplateName is the environment template an anchor records, so a reader
	// can see why a group's template policy accepts or refuses it.
	TemplateName string `json:"templateName,omitempty"`
	// DerivedFrom names the object a derived member was reached through. A
	// declared member leaves it empty: "who brought this in" is a question with
	// a human answer, and "why is this here" is the one a derived row has to
	// answer itself.
	DerivedFrom string `json:"derivedFrom,omitempty"`
}

func memberViews(refs []resourcegroup.Ref, class string) []memberView {
	out := make([]memberView, 0, len(refs))
	for _, ref := range refs {
		out = append(out, memberView{
			Class:      class,
			APIVersion: ref.APIVersion,
			Kind:       ref.Kind,
			Namespace:  ref.Namespace,
			Name:       ref.Name,
		})
	}
	return out
}

// memberViewsWithObjects is memberViews that fills the anchor's environment
// name and template name from the objects the walk read. A derived member is
// not an anchor and carries neither.
func memberViewsWithObjects(refs []resourcegroup.Ref, class string, objects []*unstructured.Unstructured) []memberView {
	out := memberViews(refs, class)
	anchors := make(map[resourcegroup.Ref]*unstructured.Unstructured, len(objects))
	for _, object := range objects {
		if object != nil && resourcegroup.IsAnchor(object.GroupVersionKind().GroupKind()) {
			anchors[resourcegroup.RefOf(object)] = object
		}
	}
	for i := range out {
		anchor, ok := anchors[resourcegroup.Ref{APIVersion: out[i].APIVersion, Kind: out[i].Kind, Namespace: out[i].Namespace, Name: out[i].Name}]
		if !ok {
			continue
		}
		spec, _, _ := unstructured.NestedMap(anchor.Object, "spec")
		out[i].EnvironmentName, _ = spec["environmentName"].(string)
		out[i].TemplateName, _ = spec["templateName"].(string)
	}
	return out
}

// groupObjectsOf lists the objects of one session's group from the cluster its
// members live in. It is a variable so a test can supply the objects without a
// cluster to enumerate.
var groupObjectsOf = listGroupObjects

// GroupObjects is the enumeration the decision side reads a group's full
// membership from: the same walk, the same member access and the same bound as
// `list_group_resources`. The access is the session's owner on a cluster-grain
// member and the stored member credential on a namespace-grain one, and the walk
// reads the member namespace either way. One source is what keeps the list a
// person sees, the list a session sees and the membership a decision consults
// from being three answers to one question.
//
// It sits here rather than in pkg/permission because the walk needs the member
// client this package owns, and pkg/permission cannot import the surface that
// serves through it.
func GroupObjects(ctx context.Context, session *appv1.AgentSession) ([]*unstructured.Unstructured, error) {
	if session == nil {
		return nil, fmt.Errorf("no session was given, so there is no group to read")
	}
	return listGroupObjects(ctx, *session)
}

// listGroupObjects reads every listable namespaced object of the group's member
// namespace and lets the membership rules pick the members out of them.
//
// The namespace is the logical member namespace, not the pivot storage
// namespace a namespace-grain session's objects live in: the members live in the
// member cluster's own namespace. TargetNamespaceOfSession resolves that from
// the address annotation and refuses a grain object whose annotation is missing,
// rather than falling back to the synthetic storage key.
//
// Every kind is read rather than only the declared ones because a derived member
// carries no label of its own: it is reached through its owner's chain, and the
// objects that make up that chain are exactly the unlabelled ones. A kind the
// owner cannot list is left out rather than failing the answer: the platform
// cannot vouch for an object it could not see, and a partial list that says so
// is more useful than a refusal.
func listGroupObjects(ctx context.Context, session appv1.AgentSession) ([]*unstructured.Unstructured, error) {
	namespace, err := agentgrain.TargetNamespaceOfSession(&session)
	if err != nil {
		return nil, err
	}
	cluster := sessionScopeCluster(&session)
	access, err := memberAccessForRead(cluster, session.Spec.Owner.User, string(session.UID))
	if err != nil {
		return nil, err
	}
	if access.discovery == nil {
		return nil, fmt.Errorf("the cluster %q cannot be enumerated", cluster)
	}

	resourceLists, err := access.discovery.ServerPreferredNamespacedResources()
	if err != nil && len(resourceLists) == 0 {
		return nil, fmt.Errorf("reading what the cluster serves: %w", err)
	}

	objects := make([]*unstructured.Unstructured, 0, 64)
	seen := make(map[schema.GroupVersionResource]bool, len(resourceLists))

	for _, resourceList := range resourceLists {
		group, version, err := splitAPIVersion(resourceList.GroupVersion)
		if err != nil {
			continue
		}
		for _, resource := range resourceList.APIResources {
			if !resourcegroup.ListableMemberResource(resource) {
				continue
			}

			gvr := schema.GroupVersionResource{Group: group, Version: version, Resource: resource.Name}
			if seen[gvr] {
				continue
			}
			seen[gvr] = true

			list, err := access.dynamic.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{})
			if err != nil {
				continue
			}
			for i := range list.Items {
				objects = append(objects, &list.Items[i])
			}
			if len(objects) >= maxGroupObjects {
				return objects[:maxGroupObjects], nil
			}
		}
	}

	return objects, nil
}

// describeGroup answers what the session's group is and what the session may do
// with it.
func describeGroup(c *gin.Context) {
	session, ok := requireDiscoverySession(c, true)
	if !ok {
		return
	}

	group, err := GroupOfSession(c.Request.Context(), &session)
	if err != nil {
		if apierrors.IsNotFound(err) {
			fail(c, http.StatusNotFound, "the session's group was not found")
			return
		}
		fail(c, http.StatusInternalServerError, "reading the session's group: %s", err.Error())
		return
	}

	if session.WantsSandbox() {
		succeed(c, gin.H{"group": group.Name, "groupNamespace": group.Namespace, "cluster": group.Spec.Cluster, "environment": group.Status.Environment})
		return
	}
	succeed(c, gin.H{
		"group":          group.Name,
		"groupNamespace": group.Namespace,
		"displayName":    group.Spec.DisplayName,
		"description":    group.Spec.Description,
		"cluster":        group.Spec.Cluster,
		"scope":          group.Spec.Scope,
		"templatePolicy": group.Spec.TemplatePolicy,
		"phase":          group.Status.Phase,
		"environment":    group.Status.Environment,
		"members":        group.Status.Members,
		// The conditions are the reading, the phase is the summary: a
		// `Pending` phase word reads like the Kubernetes kind, one that moves
		// on its own, while a group's pending state ends only when a person
		// declares a member. The ready condition carries that instruction in
		// its reason and message, so a caller that consults it acts on what the
		// group needs instead of waiting for a change nothing will make.
		"conditions": group.Status.Conditions,
		"session": gin.H{
			"uid":            string(session.UID),
			"phase":          session.Status.Phase,
			"sandboxEnabled": session.WantsSandbox(),
			"tools":          session.Spec.Tools,
			"expiresAt":      session.Status.ExpiresAt,
		},
	})
}

// listPermissions answers the authorizations in force for the calling session,
// in the two columns a reader needs: the ones that apply on their own, and the
// ones a wider authorization covers.
//
// Absorption is presentation only. The decision is taken from every active
// authorization, so an absorbed one still appears here and still allows what it
// names; the second column is what lets a person see that a narrower grant is
// redundant rather than gone.
func listPermissions(c *gin.Context) {
	session, ok := requireDiscoverySession(c, false)
	if !ok {
		return
	}
	if !sessionHasTool(session, appv1.ToolListPermissions) {
		fail(c, http.StatusForbidden, "the session cannot list permissions")
		return
	}

	// A namespace-grain session's authorizations live in the pivot storage
	// namespace, which the agent must never see or address. Its answer presents
	// them under the logical member namespace; on a cluster-grain member the
	// logical namespace is the session's own, so nothing changes.
	logical, err := agentgrain.TargetNamespaceOfSession(&session)
	if err != nil {
		fail(c, http.StatusInternalServerError, "resolving the session's workspace: %s", err.Error())
		return
	}

	cli, err := pivot()
	if err != nil {
		fail(c, http.StatusInternalServerError, "%s", err.Error())
		return
	}

	list := &appv1.AgentPermissionList{}
	if err := cli.Direct().List(c.Request.Context(), list, client.InNamespace(session.Namespace)); err != nil {
		fail(c, http.StatusInternalServerError, "listing the session's authorizations: %s", err.Error())
		return
	}

	active := make([]appv1.AgentPermission, 0, len(list.Items))
	absorbed := make([]appv1.AgentPermission, 0, len(list.Items))
	now := time.Now()
	var cluster string
	if sessionUsesExplicitScope(&session) {
		cluster = sessionScopeCluster(&session)
	}
	for i := range list.Items {
		grant := &list.Items[i]
		// Apply the same scope boundaries as the permission loader before
		// checking the grant's subject, status and lifetime.
		if cluster != "" && grant.Spec.Cluster != "" && grant.Spec.Cluster != cluster {
			continue
		}
		if grant.Spec.Source == appv1.PermissionSourceBaseline && session.Spec.GroupRef.UID == "" {
			continue
		}
		if _, applies := permission.GrantOf(grant, &session, now); !applies {
			continue
		}
		presented := *grant.DeepCopy()
		presentPermission(&presented, logical, logical != session.Namespace)
		if grant.Status.AbsorbedBy != "" {
			absorbed = append(absorbed, presented)
			continue
		}
		active = append(active, presented)
	}

	answer := gin.H{"active": active, "absorbed": absorbed}
	if set, ok := permission.ResolverFrom(c.Request.Context()).(permission.Set); ok && set.ControlPlaneScope() {
		boundary := set.Scope.Ref
		namespaces := set.ScopeNamespaces()
		baseline := set.ReadBaseline()
		guidance := "Choose a listed namespace. Basic reads return metadata only. The owner's current RBAC and object policies still apply."
		switch {
		case boundary.Cluster == "":
			guidance = "No cluster is selected. Select a cluster when creating the session."
		case len(namespaces) == 0:
			guidance = "No namespace is in the current scope and selection. Check the session configuration."
		case len(baseline.Operations) == 0 && len(active)+len(absorbed) == 0:
			guidance = "No basic read or explicit grant is available. Check the selected tools and Kubernetes capability."
		case sessionHasTool(session, appv1.ToolRequestPermission):
			guidance += " For additional reads, request permission within this scope."
		}
		answer["session"] = gin.H{
			"scope":          gin.H{"kind": set.Scope.Kind, "name": boundary.Name, "cluster": boundary.Cluster},
			"sandboxEnabled": session.WantsSandbox(), "selection": gin.H{"mode": set.Selection.Normalized().Mode},
			"capabilities": sessionCapabilityNames(session.Spec.Capabilities), "namespaces": namespaces,
			"baseline": baseline, "guidance": guidance,
		}
	}
	succeed(c, answer)
}

// presentPermission rewrites the internal pivot address of one authorization
// into the logical member namespace of a namespace-grain workspace, the same
// way the human API presents groups and sessions. A cluster-grain authorization
// is left untouched.
func presentPermission(grant *appv1.AgentPermission, logicalNamespace string, grain bool) {
	if grant == nil || !grain {
		return
	}
	grant.Namespace = logicalNamespace
	if grant.Spec.GroupRef != nil {
		grant.Spec.GroupRef.Namespace = logicalNamespace
	}
	if grant.Spec.SessionRef != nil {
		grant.Spec.SessionRef.Namespace = logicalNamespace
	}
	agentgrain.StripAddressAnnotations(grant)
}

// getResource answers one object the session may read.
func getResource(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	if set, ok := permission.ResolverFrom(c.Request.Context()).(permission.Set); ok && set.ControlPlaneScope() {
		if !sessionHasTool(session, appv1.ToolGetResource) {
			fail(c, http.StatusForbidden, "the session cannot get resources")
			return
		}
		if err := set.ReadBoundary(sessionScopeCluster(&session), c.Param("namespace")); err != nil {
			fail(c, http.StatusForbidden, "%s", err.Error())
			return
		}
	}
	access, ok := agentAccess(c, session)
	if !ok {
		return
	}

	object, target, _, _, ok := readTarget(c, access, c.Param("namespace"), c.Param("kind"), c.Param("name"))
	if !ok {
		return
	}
	target.BasicView = access.readAsOwner(&session)
	decision := readDecision(c, appv1.ToolGetResource, target)
	if !decision.Allowed {
		return
	}
	if decision.MetadataOnly {
		succeed(c, gin.H{
			"apiVersion": target.GVK.GroupVersion().String(), "kind": target.GVK.Kind,
			"metadata":     gin.H{"namespace": target.Namespace, "name": target.Name, "uid": target.UID, "labels": target.Labels},
			"metadataOnly": true,
		})
		return
	}
	if session.WantsSandbox() {
		redactExternal(object)
	}
	succeed(c, object.Object)
}

// getEvents answers the events recorded about one object.
func getEvents(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	access, ok := agentAccess(c, session)
	if !ok {
		return
	}

	_, target, _, gvk, ok := readTarget(c, access, c.Param("namespace"), c.Param("kind"), c.Param("name"))
	if !ok {
		return
	}
	if !decide(c, appv1.ToolGetEvents, target) {
		return
	}

	selector := "involvedObject.name=" + target.Name + ",involvedObject.kind=" + gvk.Kind
	if session.WantsSandbox() {
		selector += ",involvedObject.uid=" + target.UID
	}
	events, err := access.dynamic.Resource(coreEvents()).Namespace(target.Namespace).List(c.Request.Context(), metav1.ListOptions{
		FieldSelector: selector,
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, "reading the object's events: %s", err.Error())
		return
	}

	if session.WantsSandbox() {
		items := events.Items[:0]
		for _, event := range events.Items {
			uid, _, _ := unstructured.NestedString(event.Object, "involvedObject", "uid")
			if uid != target.UID {
				continue
			}
			message, _, _ := unstructured.NestedString(event.Object, "message")
			event.Object["message"] = redactLines(message)
			delete(event.Object, "related")
			event.SetAnnotations(nil)
			event.SetManagedFields(nil)
			items = append(items, event)
		}
		events.Items = items
	}
	succeed(c, gin.H{
		"namespace": target.Namespace,
		"kind":      gvk.Kind,
		"name":      target.Name,
		"events":    events.Items,
	})
}

// getLogs answers the log of one pod.
func getLogs(c *gin.Context) {
	session, ok := requireAgentSession(c)
	if !ok {
		return
	}
	access, ok := agentAccess(c, session)
	if !ok {
		return
	}

	tailLines, ok := tailLinesOf(c)
	if !ok {
		return
	}

	pod, target, _, gvk, ok := readTarget(c, access, c.Param("namespace"), c.Param("kind"), c.Param("name"))
	if !ok {
		return
	}
	if gvk.Kind != "Pod" {
		fail(c, http.StatusBadRequest, "logs are readable for a Pod, and this route names a %s", gvk.Kind)
		return
	}
	if !decide(c, appv1.ToolGetLogs, target) {
		return
	}

	container := c.Query("container")
	if container == "" {
		// Resolve container choices only after checking the caller's log access.
		names := logContainers(pod)
		if len(names) > 1 {
			fail(c, http.StatusBadRequest, "set container for Pod %s. Choose one of %s", target.Name, strings.Join(names, ", "))
			return
		}
		if len(names) == 1 {
			container = names[0]
		}
	}
	request := access.clientset.CoreV1().Pods(target.Namespace).GetLogs(target.Name, &corev1.PodLogOptions{
		Container: container,
		TailLines: &tailLines,
	})
	stream, err := request.Stream(c.Request.Context())
	if err != nil {
		fail(c, http.StatusBadGateway, "reading the pod's log: %s", err.Error())
		return
	}
	defer stream.Close()

	logs, err := io.ReadAll(stream)
	if err != nil {
		fail(c, http.StatusBadGateway, "reading the pod's log: %s", err.Error())
		return
	}

	logText := string(logs)
	if session.WantsSandbox() {
		current, err := access.clientset.CoreV1().Pods(target.Namespace).Get(c.Request.Context(), target.Name, metav1.GetOptions{})
		if err != nil || string(current.UID) != target.UID {
			fail(c, 409, "Pod changed")
			return
		}
		logText = redactLines(logText)
	}
	succeed(c, gin.H{
		"namespace":     target.Namespace,
		"pod":           target.Name,
		"container":     container,
		"tailLines":     tailLines,
		"logs":          logText,
		"returnedLines": logLineCount(logText),
	})
}

func logContainers(pod *unstructured.Unstructured) []string {
	containers, _, _ := unstructured.NestedSlice(pod.Object, "spec", "containers")
	var names []string
	for _, item := range containers {
		container, _ := item.(map[string]any)
		if name, _ := container["name"].(string); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func logLineCount(logs string) int {
	count := strings.Count(logs, "\n")
	if logs != "" && !strings.HasSuffix(logs, "\n") {
		count++
	}
	return count
}

// coreEvents is the events resource, which is always the core group's.
func coreEvents() schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: "", Version: "v1", Resource: "events"}
}

// tailLinesOf reads the bounded log length one call asks for.
func tailLinesOf(c *gin.Context) (int64, bool) {
	raw := c.Query("tailLines")
	if raw == "" {
		return 200, true
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value <= 0 {
		fail(c, http.StatusBadRequest, "tailLines has to be a positive number")
		return 0, false
	}
	if value > maxLogLines {
		fail(c, http.StatusBadRequest, "tailLines may be at most %d", maxLogLines)
		return 0, false
	}
	return value, true
}

// readTarget resolves and reads the one object a resource route names.
//
// The object is read before the decision, because the decision can be narrowed by
// the object's own labels and annotations and the read is what has them. The read
// runs with the session's member access — the owner on a cluster-grain member,
// the stored credential on a namespace-grain one — so a read that access may not
// make is refused by the member cluster before any scope rule is consulted.
func readTarget(c *gin.Context, access *memberAccess, namespace, segment, name string) (*unstructured.Unstructured, permission.Target, schema.GroupVersionResource, schema.GroupVersionKind, bool) {
	apiVersion := c.Query("apiVersion")
	if apiVersion == "" {
		// A kind alone does not identify a type: two API groups can carry the
		// same kind, and a decision taken about the wrong one would be about a
		// different object.
		fail(c, http.StatusBadRequest, "apiVersion is required: a kind alone does not identify a type")
		return nil, permission.Target{}, schema.GroupVersionResource{}, schema.GroupVersionKind{}, false
	}

	gvk, gvr, err := access.resolve(apiVersion, segment)
	if err != nil {
		fail(c, http.StatusBadRequest, "the object's type cannot be resolved: %s", err.Error())
		return nil, permission.Target{}, schema.GroupVersionResource{}, schema.GroupVersionKind{}, false
	}

	// A Secret is refused before it is read, not after: the rule is about its
	// contents, and reading them to decide would already have read them.
	if gvk.Kind == "Secret" {
		attachRefusalTarget(c, gvk, namespace, name)
		fail(c, http.StatusForbidden, "a Secret's contents are never readable by an agent session, in a sandbox or out of one")
		return nil, permission.Target{}, schema.GroupVersionResource{}, schema.GroupVersionKind{}, false
	}

	object, err := access.dynamic.Resource(gvr).Namespace(namespace).Get(c.Request.Context(), name, metav1.GetOptions{})
	if err != nil {
		switch {
		case apierrors.IsNotFound(err):
			fail(c, http.StatusNotFound, "the %s %q was not found in namespace %q of cluster %q", gvk.Kind, name, namespace, access.cluster)
		case apierrors.IsForbidden(err):
			fail(c, http.StatusForbidden, "the session cannot read the %s %q, so the platform cannot read it either", gvk.Kind, name)
		default:
			fail(c, http.StatusInternalServerError, "reading the %s %q: %s", gvk.Kind, name, err.Error())
		}
		return nil, permission.Target{}, schema.GroupVersionResource{}, schema.GroupVersionKind{}, false
	}

	target := permission.Target{
		Cluster:         access.cluster,
		Namespace:       namespace,
		UID:             string(object.GetUID()),
		GVK:             gvk,
		Name:            name,
		ResourceVersion: object.GetResourceVersion(),
		Labels:          object.GetLabels(),
		Annotations:     object.GetAnnotations(),
	}

	return object, target, gvr, gvk, true
}

// decide asks the session's authorizations about one target and answers the
// request when they refuse.
func decide(c *gin.Context, tool appv1.ToolName, target permission.Target) bool {
	return readDecision(c, tool, target).Allowed
}

func readDecision(c *gin.Context, tool appv1.ToolName, target permission.Target) permission.Decision {
	resolver := permission.ResolverFrom(c.Request.Context())
	decision := resolver.Decide(c.Request.Context(), tool, target)
	if session, ok := agentSessionOf(c); ok && session.WantsSandbox() {
		if !selectedExternal(&session, target) {
			decision = permission.Decision{Outcome: permission.OutcomeDenied, Reason: "outside selected external resources"}
		}
		decision.Hint = false
	}
	operation, _ := permission.OperationForTool(tool)
	attachDecisionAudit(c, tool, operation, auditTargetOf(sessionClusterOf(c), target), decision)
	if !decision.Allowed {
		refuseScope(c, tool, decision, target)
	}
	return decision
}

// refuseScope answers a refusal the caller can act on by asking for the scope it
// was missing.
//
// A refusal that says only "forbidden" leaves the model guessing at what to ask
// for, and the guess is the expensive part. The hint is the target it named and
// the tool it tried, which is exactly the shape of an authorization request.
func refuseScope(c *gin.Context, tool appv1.ToolName, decision permission.Decision, target permission.Target) {
	message := decision.Reason
	if message == "" {
		message = "the object is outside what this session may reach"
	}
	hint := decision.Hint || decision.Outcome == permission.OutcomePermissionRequired

	info := &errcode.ErrorInfoData{
		ErrorInfo: errcode.CustomReturn(http.StatusForbidden, "%s", message),
	}
	if hint || decision.Outcome != "" {
		data := map[string]interface{}{
			"tool": string(tool),
		}
		if decision.Outcome != "" {
			data["outcome"] = string(decision.Outcome)
		}
		if hint {
			data["hint"] = map[string]interface{}{
				"request_permission": true,
				"suggested_target": map[string]interface{}{
					"namespace":  target.Namespace,
					"apiVersion": target.GVK.GroupVersion().String(),
					"kind":       target.GVK.Kind,
					"name":       target.Name,
				},
			}
		}
		info.Data = data
	}

	c.JSON(http.StatusForbidden, info)
	c.Abort()
}

// Supplemental grants and inherited selections never widen a sandbox read.
func selectedExternal(s *appv1.AgentSession, t permission.Target) bool {
	if s.Spec.Selection == nil || s.Spec.Selection.Mode != appv1.SessionSelectionModeExplicit || t.UID == "" || t.Namespace != s.Spec.GroupRef.Namespace || t.Cluster != s.Spec.GroupRef.Cluster {
		return false
	}
	for _, obj := range s.Spec.Selection.Resources {
		if obj.UID == t.UID && obj.Name == t.Name && obj.Kind == t.GVK.Kind && (obj.Namespace == "" || obj.Namespace == t.Namespace) && (obj.APIVersion == "" || obj.APIVersion == t.GVK.GroupVersion().String()) {
			return true
		}
	}
	return false
}

func redactExternal(o *unstructured.Unstructured) {
	o.SetAnnotations(nil)
	o.SetManagedFields(nil)
	if o.GetKind() == "ConfigMap" {
		data, _, _ := unstructured.NestedStringMap(o.Object, "data")
		for k, v := range data {
			if !sandbox.SafeSetting(k, v) {
				data[k] = agenthelm.RedactedValue
			}
		}
		_ = unstructured.SetNestedStringMap(o.Object, data, "data")
		delete(o.Object, "binaryData")
	}
	o.Object, _ = agenthelm.RedactObject(o.Object)
}

func redactLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if agenthelm.IsSensitiveKey(line) || strings.Contains(line, "://") && strings.Contains(line, "@") || strings.Contains(line, "-----BEGIN") {
			lines[i] = agenthelm.RedactedValue
		}
	}
	return strings.Join(lines, "\n")
}
