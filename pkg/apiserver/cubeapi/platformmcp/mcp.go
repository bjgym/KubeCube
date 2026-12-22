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

package platformmcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"k8s.io/apimachinery/pkg/runtime/schema"
	userinfo "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/kubecube-io/kubecube/pkg/agentgrain"
	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/clients"
	"github.com/kubecube-io/kubecube/pkg/clog"
	"github.com/kubecube-io/kubecube/pkg/mcp"
	"github.com/kubecube-io/kubecube/pkg/utils/access"
	"github.com/kubecube-io/kubecube/pkg/utils/constants"
	"github.com/kubecube-io/kubecube/pkg/utils/env"
)

const (
	appGroup    = "app.kubecube.io"
	appVersion  = "v1"
	appResource = "resourcegroups"
)

// MCPHandler returns the platform MCP HTTP handler. It verifies the bearer
// platform token itself and never enters the console auth middleware.
func MCPHandler() http.Handler {
	h := NewHandler()
	server := &mcp.Server{
		Name:    "kubecube-platform-mcp",
		Version: "v1",
		SessionFrom: func(token string) (mcp.Session, error) {
			return (mcp.Verifier{Secret: env.MCPTokenSecret()}).VerifyPlatform(token)
		},
		Tools:      mcp.PlatformToolsFor,
		LookupTool: mcp.LookupPlatformTool,
		Handler:    &handler{h: h},
		Limiter:    mcp.NewRateLimiterFromEnv(),
	}
	return server
}

// AddMCPTo registers the platform MCP endpoint on the root router and returns
// the handler so the token endpoint can share its UI-action emitter in tests.
func AddMCPTo(root *gin.Engine, h *Handler) {
	if h == nil {
		h = NewHandler()
	}
	server := &mcp.Server{
		Name:    "kubecube-platform-mcp",
		Version: "v1",
		SessionFrom: func(token string) (mcp.Session, error) {
			return (mcp.Verifier{Secret: env.MCPTokenSecret()}).VerifyPlatform(token)
		},
		Tools:      mcp.PlatformToolsFor,
		LookupTool: mcp.LookupPlatformTool,
		Handler:    &handler{h: h},
		Limiter:    mcp.NewRateLimiterFromEnv(),
	}
	root.Any(MCPPath, gin.WrapH(server))
}

type handler struct {
	h *Handler
}

func (p *handler) Call(ctx context.Context, session mcp.Session, tool mcp.Tool, arguments json.RawMessage) (result interface{}, err error) {
	started := time.Now()
	defer func() {
		outcome := "allowed"
		if err != nil {
			outcome = "refused"
		}
		clog.Info("platform MCP tool call user=%s tool=%s client_kind=%s conversation_id=%s turn_id=%s jti=%s outcome=%s duration_ms=%d",
			session.Owner, tool.Name, session.ClientKind, session.ConversationID, session.TurnID, session.TokenJTI,
			outcome, time.Since(started).Milliseconds())
	}()
	if !session.Platform {
		return nil, &mcp.PlatformAuthError{Reason: "the token is not a platform MCP token"}
	}
	switch tool.Name {
	case "get_current_user":
		var args struct{}
		if err := strictArgs(arguments, &args); err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"user":            session.Owner,
			"client_kind":     session.ClientKind,
			"conversation_id": session.ConversationID,
			"turn_id":         session.TurnID,
		}, nil
	case "list_resource_groups":
		var args struct {
			Cluster   string `json:"cluster"`
			Namespace string `json:"namespace"`
		}
		if err := strictArgs(arguments, &args); err != nil {
			return nil, err
		}
		items, err := listResourceGroups(ctx, session.Owner, strings.TrimSpace(args.Cluster), strings.TrimSpace(args.Namespace))
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{"items": items, "total": len(items)}, nil
	case "get_resource_group":
		var args groupArgs
		if err := strictArgs(arguments, &args); err != nil {
			return nil, err
		}
		group, err := getResourceGroup(ctx, session.Owner, strings.TrimSpace(args.Cluster), strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Name))
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{"group": group}, nil
	case "open_resource_group":
		if session.ClientKind != mcp.ClientKindAssistant {
			return nil, &mcp.Refusal{Tool: tool.Name, Reason: "page navigation is only available to the console assistant"}
		}
		var args groupArgs
		if err := strictArgs(arguments, &args); err != nil {
			return nil, err
		}
		cluster, namespace, name := strings.TrimSpace(args.Cluster), strings.TrimSpace(args.Namespace), strings.TrimSpace(args.Name)
		group, err := getResourceGroup(ctx, session.Owner, cluster, namespace, name)
		if err != nil {
			return nil, err
		}
		action := UIAction{
			Type:  "navigate",
			Route: "resource-group-detail",
			Params: map[string]string{
				"cluster":   group.Spec.Cluster,
				"namespace": group.Namespace,
				"name":      group.Name,
			},
		}
		if err := p.h.emitAction(session, action); err != nil {
			return nil, fmt.Errorf("the resource group was read, but the page action could not be delivered: %w", err)
		}
		return map[string]interface{}{"group": group, "ui_action": action}, nil
	case "open_page":
		if session.ClientKind != mcp.ClientKindAssistant {
			return nil, &mcp.Refusal{Tool: tool.Name, Reason: "page navigation is only available to the console assistant"}
		}
		var args struct {
			Route  string            `json:"route"`
			Params map[string]string `json:"params,omitempty"`
		}
		if err := strictArgs(arguments, &args); err != nil {
			return nil, err
		}
		route, params, err := validateRoute(args.Route, args.Params)
		if err != nil {
			return nil, err
		}
		action := UIAction{Type: "navigate", Route: route, Params: params}
		if err := p.h.emitAction(session, action); err != nil {
			return nil, fmt.Errorf("the page action could not be delivered: %w", err)
		}
		return map[string]interface{}{"ui_action": action}, nil
	default:
		return nil, &mcp.Refusal{Tool: tool.Name, Reason: "this platform tool is not implemented"}
	}
}

type groupArgs struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

func strictArgs(raw json.RawMessage, into interface{}) error {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		raw = []byte("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return &mcp.ArgumentError{Reason: fmt.Sprintf("the call's arguments could not be read: %s", err)}
	}
	return nil
}

func validateRoute(route string, params map[string]string) (string, map[string]string, error) {
	route = strings.TrimSpace(route)
	clean := make(map[string]string, len(params))
	for key, value := range params {
		clean[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	switch route {
	case "resource-groups", "clusters", "home", "assistant":
		return route, clean, nil
	case "resource-group-detail":
		for _, key := range []string{"cluster", "namespace", "name"} {
			if clean[key] == "" {
				return "", nil, &mcp.ArgumentError{Reason: fmt.Sprintf("opening resource-group-detail needs the %s parameter", key)}
			}
		}
		return route, clean, nil
	default:
		return "", nil, &mcp.ArgumentError{Reason: fmt.Sprintf("the page route %q is not a registered console route", route)}
	}
}

func listResourceGroups(ctx context.Context, user, cluster, namespace string) ([]appv1.ResourceGroup, error) {
	if user == "" {
		return nil, &mcp.PlatformAuthError{Reason: "the platform token names no user"}
	}
	pivot, err := pivotClient()
	if err != nil {
		return nil, &mcp.PlatformFailure{Err: err}
	}

	if _, grain := agentgrain.GrainManagedNamespace(cluster); grain {
		if _, allowed := access.NamespaceGrainUserAllowed(cluster, user); !allowed {
			return nil, &mcp.PlatformRefusal{Status: http.StatusForbidden, Reason: "namespace-grain workspaces are only available to platform administrators"}
		}
		managed, _ := agentgrain.GrainManagedNamespace(cluster)
		if namespace == "" {
			namespace = managed
		}
		addr, err := agentgrain.Resolve(cluster, namespace)
		if err != nil {
			return nil, &mcp.PlatformRefusal{Status: http.StatusBadRequest, Reason: err.Error()}
		}
		list := &appv1.ResourceGroupList{}
		if err := pivot.Direct().List(ctx, list, client.InNamespace(addr.StorageNamespace)); err != nil {
			return nil, &mcp.PlatformFailure{Err: err}
		}
		items := make([]appv1.ResourceGroup, 0, len(list.Items))
		for i := range list.Items {
			group := list.Items[i]
			if target, err := agentgrain.TargetNamespaceOfGroup(&group); err != nil || group.Spec.Cluster != addr.Cluster || target != addr.MemberNamespace {
				continue
			}
			presentGroup(addr, &group)
			items = append(items, group)
		}
		return items, nil
	}

	if err := authorize(ctx, constants.LocalCluster, user, constants.ListVerb, namespace, appResource); err != nil {
		return nil, err
	}
	list := &appv1.ResourceGroupList{}
	opts := []client.ListOption{}
	if namespace != "" {
		opts = append(opts, client.InNamespace(namespace))
	}
	if err := pivot.Direct().List(ctx, list, opts...); err != nil {
		return nil, &mcp.PlatformFailure{Err: err}
	}
	items := make([]appv1.ResourceGroup, 0, len(list.Items))
	for i := range list.Items {
		group := list.Items[i]
		if group.Annotations[constants.AgentMemberNamespaceAnnotation] != "" {
			continue
		}
		if cluster != "" && group.Spec.Cluster != cluster {
			continue
		}
		items = append(items, group)
	}
	return items, nil
}

func getResourceGroup(ctx context.Context, user, cluster, namespace, name string) (*appv1.ResourceGroup, error) {
	if user == "" {
		return nil, &mcp.PlatformAuthError{Reason: "the platform token names no user"}
	}
	if cluster == "" || namespace == "" || name == "" {
		return nil, &mcp.ArgumentError{Reason: "cluster, namespace and name are required"}
	}
	pivot, err := pivotClient()
	if err != nil {
		return nil, &mcp.PlatformFailure{Err: err}
	}
	if _, grain := agentgrain.GrainManagedNamespace(cluster); grain {
		if _, allowed := access.NamespaceGrainUserAllowed(cluster, user); !allowed {
			return nil, &mcp.PlatformRefusal{Status: http.StatusForbidden, Reason: "namespace-grain workspaces are only available to platform administrators"}
		}
	}
	addr, err := agentgrain.Resolve(cluster, namespace)
	if err != nil {
		return nil, &mcp.PlatformRefusal{Status: http.StatusBadRequest, Reason: err.Error()}
	}
	group := &appv1.ResourceGroup{}
	if err := pivot.Direct().Get(ctx, client.ObjectKey{Namespace: addr.StorageNamespace, Name: name}, group); err != nil {
		return nil, &mcp.PlatformRefusal{Status: http.StatusNotFound, Reason: "the resource group was not found"}
	}
	if addr.Grain {
		target, err := agentgrain.TargetNamespaceOfGroup(group)
		if err != nil || group.Spec.Cluster != addr.Cluster || target != addr.MemberNamespace {
			return nil, &mcp.PlatformRefusal{Status: http.StatusNotFound, Reason: "the resource group was not found"}
		}
	}
	if err := authorize(ctx, group.Spec.Cluster, user, constants.GetVerb, addr.MemberNamespace, appResource); err != nil {
		return nil, err
	}
	presentGroup(addr, group)
	return group, nil
}

func authorize(ctx context.Context, cluster, user, verb, namespace, resource string) error {
	attrs := &authorizer.AttributesRecord{
		User:            &userinfo.DefaultInfo{Name: user},
		Verb:            verb,
		Namespace:       namespace,
		APIGroup:        appGroup,
		APIVersion:      appVersion,
		Resource:        resource,
		ResourceRequest: true,
	}
	if err := access.CheckAuthorize(ctx, cluster, user, attrs); err != nil {
		return &mcp.PlatformRefusal{Status: http.StatusForbidden, Reason: err.Error()}
	}
	return nil
}

func pivotClient() (interface {
	Direct() client.Client
}, error) {
	if !clients.Ready() {
		return nil, fmt.Errorf("the platform client is not ready")
	}
	cli := clients.Interface().Kubernetes(constants.LocalCluster)
	if cli == nil {
		return nil, fmt.Errorf("the platform's own cluster client is not available")
	}
	return cli, nil
}

func presentGroup(addr agentgrain.Address, group *appv1.ResourceGroup) {
	if group == nil || !addr.Grain {
		return
	}
	group.Namespace = addr.MemberNamespace
	agentgrain.StripAddressAnnotations(group)
}

// resourceGroupSchema is kept local rather than importing pkg/mcp's private
// schema helper; it documents the resource group shape this surface returns.
func resourceGroupSchema() schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: appGroup, Version: appVersion, Resource: appResource}
}
