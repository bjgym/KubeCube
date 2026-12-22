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

package mcp

// PlatformCatalogue is the initial platform MCP surface. It operates KubeCube
// itself only and never exposes managed-cluster resource tools. The exact
// catalogue is expected to grow with the human platform API; every new tool
// must be read-only here until the confirmation/approval contract for platform
// writes exists.
func PlatformCatalogue() []Tool {
	return []Tool{
		{
			Name:        "get_current_user",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "Return the authenticated platform MCP user and the client mode of this request. It performs no cluster operation.",
			InputSchema: schema(map[string]interface{}{}, nil),
		},
		{
			Name:        "list_resource_groups",
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "List KubeCube resource groups visible to the signed-in user. The optional cluster and namespace narrow the logical workspace; authorization is always the user's live platform RBAC.",
			InputSchema: schema(map[string]interface{}{
				"cluster":   stringProp("Optional member cluster filter."),
				"namespace": stringProp("Optional logical member namespace filter."),
			}, nil),
		},
		{
			Name:        "get_resource_group",
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Read one KubeCube resource group visible to the signed-in user. The group's logical namespace is addressed together with its cluster.",
			InputSchema: schema(map[string]interface{}{
				"cluster":   stringProp("Member cluster that owns the workspace."),
				"namespace": stringProp("Logical member namespace of the resource group."),
				"name":      stringProp("Name of the resource group."),
			}, []string{"cluster", "namespace", "name"}),
		},
		{
			Name:        "open_resource_group",
			Class:       ClassResource,
			Tier:        TierRead,
			Description: "Open one resource group's detail page in the console after checking that the signed-in user may read it. Only the console assistant receives this tool; external clients read the group directly.",
			InputSchema: schema(map[string]interface{}{
				"cluster":   stringProp("Member cluster that owns the workspace."),
				"namespace": stringProp("Logical member namespace of the resource group."),
				"name":      stringProp("Name of the resource group."),
			}, []string{"cluster", "namespace", "name"}),
		},
		{
			Name:        "open_page",
			Class:       ClassSession,
			Tier:        TierRead,
			Description: "Request that the console navigate to a registered internal page. This is only a UI action; it grants no access and never navigates to arbitrary URLs. Only the console assistant receives this tool.",
			InputSchema: schema(map[string]interface{}{
				"route":  stringProp("Registered internal route name."),
				"params": objectPropWithAnyFields("Registered route parameters."),
			}, []string{"route"}),
		},
	}
}
