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

// This file is in the external test package because it reads the MCP catalogue,
// and the catalogue reads this package. The direction of the check is what
// matters: the CRD's enum is the wider list, so every name the surface
// advertises has to be one a session may be granted.
package v1_test

import (
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
	"github.com/kubecube-io/kubecube/pkg/mcp"
)

func TestEveryAdvertisedToolIsInTheEnum(t *testing.T) {
	grantable := make(map[appv1.ToolName]bool)
	for _, name := range appv1.ToolNames() {
		grantable[name] = true
	}

	for _, tool := range mcp.Catalogue() {
		if !grantable[appv1.ToolName(tool.Name)] {
			t.Errorf("the MCP surface advertises %q, which the CRD's tool enum does not carry; a session granted it would be refused by the API server", tool.Name)
		}
	}
}
