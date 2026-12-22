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

package mapping

import (
	"strings"
	"testing"
)

// The level's view of one catalogue replaces the two tables: an item appears
// where its own levels allow it, and nowhere else.
func TestFlatItemsAt(t *testing.T) {
	catalogue, err := ParseCatalogue(map[string]string{CatalogueKey: catalogueDocument})
	if err != nil {
		t.Fatalf("ParseCatalogue: %v", err)
	}

	platform := catalogue.FlatItemsAt(LevelPlatform)
	if _, ok := platform["crds.manage"]; !ok {
		t.Error("crds.manage is missing from the platform view, and the catalogue grants it there")
	}
	if _, ok := platform["deployments.manage"]; !ok {
		t.Error("deployments.manage is missing from the platform view, and the catalogue grants it there")
	}

	// What a tenant or a project sees: the same items minus the platform's own.
	tenantAndProject := catalogue.FlatItemsAt(LevelTenant, LevelProject)
	if _, ok := tenantAndProject["crds.manage"]; ok {
		t.Error("crds.manage is visible at the tenant or project level, and the catalogue does not grant it there")
	}
	if _, ok := tenantAndProject["deployments.manage"]; !ok {
		t.Error("deployments.manage is missing, and the catalogue grants it at both levels")
	}

	if len(platform) != 2 || len(tenantAndProject) != 1 {
		t.Errorf("views hold %d and %d items, want 2 and 1", len(platform), len(tenantAndProject))
	}

	// The values stay in the shape the readers already split on.
	if !strings.Contains(tenantAndProject["deployments.manage"], ";") {
		t.Errorf("resources = %q, want the semicolon-separated form", tenantAndProject["deployments.manage"])
	}
}

func TestFlatItemsAtALevelNothingIsGrantedAt(t *testing.T) {
	catalogue, err := ParseCatalogue(map[string]string{CatalogueKey: catalogueDocument})
	if err != nil {
		t.Fatalf("ParseCatalogue: %v", err)
	}

	if items := catalogue.FlatItemsAt(Level("cluster")); len(items) != 0 {
		t.Errorf("items = %v, want nothing at a level no item names", items)
	}
	if items := catalogue.FlatItemsAt(); len(items) != 0 {
		t.Errorf("items = %v, want nothing when no level is asked for", items)
	}
}
