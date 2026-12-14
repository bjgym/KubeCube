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

package warden

import "testing"

// TestNamespaceScopeDefaultsToCluster pins the compatibility contract: every
// pre-existing deployment and chart value leaves AccessScope empty, and that
// empty value must mean cluster scope — the full member — not a new mode.
func TestNamespaceScopeDefaultsToCluster(t *testing.T) {
	opts := &Config{}
	if opts.NamespaceScope() {
		t.Fatal("an empty access-scope must read as cluster scope; a chart value older than the field would otherwise flip the mode")
	}
	if opts.NamespaceScope() != (opts.AccessScope == NamespaceScopeValue) {
		t.Error("NamespaceScope() disagrees with its own definition")
	}
}

func TestNamespaceScopeExplicitValues(t *testing.T) {
	if (&Config{AccessScope: NamespaceScopeValue}).NamespaceScope() != true {
		t.Error("access-scope=namespace must select namespace mode")
	}
	if (&Config{AccessScope: ClusterScopeValue}).NamespaceScope() != false {
		t.Error("access-scope=cluster must select the full member")
	}
}

// TestValidateRejectsUnknownScope keeps a typo from launching a warden that
// half-guesses its own mode.
func TestValidateRejectsUnknownScope(t *testing.T) {
	if errs := (&Config{AccessScope: ClusterScopeValue}).Validate(); len(errs) != 0 {
		t.Errorf("Validate(cluster) = %v, want none", errs)
	}
	if errs := (&Config{AccessScope: NamespaceScopeValue}).Validate(); len(errs) != 0 {
		t.Errorf("Validate(namespace) = %v, want none", errs)
	}
	if errs := (&Config{AccessScope: ""}).Validate(); len(errs) != 0 {
		t.Errorf("Validate(empty) = %v, want none: empty is the historical default", errs)
	}
	if errs := (&Config{AccessScope: "namespaced"}).Validate(); len(errs) == 0 {
		t.Error("Validate(namespaced) = none, want the unknown-scope error")
	}
}
