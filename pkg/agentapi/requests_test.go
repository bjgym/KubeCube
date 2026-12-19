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

package agentapi

import (
	"strings"
	"testing"

	"github.com/kubecube-io/kubecube/pkg/utils/constants"
)

// The request endpoints are what a caller polls and waits on, so their spelling
// is a contract: the surface builds them and the platform routes them, and
// neither half may invent one.
func TestRequestPaths(t *testing.T) {
	root := constants.ApiPathRoot + "/agent"

	if got, want := Permissions(), root+"/permissions"; got != want {
		t.Errorf("Permissions() = %q, want %q", got, want)
	}
	if got, want := PermissionRequests(), root+"/permission-requests"; got != want {
		t.Errorf("PermissionRequests() = %q, want %q", got, want)
	}
	if got, want := Requests(), root+"/requests"; got != want {
		t.Errorf("Requests() = %q, want %q", got, want)
	}

	got, err := Request("pr-3d91c4a0b7f18e22")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if want := root + "/requests/pr-3d91c4a0b7f18e22"; got != want {
		t.Errorf("Request() = %q, want %q", got, want)
	}

	await, err := RequestAwait("pr-1")
	if err != nil {
		t.Fatalf("RequestAwait: %v", err)
	}
	if want := root + "/requests/pr-1/await"; await != want {
		t.Errorf("RequestAwait() = %q, want %q", await, want)
	}

	cancel, err := RequestCancel("cr-1")
	if err != nil {
		t.Fatalf("RequestCancel: %v", err)
	}
	if want := root + "/requests/cr-1/cancel"; cancel != want {
		t.Errorf("RequestCancel() = %q, want %q", cancel, want)
	}
}

// A path built without its identifier addresses the collection instead of one
// request, which is the failure worth refusing rather than passing on.
func TestRequestPathsRefuseAnEmptyId(t *testing.T) {
	for _, build := range []func(string) (string, error){Request, RequestAwait, RequestCancel} {
		if path, err := build(""); err == nil {
			t.Errorf("build(\"\") = %q, want a refusal", path)
		}
	}
}

// An id that carries a slash would address a different endpoint, so it is
// escaped rather than concatenated.
func TestRequestEscapesItsId(t *testing.T) {
	path, err := Request("a/b")
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if strings.Count(path, "/") != strings.Count(Requests(), "/")+1 {
		t.Errorf("Request(\"a/b\") = %q, want the id escaped into one segment", path)
	}
}

// The prefix a request is named with is also what a receipt is checked against,
// so the four prefixes have to exist and be distinct.
func TestRequestPrefixesAreDistinct(t *testing.T) {
	prefixes := []string{
		constants.RequestIDPrefixPermission,
		constants.RequestIDPrefixChange,
		constants.RequestIDPrefixModification,
		constants.RequestIDPrefixSmoke,
	}

	seen := make(map[string]bool, len(prefixes))
	for _, prefix := range prefixes {
		if prefix == "" {
			t.Fatal("a request id prefix is empty")
		}
		if seen[prefix] {
			t.Errorf("the prefix %q is used twice, so a receipt cannot say what kind of request it describes", prefix)
		}
		seen[prefix] = true
	}
}
