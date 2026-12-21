/*
Copyright 2022 KubeCube Authors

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

package request

import (
	"net/http"
	"net/url"
	"testing"
)

func TestAddFieldManagerPreservesExplicitManager(t *testing.T) {
	req := &http.Request{URL: &url.URL{Path: "/api", RawQuery: "fieldManager=kubecube-agentenv-anchor&force=true"}, RequestURI: "/api?fieldManager=kubecube-agentenv-anchor&force=true"}
	if err := AddFieldManager(req, "alice"); err != nil {
		t.Fatalf("AddFieldManager: %v", err)
	}
	query := req.URL.Query()
	if got := query.Get("fieldManager"); got != "kubecube-agentenv-anchor" {
		t.Errorf("fieldManager = %q, want the caller's manager preserved", got)
	}
	if got := query.Get("force"); got != "true" {
		t.Errorf("force = %q, want it left alone", got)
	}
	if req.RequestURI != "/api?fieldManager=kubecube-agentenv-anchor&force=true" {
		t.Errorf("RequestURI = %q", req.RequestURI)
	}
}

func TestAddFieldManagerDefaultsToUser(t *testing.T) {
	req := &http.Request{URL: &url.URL{Path: "/api"}, RequestURI: "/api"}
	if err := AddFieldManager(req, "alice"); err != nil {
		t.Fatalf("AddFieldManager: %v", err)
	}
	if got := req.URL.Query().Get("fieldManager"); got != "cube-alice" {
		t.Errorf("fieldManager = %q, want cube-alice", got)
	}
	empty := &http.Request{URL: &url.URL{Path: "/api", RawQuery: "fieldManager="}, RequestURI: "/api?fieldManager="}
	if err := AddFieldManager(empty, "alice"); err != nil {
		t.Fatalf("AddFieldManager with empty manager: %v", err)
	}
	if got := empty.URL.Query().Get("fieldManager"); got != "cube-alice" {
		t.Errorf("empty fieldManager = %q, want cube-alice default", got)
	}
}

func TestAddFieldManagerRejectsInvalidExplicitManager(t *testing.T) {
	long := make([]rune, 129)
	for i := range long {
		long[i] = 'a'
	}
	for _, raw := range []string{url.QueryEscape("bad\nmanager"), url.QueryEscape(string(long))} {
		req := &http.Request{URL: &url.URL{Path: "/api", RawQuery: "fieldManager=" + raw}, RequestURI: "/api?fieldManager=" + raw}
		if err := AddFieldManager(req, "alice"); err == nil {
			t.Errorf("AddFieldManager accepted invalid explicit manager %q", raw)
		}
	}
}
