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

import "testing"

// An accepted change is not finished: a person still has to land it, and a
// receipt that said "done" there would tell the caller something was applied
// when nothing had been.
func TestAcceptedIsNotTerminal(t *testing.T) {
	if Terminal(RequestKindChange, "Accepted") {
		t.Fatal("an accepted change request was reported as terminal")
	}
	if NextActionFor(RequestKindChange, "Accepted") != ActionAwait {
		t.Error("an accepted change request does not ask the caller to wait for the landing")
	}
	if waiting := WaitingOnFor(RequestKindChange, "Accepted"); len(waiting) != 1 || waiting[0] != "lander" {
		t.Errorf("WaitingOnFor(Accepted) = %v, want the person who lands it", waiting)
	}
}

func TestTerminalPhases(t *testing.T) {
	tests := []struct {
		kind  RequestKind
		phase string
	}{
		{RequestKindChange, "Applied"},
		{RequestKindChange, "Rejected"},
		{RequestKindChange, "Cancelled"},
		{RequestKindPermission, "Rejected"},
		{RequestKindPermission, "Cancelled"},
		{RequestKindPermission, "Expired"},
		{RequestKindSmoke, "Succeeded"},
		{RequestKindSmoke, "Failed"},
		{RequestKindSmoke, "Cancelled"},
	}

	for _, tt := range tests {
		t.Run(string(tt.kind)+"/"+tt.phase, func(t *testing.T) {
			if !Terminal(tt.kind, tt.phase) {
				t.Error("phase is not reported as terminal")
			}
			if NextActionFor(tt.kind, tt.phase) != ActionDone {
				t.Error("a terminal phase does not answer done")
			}
			if waiting := WaitingOnFor(tt.kind, tt.phase); len(waiting) != 0 {
				t.Errorf("a terminal phase still waits on %v", waiting)
			}
		})
	}
}

// An approved permission request is finished from the caller's point of view:
// the authorization exists, and nothing else will move the request.
func TestApprovedPermissionIsTerminal(t *testing.T) {
	if !Terminal(RequestKindPermission, "Approved") {
		t.Error("an approved permission request is not reported as terminal")
	}
}

func TestValidate(t *testing.T) {
	good := Receipt{
		RequestID:  "pr-3d91c4a0b7f18e22",
		Kind:       RequestKindPermission,
		Phase:      "Pending",
		NextAction: ActionAwait,
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("Validate: %v, want a usable receipt", err)
	}

	broken := []Receipt{
		{Kind: RequestKindPermission, Phase: "Pending", NextAction: ActionAwait},
		{RequestID: "pr-1", Kind: "Something", Phase: "Pending", NextAction: ActionAwait},
		{RequestID: "pr-1", Kind: RequestKindPermission, NextAction: ActionAwait},
		{RequestID: "pr-1", Kind: RequestKindPermission, Phase: "Pending", NextAction: "wait"},
	}
	for i, receipt := range broken {
		if err := receipt.Validate(); err == nil {
			t.Errorf("case %d: Validate = nil, want a refusal", i)
		}
	}
}
