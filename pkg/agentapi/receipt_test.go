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

// A modification request is decided by the owner and then by the authority, and
// then executed; only the phases that end it are done, and a record the
// controller has not looked at yet still waits on the owner.
func TestModificationRequestPhases(t *testing.T) {
	terminals := []string{"Applied", "Rejected", "TimedOut", "Cancelled", "Failed", "Unknown"}
	for _, phase := range terminals {
		if !Terminal(RequestKindModification, phase) {
			t.Errorf("Terminal(%q) = false, want true", phase)
		}
		if NextActionFor(RequestKindModification, phase) != ActionDone {
			t.Errorf("NextActionFor(%q) = %q, want done", phase, NextActionFor(RequestKindModification, phase))
		}
		if waiting := WaitingOnFor(RequestKindModification, phase); len(waiting) != 0 {
			t.Errorf("WaitingOnFor(%q) = %v, want nobody", phase, waiting)
		}
	}

	waiting := []struct {
		phase string
		on    string
	}{
		{"PendingUser", "owner"},
		{"PendingAuthority", "authority"},
		{"Executing", "execution"},
		// A record whose phase has not been written is reported as Pending, and
		// the owner is still the first person who has to act on it.
		{"", "owner"},
	}
	for _, tt := range waiting {
		if Terminal(RequestKindModification, tt.phase) {
			t.Errorf("Terminal(%q) = true, want false", tt.phase)
		}
		if NextActionFor(RequestKindModification, tt.phase) != ActionAwait {
			t.Errorf("NextActionFor(%q) = %q, want await", tt.phase, NextActionFor(RequestKindModification, tt.phase))
		}
		got := WaitingOnFor(RequestKindModification, tt.phase)
		if len(got) != 1 || got[0] != tt.on {
			t.Errorf("WaitingOnFor(%q) = %v, want [%s]", tt.phase, got, tt.on)
		}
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

	modification := Receipt{
		RequestID:  "mr-3d91c4a0b7f18e22",
		Kind:       RequestKindModification,
		Phase:      "PendingUser",
		NextAction: ActionAwait,
	}
	if err := modification.Validate(); err != nil {
		t.Errorf("Validate(modification) = %v, want a usable receipt", err)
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
