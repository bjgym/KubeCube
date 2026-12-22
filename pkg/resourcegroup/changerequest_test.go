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

package resourcegroup

import (
	"strings"
	"testing"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

func TestNextPhase(t *testing.T) {
	tests := []struct {
		name      string
		phase     appv1.ChangeRequestPhase
		event     ChangeEvent
		want      appv1.ChangeRequestPhase
		reasonHas string
	}{
		{
			name:  "a pending change is accepted",
			phase: appv1.ChangeRequestPhasePending, event: EventAccept,
			want: appv1.ChangeRequestPhaseAccepted,
		},
		{
			name:  "a pending change is rejected",
			phase: appv1.ChangeRequestPhasePending, event: EventReject,
			want: appv1.ChangeRequestPhaseRejected,
		},
		{
			name:  "an accepted change is landed",
			phase: appv1.ChangeRequestPhaseAccepted, event: EventApply,
			want: appv1.ChangeRequestPhaseApplied,
		},
		{
			name:  "landing a change nobody accepted",
			phase: appv1.ChangeRequestPhasePending, event: EventApply,
			reasonHas: "accepted before it is landed",
		},
		{
			name:  "rejecting a change that was already accepted",
			phase: appv1.ChangeRequestPhaseAccepted, event: EventReject,
			reasonHas: "propose another change instead",
		},
		{
			name:  "accepting a change twice",
			phase: appv1.ChangeRequestPhaseAccepted, event: EventAccept,
			reasonHas: "already accepted",
		},
		{
			name:  "landing a change that was landed",
			phase: appv1.ChangeRequestPhaseApplied, event: EventApply,
			reasonHas: "another change request",
		},
		{
			name:  "reopening a rejected change",
			phase: appv1.ChangeRequestPhaseRejected, event: EventAccept,
			reasonHas: "not reopened",
		},
		{
			name:  "an event this rule does not know",
			phase: appv1.ChangeRequestPhasePending, event: ChangeEvent("rollback"),
			reasonHas: "not one this rule knows",
		},
		{
			name:  "a phase this rule does not know",
			phase: appv1.ChangeRequestPhase("Drafting"), event: EventAccept,
			reasonHas: "not one this rule knows",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NextPhase(tt.phase, tt.event)

			if tt.reasonHas == "" {
				if err != nil {
					t.Fatalf("NextPhase: %v", err)
				}
				if got != tt.want {
					t.Errorf("phase = %q, want %q", got, tt.want)
				}
				return
			}

			if err == nil {
				t.Fatalf("NextPhase = %q, want a refusal", got)
			}
			if !strings.Contains(err.Error(), tt.reasonHas) {
				t.Errorf("error = %q, want it to carry %q", err.Error(), tt.reasonHas)
			}
		})
	}
}

// The two rules that carry the design: nothing lands without someone having
// accepted it, and both ends of the record are terminal.
func TestNextPhaseKeepsTheRecordHonest(t *testing.T) {
	if _, err := NextPhase(appv1.ChangeRequestPhasePending, EventApply); err == nil {
		t.Error("a change reached Applied without being accepted, so the record would not say who took responsibility")
	}

	for _, phase := range []appv1.ChangeRequestPhase{appv1.ChangeRequestPhaseApplied, appv1.ChangeRequestPhaseRejected} {
		for _, event := range []ChangeEvent{EventAccept, EventReject, EventApply} {
			if got, err := NextPhase(phase, event); err == nil {
				t.Errorf("NextPhase(%q, %q) = %q, want a refusal: the phase is terminal", phase, event, got)
			}
		}
	}
}
