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
	"fmt"

	appv1 "github.com/kubecube-io/kubecube/pkg/apis/app/v1"
)

// ChangeEvent is what happens to a change request.
type ChangeEvent string

const (
	// EventAccept is a person taking responsibility for the change, which is
	// what makes it landable. It is the step Review gates.
	EventAccept ChangeEvent = "accept"

	// EventReject is a person declining it.
	EventReject ChangeEvent = "reject"

	// EventCancel is a person withdrawing a change before anyone accepted it.
	// It exists only for a pending request: once somebody took responsibility for
	// the change, withdrawing it is another change request rather than a rewrite
	// of this record.
	EventCancel ChangeEvent = "cancel"

	// EventApply is a person having landed it through an existing channel — a
	// Helm upgrade, a pipeline, the console's YAML editing, an operator. The
	// platform does not apply anything itself, and there is no event for it
	// doing so.
	EventApply ChangeEvent = "apply"
)

// NextPhase answers what a change request becomes when an event happens.
//
// The rule that matters is that applying is not reachable from pending: a
// change is accepted before it is landed, so the record says who took
// responsibility for it rather than only that it happened. Both ends are
// terminal, because a landed change is not un-landed by moving this record —
// that is another change request.
func NextPhase(phase appv1.ChangeRequestPhase, event ChangeEvent) (appv1.ChangeRequestPhase, error) {
	switch phase {
	case appv1.ChangeRequestPhasePending:
		switch event {
		case EventAccept:
			return appv1.ChangeRequestPhaseAccepted, nil
		case EventCancel:
			return appv1.ChangeRequestPhaseCancelled, nil
		case EventReject:
			return appv1.ChangeRequestPhaseRejected, nil
		case EventApply:
			return "", fmt.Errorf("a change is accepted before it is landed, so that the record says who took responsibility for it")
		default:
			return "", fmt.Errorf("the event %q is not one this rule knows", event)
		}

	case appv1.ChangeRequestPhaseAccepted:
		switch event {
		case EventApply:
			return appv1.ChangeRequestPhaseApplied, nil
		case EventReject:
			return "", fmt.Errorf("an accepted change is not rejected afterwards: propose another change instead")
		case EventAccept:
			return "", fmt.Errorf("the change is already accepted")
		default:
			return "", fmt.Errorf("the event %q is not one this rule knows", event)
		}

	case appv1.ChangeRequestPhaseApplied:
		return "", fmt.Errorf("the change was landed, and what was landed is changed by another change request")

	case appv1.ChangeRequestPhaseRejected:
		return "", fmt.Errorf("the change was rejected, and a rejected change is not reopened")

	case appv1.ChangeRequestPhaseCancelled:
		return "", fmt.Errorf("the change was withdrawn, and a withdrawn change is not reopened")

	default:
		return "", fmt.Errorf("the phase %q is not one this rule knows", phase)
	}
}
